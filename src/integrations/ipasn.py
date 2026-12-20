import ipaddress
import json
import logging
import os
import time
import zipfile

import requests

from src.const import CONST_IPASN_DB
from src.database.ipasn import replace_asn_records
from src.utils.locallogging import log_error, log_info, log_warn
from src.utils.network import ip_network_to_range

ASN_DOWNLOAD_URL = "https://geoip.oxl.app/file/asn_full.json.zip"
ASN_DOWNLOAD_MAX_ATTEMPTS = 10


def _get_remote_etag(url):
    """Return the remote file's ETag, or None. HEAD is rejected (405), so use a 1-byte ranged GET."""
    try:
        with requests.get(
            url, headers={"Range": "bytes=0-0"}, stream=True, timeout=60
        ) as response:
            if response.status_code in (200, 206):
                return response.headers.get("ETag")
    except requests.exceptions.RequestException:
        pass
    return None


def _read_saved_etag(path):
    try:
        with open(path, "r") as f:
            return f.read().strip() or None
    except OSError:
        return None


def _download_with_resume(url, dest_path, logger):
    """
    Stream a file to disk, resuming with HTTP Range requests after dropped
    connections (common on slow links). Returns the file's ETag ("" if the
    server sent none) once the file is complete, or None on failure.
    """
    if os.path.exists(dest_path):
        os.remove(dest_path)

    total_size = None
    etag = ""
    last_error = None
    for attempt in range(1, ASN_DOWNLOAD_MAX_ATTEMPTS + 1):
        offset = os.path.getsize(dest_path) if os.path.exists(dest_path) else 0
        headers = {"Range": f"bytes={offset}-"} if offset else {}
        if offset and etag:
            # Server returns the full file (200) instead of a stale partial if it changed
            headers["If-Range"] = etag

        try:
            # (connect timeout, per-read timeout); slow links need a generous read timeout
            with requests.get(
                url, stream=True, timeout=(60, 60), headers=headers
            ) as response:
                if response.status_code == 416 and total_size and offset >= total_size:
                    return etag
                if response.status_code not in (200, 206):
                    log_error(
                        logger,
                        f"[ERROR] Failed to download ASN database: {response.status_code}",
                    )
                    return None

                etag = response.headers.get("ETag", etag)
                if response.status_code == 200:
                    # Server ignored Range (or this is a fresh start); restart from zero
                    offset = 0
                    mode = "wb"
                    total_size = int(response.headers.get("Content-Length", 0)) or None
                else:
                    mode = "ab"
                    content_range = response.headers.get("Content-Range", "")
                    if "/" in content_range and content_range.split("/")[-1].isdigit():
                        total_size = int(content_range.split("/")[-1])

                with open(dest_path, mode) as f:
                    for chunk in response.iter_content(chunk_size=64 * 1024):
                        if chunk:
                            f.write(chunk)

            final_size = os.path.getsize(dest_path)
            if total_size and final_size < total_size:
                raise requests.exceptions.ChunkedEncodingError(
                    f"Incomplete download: {final_size} of {total_size} bytes"
                )
            return etag

        except (requests.exceptions.RequestException, OSError) as e:
            last_error = e
            log_warn(
                logger,
                f"[WARN] ASN download attempt {attempt}/{ASN_DOWNLOAD_MAX_ATTEMPTS} interrupted: {e}",
            )
            time.sleep(min(5 * attempt, 30))

    log_error(
        logger,
        "[ERROR] Giving up on ASN database download after "
        f"{ASN_DOWNLOAD_MAX_ATTEMPTS} attempts. Last error: {last_error}",
    )
    return None


def create_asn_database():
    """
    Downloads ASN (Autonomous System Number) data from oxl.app,
    extracts IP ranges and ISP information, and stores it in a database.

    This enables IP to ISP lookups to identify the provider of an IP address.
    """
    logger = logging.getLogger(__name__)

    try:
        # Step 1: Create temporary directory if it doesn't exist
        temp_dir = os.path.dirname(CONST_IPASN_DB)
        os.makedirs(temp_dir, exist_ok=True)
        zip_path = os.path.join(temp_dir, "asn_full.json.zip")
        json_path = os.path.join(temp_dir, "asn_full.json")

        etag_path = os.path.join(temp_dir, "asn_full.etag")

        # Step 2: Skip if the remote file is unchanged since the last successful import
        remote_etag = _get_remote_etag(ASN_DOWNLOAD_URL)
        if remote_etag and remote_etag == _read_saved_etag(etag_path):
            log_info(
                logger, "[INFO] ASN database unchanged on server, skipping download."
            )
            return True

        # Step 3: Download the ASN data file (resumable, streamed to disk)
        log_info(logger, "[INFO] Downloading ASN database from oxl.app...")
        downloaded_etag = _download_with_resume(ASN_DOWNLOAD_URL, zip_path, logger)
        if downloaded_etag is None:
            return False

        # Step 3: Extract the ZIP file
        log_info(logger, "[INFO] Extracting ASN database ZIP file...")
        with zipfile.ZipFile(zip_path, "r") as zip_ref:
            zip_ref.extractall(temp_dir)

        # Step 4: Ensure we have the extracted JSON file
        if not os.path.exists(json_path):
            log_error(logger, "[ERROR] ASN JSON file not found after extraction")
            return False

        # Step 6: Parse the JSON and insert data into database
        log_info(logger, "[INFO] Processing ASN data and inserting into database...")

        with open(json_path, "r") as json_file:
            data = json.load(json_file)

        if not isinstance(data, dict):
            raise ValueError("ASN snapshot must be a dictionary")

        count = 0
        for asn, asn_data in data.items():
            if not isinstance(asn_data, dict):
                raise ValueError(f"Invalid ASN entry: {asn}")
            org_info = asn_data.get("organization", {})
            if not isinstance(org_info, dict) or not isinstance(
                org_info.get("name", ""), str
            ):
                raise ValueError(f"Invalid ASN organization: {asn}")
            for family in ("ipv4", "ipv6"):
                networks = asn_data.get(family, [])
                if not isinstance(networks, list):
                    raise ValueError(f"Invalid ASN networks: {asn}/{family}")
                for network in networks:
                    if not isinstance(network, str):
                        raise ValueError(f"Invalid ASN network: {network}")
                    parsed = ipaddress.ip_network(network, strict=False)
                    if parsed.version != (4 if family == "ipv4" else 6):
                        raise ValueError(f"Wrong address family: {network}")
                    count += 1

        if not count:
            raise ValueError("ASN snapshot contains no networks")

        def records():
            for asn, asn_data in data.items():
                org_name = asn_data.get("organization", {}).get("name", "")
                for network in asn_data.get("ipv4", []) + asn_data.get("ipv6", []):
                    network = str(ipaddress.ip_network(network, strict=False))
                    yield (network, *ip_network_to_range(network), str(asn), org_name)

        if not replace_asn_records(records()):
            log_error(
                logger,
                "[ERROR] ASN snapshot replacement failed; leaving ETag unchanged for retry",
            )
            return False

        log_info(
            logger, f"[INFO] ASN database created successfully with {count} entries"
        )

        if downloaded_etag:
            with open(etag_path, "w") as f:
                f.write(downloaded_etag)

        # Step 8: Clean up temporary files
        if os.path.exists(zip_path):
            os.remove(zip_path)
        if os.path.exists(json_path):
            os.remove(json_path)
        return True

    except (OSError, ValueError, zipfile.BadZipFile) as e:
        log_error(logger, f"[ERROR] Error creating ASN database: {e}")
        return False
