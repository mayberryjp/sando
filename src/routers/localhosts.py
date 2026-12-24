import hashlib
import ipaddress
import json
import logging
import sqlite3

from bottle import Bottle, request, response

from src.database.localhosts import (
    add_connected_network_details,
    classify_localhost,
    delete_localhost_database,
    get_available_ip_address,
    get_docker_hosts,
    get_localhost_by_ip,
    get_localhosts_all,
    get_upstream_devices,
    update_localhost_alert_if_offline,
    update_localhost_domain_name,
    update_localhost_ip6_address,
)
from src.utils.http import etag_matches
from src.utils.locallogging import log_error, log_info, log_warn

app = Bottle()


def setup_localhosts_routes(app):

    @app.route("/api/localhosts/upstream-devices", method=["GET"])
    def upstream_devices():
        logger = logging.getLogger(__name__)
        response.content_type = "application/json"
        try:
            return json.dumps(get_upstream_devices())
        except sqlite3.Error as e:
            log_error(logger, f"[ERROR] Failed to retrieve upstream devices: {e}")
            response.status = 500
            return {"error": "Unable to retrieve upstream devices"}

    @app.route("/api/localhosts/docker-hosts", method=["GET"])
    def docker_hosts():
        logger = logging.getLogger(__name__)
        response.content_type = "application/json"
        try:
            return json.dumps(get_docker_hosts())
        except sqlite3.Error as e:
            log_error(logger, f"[ERROR] Failed to retrieve Docker hosts: {e}")
            response.status = 500
            return {"error": "Unable to retrieve Docker hosts"}

    @app.route("/api/localhosts/available-ip", method=["GET"])
    def available_ip():
        """Suggest an unassigned IPv4 address without saving or reserving it."""
        logger = logging.getLogger(__name__)
        response.content_type = "application/json"
        response.set_header("Cache-Control", "no-store")
        network_input = request.query.get("network", "").strip()
        try:
            if "/" not in network_input:
                raise ValueError("network must be an IPv4 subnet in CIDR notation")
            network = ipaddress.IPv4Network(network_input, strict=False)
        except ValueError as e:
            log_warn(logger, f"[WARN] Invalid available-IP network: {e}")
            response.status = 400
            return {"error": "network must be an IPv4 subnet in CIDR notation"}

        try:
            address = get_available_ip_address(network)
        except (sqlite3.Error, RuntimeError, ValueError, TypeError) as e:
            log_error(logger, f"[ERROR] Failed to find an available IP: {e}")
            response.status = 500
            return {"error": "Unable to determine an available IP address"}

        if address is None:
            log_warn(logger, f"[WARN] No available IP addresses in {network}")
            response.status = 404
            return {"error": "No available IP addresses in this network"}

        return {"ip_address": address}

    @app.route("/api/localhosts/<ip_address>/whitelisted-enabled", method=["PUT"])
    def toggle_localhost_whitelisted(ip_address):
        """
        API endpoint to toggle the whitelisted flag for a specific local host.

        Args:
            ip_address: The IP address of the local host to update.

        Request body:
            {
                "whitelisted": true|false  (Boolean value to enable/disable whitelisting)
            }

        Returns:
            JSON object indicating success or failure.
        """
        logger = logging.getLogger(__name__)

        try:
            # Parse request body
            data = request.json
            if not data or "whitelisted" not in data:
                response.status = 400
                return {
                    "success": False,
                    "error": "Missing required field: whitelisted",
                }

            whitelisted = bool(data["whitelisted"])

            # Call the database function to update the whitelisted flag
            from src.database.localhosts import update_localhost_whitelisted

            success = update_localhost_whitelisted(ip_address, whitelisted)

            if success:
                response.content_type = "application/json"
                log_info(
                    logger,
                    f"[INFO] Updated whitelisted to {whitelisted} for IP address: {ip_address}",
                )
                return {
                    "success": True,
                    "ip_address": ip_address,
                    "whitelisted": whitelisted,
                }
            else:
                log_warn(
                    logger,
                    f"[WARN] Failed to update whitelisted for IP address: {ip_address}",
                )
                response.status = 404
                return {
                    "success": False,
                    "error": f"No local host found with IP address: {ip_address}",
                }

        except Exception as e:
            log_error(
                logger,
                f"[ERROR] Failed to update whitelisted for IP address {ip_address}: {e}",
            )
            response.status = 500
            return {"success": False, "error": str(e)}

    @app.route("/api/localhosts", method=["GET"])
    def localhosts():
        """
        API endpoint to get all local hosts.

        Returns:
            JSON array containing all local hosts.
        """
        logger = logging.getLogger(__name__)

        try:
            # Use the existing function to get all localhosts
            localhosts_data = get_localhosts_all()

            if not localhosts_data:
                log_warn(logger, "[WARN] No local hosts found in the database")
                localhosts_data = []
            body = json.dumps(localhosts_data, indent=2)
            etag = f'"localhosts-{hashlib.sha256(body.encode("utf-8")).hexdigest()}"'
            response.set_header("ETag", etag)
            if etag_matches(request.headers.get("If-None-Match"), etag):
                response.status = 304
                return ""
            response.content_type = "application/json"
            log_info(
                logger,
                f"[INFO] Fetched {len(localhosts_data)} local hosts successfully",
            )
            return body

        except Exception as e:
            log_error(logger, f"[ERROR] Failed to fetch local hosts: {e}")
            response.status = 500
            return {"error": str(e)}

    @app.route("/api/localhosts/<ip_address>", method=["PUT"])
    def modify_localhost(ip_address):
        """
        API endpoint to update properties of an existing localhost device.
        Now accepts 'mac_address' in the request body.
        """
        logger = logging.getLogger(__name__)

        if request.method == "PUT":
            identifier = ip_address
            data = request.json
            if not isinstance(data, dict):
                log_warn(logger, "[WARN] Host update requires a JSON object")
                response.status = 400
                return {"error": "Request body must be a JSON object"}
            mac_address = data.get("mac_address")
            ip_address = data.get(
                "ip_address", identifier
            )  # Allow updating IP address if provided
            ip6_address = data.get("ip6_address")
            alert_if_offline = data.get("alert_if_offline")
            domain_name = data.get("domain_name")

            try:
                fields = {
                    argument: data[field]
                    for field, argument in (
                        ("local_description", "description"),
                        ("icon", "icon"),
                        ("management_link", "management_link"),
                        ("mac_address", "mac_address"),
                        ("docker_host", "docker_host"),
                        ("upstream_devices", "upstream_devices"),
                    )
                    if field in data
                }
                classify_localhost(
                    ip_address,
                    identifier=identifier,
                    **fields,
                )

                optional_updates = []
                if ip6_address is not None:
                    optional_updates.append(
                        (
                            "ip6_address",
                            lambda: update_localhost_ip6_address(
                                ip_address, ip6_address
                            ),
                        )
                    )
                if alert_if_offline is not None:
                    optional_updates.append(
                        (
                            "alert_if_offline",
                            lambda: update_localhost_alert_if_offline(
                                ip_address, alert_if_offline
                            ),
                        )
                    )
                if domain_name is not None:
                    optional_updates.append(
                        (
                            "domain_name",
                            lambda: update_localhost_domain_name(
                                ip_address, domain_name
                            ),
                        )
                    )

                for field, update in optional_updates:
                    result = update()
                    if result is True:
                        continue
                    response.status = 404 if result is False else 500
                    return {
                        "error": (
                            f"Host update failed for {field}; "
                            "some other fields may already have been saved"
                        ),
                        "partial_update": True,
                    }

                response.content_type = "application/json"
                log_info(
                    logger, f"Updated local host: {ip_address} (MAC: {mac_address})"
                )
                return {"message": "Local host updated successfully"}
            except ValueError as e:
                log_warn(logger, f"[WARN] Invalid host update: {e}")
                response.status = 400
                return {"error": str(e)}
            except LookupError as e:
                log_warn(logger, f"[WARN] Host update target not found: {e}")
                response.status = 404
                return {"error": str(e)}
            except Exception as e:
                log_error(logger, f"Error updating local host: {e}")
                response.status = 500
                return {"error": str(e)}

    @app.route("/api/localhosts/<ip_address>", method=["DELETE"])
    def delete_localhost(ip_address):
        """
        API endpoint to delete a local host by its IP address.

        Args:
            ip_address: The IP address of the local host to delete.

        Returns:
            JSON object indicating success or failure.
        """
        logger = logging.getLogger(__name__)

        try:
            deleted = delete_localhost_database(ip_address)
            if deleted is None:
                response.status = 500
                return {"error": "Failed to delete local host and related records"}
            if not deleted:
                response.status = 404
                return {"error": f"No local host found with IP address: {ip_address}"}
            # Delete the local host with the specified IP address
            response.content_type = "application/json"
            log_info(logger, f"[INFO] Deleted local host with IP address: {ip_address}")
            return {
                "message": f"Local host with IP address {ip_address} deleted successfully"
            }
        except Exception as e:
            log_error(
                logger,
                f"[ERROR] Error deleting local host with IP address {ip_address}: {e}",
            )
            response.status = 500
            return {"error": str(e)}
        except Exception as e:
            log_error(
                logger,
                f"[ERROR] Unexpected error deleting local host with IP address {ip_address}: {e}",
            )
            response.status = 500
            return {"error": str(e)}

    @app.route("/api/localhosts/<ip_address>", method=["GET"])
    def get_localhost(ip_address):
        """
        API endpoint to get information for a single local host by IP address.

        Args:
            ip_address: The IP address of the local host to retrieve.

        Returns:
            JSON object containing the local host's details or an error message.
        """
        logger = logging.getLogger(__name__)

        try:
            # Call the database function to get the localhost details
            host_record = get_localhost_by_ip(ip_address)

            if host_record:
                # Ensure it's a properly formatted dictionary with all fields
                localhost_dict = {
                    "ip_address": host_record[0],
                    "mac_address": host_record[3],
                    "mac_vendor": host_record[4],
                    "dhcp_hostname": host_record[5],
                    "dns_hostname": host_record[6],
                    "os_fingerprint": host_record[7],
                    "lease_hostname": host_record[8],
                    "lease_hwaddr": host_record[9],
                    "lease_clientid": host_record[10],
                    "acknowledged": host_record[11],
                    "tags": host_record[14] if host_record[14] else [],
                    "threat_score": host_record[15],
                    "alerts_enabled": host_record[16],
                    "management_link": host_record[17],
                    "original_flow": host_record[2],
                    "icon": host_record[13],
                    "local_description": host_record[12],
                    "first_seen": host_record[1],
                    "last_seen": host_record[18],
                    "last_dhcp_discover": host_record[19],
                    "whitelisted": host_record[20],
                    "total_packets_src": host_record[21],
                    "total_packets_dst": host_record[22],
                    "total_bytes_src": host_record[23],
                    "total_bytes_dst": host_record[24],
                    "ip6_address": host_record[25],
                    "alert_if_offline": host_record[26],
                    "domain_name": host_record[27],
                    "docker_host": host_record[28],
                    "upstream_devices": host_record[29],
                }
                add_connected_network_details([localhost_dict])

                response.content_type = "application/json"
                log_info(
                    logger,
                    f"[INFO] Fetched local host details for IP address: {ip_address}",
                )
                return json.dumps(localhost_dict, indent=2)
            else:
                log_warn(
                    logger, f"[WARN] No local host found for IP address: {ip_address}"
                )
                response.status = 404
                return {"error": f"No local host found for IP address: {ip_address}"}

        except Exception as e:
            log_error(
                logger,
                f"[ERROR] Failed to fetch local host for IP address {ip_address}: {e}",
            )
            response.status = 500
            return {"error": str(e)}

    @app.route("/api/localhosts/<ip_address>/alerts-enabled", method=["PUT"])
    def toggle_localhost_alerts(ip_address):
        """
        API endpoint to toggle the alerts_enabled flag for a specific local host.

        Args:
            ip_address: The IP address of the local host to update.

        Request body:
            {
                "alerts_enabled": true|false  (Boolean value to enable/disable alerts)
            }

        Returns:
            JSON object indicating success or failure.
        """
        logger = logging.getLogger(__name__)

        try:
            # Parse request body
            data = request.json
            if not data or "alerts_enabled" not in data:
                response.status = 400
                return {
                    "success": False,
                    "error": "Missing required field: alerts_enabled",
                }

            # Get the alerts_enabled value
            alerts_enabled = bool(data["alerts_enabled"])

            # Call the database function to update the alerts_enabled flag
            from src.database.localhosts import update_localhost_alerts_enabled

            success = update_localhost_alerts_enabled(ip_address, alerts_enabled)

            if success:
                response.content_type = "application/json"
                log_info(
                    logger,
                    f"[INFO] Updated alerts_enabled to {alerts_enabled} for IP address: {ip_address}",
                )
                return {
                    "success": True,
                    "ip_address": ip_address,
                    "alerts_enabled": alerts_enabled,
                }
            else:
                log_warn(
                    logger,
                    f"[WARN] Failed to update alerts_enabled for IP address: {ip_address}",
                )
                response.status = 404
                return {
                    "success": False,
                    "error": f"No local host found with IP address: {ip_address}",
                }

        except Exception as e:
            log_error(
                logger,
                f"[ERROR] Failed to update alerts_enabled for IP address {ip_address}: {e}",
            )
            response.status = 500
            return {"success": False, "error": str(e)}

    @app.route("/api/localhosts/<ip_address>/alert-if-offline", method=["PUT"])
    def toggle_localhost_alert_if_offline(ip_address):
        """
        API endpoint to toggle offline host alerting for a specific local host.

        Args:
            ip_address: The IP address of the local host to update.

        Request body:
            {
                "alert_if_offline": true|false
            }

        Returns:
            JSON object indicating success or failure.
        """
        logger = logging.getLogger(__name__)

        try:
            data = request.json
            if not data or "alert_if_offline" not in data:
                response.status = 400
                return {
                    "success": False,
                    "error": "Missing required field: alert_if_offline",
                }

            alert_if_offline = bool(data["alert_if_offline"])
            success = update_localhost_alert_if_offline(ip_address, alert_if_offline)
            if success is None:
                response.status = 500
                return {
                    "success": False,
                    "error": "Failed to update alert_if_offline",
                }

            if success:
                response.content_type = "application/json"
                log_info(
                    logger,
                    f"[INFO] Updated alert_if_offline to {alert_if_offline} for IP address: {ip_address}",
                )
                return {
                    "success": True,
                    "ip_address": ip_address,
                    "alert_if_offline": alert_if_offline,
                }

            log_warn(
                logger,
                f"[WARN] Failed to update alert_if_offline for IP address: {ip_address}",
            )
            response.status = 404
            return {
                "success": False,
                "error": f"No local host found with IP address: {ip_address}",
            }

        except Exception as e:
            log_error(
                logger,
                f"[ERROR] Failed to update alert_if_offline for IP address {ip_address}: {e}",
            )
            response.status = 500
            return {"success": False, "error": str(e)}

    @app.route("/api/localhosts/csv", method=["GET"])
    def dump_localhosts_csv():
        """
        API endpoint to dump the entire localhosts table as a CSV string with header columns.
        Does not send a file, just returns the CSV as plain text.
        """
        logger = logging.getLogger(__name__)
        try:
            from src.database.localhosts import get_localhosts_all

            localhosts_data = get_localhosts_all()

            if not localhosts_data or len(localhosts_data) == 0:
                response.content_type = "text/plain"
                return "No data found"

            # Use keys from the first dictionary as column headers
            columns = list(localhosts_data[0].keys())
            csv_lines = []
            csv_lines.append(",".join(columns))
            for row in localhosts_data:
                csv_row = []
                for col in columns:
                    value = row.get(col, "")
                    if value is None:
                        csv_row.append("")
                    else:
                        s = str(value)
                        if "," in s or '"' in s:
                            s = '"' + s.replace('"', '""') + '"'
                        csv_row.append(s)
                csv_lines.append(",".join(csv_row))
            csv_content = "\n".join(csv_lines)

            response.content_type = "text/plain"
            return csv_content

        except Exception as e:
            log_error(logger, f"[ERROR] Failed to dump localhosts table to CSV: {e}")
            response.status = 500
            return "Error generating CSV: " + str(e)

    @app.route("/api/localhosts/domains", method=["GET"])
    def dump_localhosts_domains():
        """
        API endpoint to export every site client that has a domain name assigned.

        Returns plain text, one host per line, in the format:
            ip_address,domain_name,86400

        The trailing value is a fixed TTL (86400 seconds / 24 hours). Hosts without
        a domain name set are omitted.
        """
        logger = logging.getLogger(__name__)
        try:
            localhosts_data = get_localhosts_all()

            ttl = 86400
            lines = []
            for row in localhosts_data:
                ip_address = row.get("ip_address")
                domain_name = row.get("domain_name")
                if not ip_address or not domain_name:
                    continue
                lines.append(f"{ip_address},{domain_name},{ttl}")

            response.content_type = "text/plain"
            log_info(
                logger,
                f"[INFO] Exported {len(lines)} localhost domain name mappings",
            )
            return "\n".join(lines)

        except Exception as e:
            log_error(logger, f"[ERROR] Failed to export localhost domain names: {e}")
            response.status = 500
            return "Error generating domain name list: " + str(e)
