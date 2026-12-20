import ipaddress
import logging

from src.utils.ignorelist import matches_ignorelist_flow
from src.utils.locallogging import log_error, log_warn
from src.utils.network import is_ip_in_range


def tag_ignorelist(record, ignorelist_entries, matched_ignorelist_ids=None):
    """
    Check if a single record matches any ignorelist entry.

    Args:
        record: A single flow record
        ignorelist_entries: List of ignorelist entries from src.database
        matched_ignorelist_ids: Optional set receiving every matching rule ID

    Returns:
        str or None: Tag string if the record matches an ignorelist entry, None otherwise
    """

    if not ignorelist_entries:
        return None

    tag = None
    for (
        ignorelist_id,
        ignorelist_src_ip,
        ignorelist_dst_ip,
        ignorelist_dst_port,
        ignorelist_protocol,
    ) in ignorelist_entries:

        if matches_ignorelist_flow(
            record,
            ignorelist_src_ip,
            ignorelist_dst_ip,
            ignorelist_dst_port,
            ignorelist_protocol,
        ):
            if tag is None:
                tag = f"IgnoreList;IgnoreList_{ignorelist_id};"
            if matched_ignorelist_ids is None:
                return tag
            matched_ignorelist_ids.add(ignorelist_id)
    return tag


def tag_broadcast(record, broadcast_addresses):
    """
    Tag flows where the source or destination IP matches broadcast addresses of LOCAL_NETWORKS.

    Args:
        record: Flow record to check
        broadcast_addresses: List or set of broadcast addresses

    Returns:
        str or None: "Broadcast;" if a match is found, None otherwise
    """
    logger = logging.getLogger(__name__)

    if ipaddress.ip_address(record["src_ip"]).version == 6:
        return None

    if not broadcast_addresses:
        log_warn(logger, "[WARN] No broadcast addresses found for LOCAL_NETWORKS")
        return None

    if (
        record["src_ip"] in broadcast_addresses
        or record["dst_ip"] in broadcast_addresses
    ):
        return "Broadcast;"
    else:
        return None


def tag_multicast(record):
    """
    Tag flows whose destination is IPv4 or IPv6 multicast.

    Args:
        record: Flow record to check

    Returns:
        str or None: "Multicast;" if destination IP is multicast, None otherwise
    """
    logger = logging.getLogger(__name__)

    try:
        if ipaddress.ip_address(record["dst_ip"]).is_multicast:
            return "Multicast;"
        return None

    except ValueError as e:
        log_error(logger, f"[ERROR] Invalid IP address format in record: {e}")
        return None


def tag_linklocal(record, link_local_range):
    """
    Tag flows where either source or destination IP is in link-local range (169.254.0.0/16).

    Args:
        record: Flow record to check

    Returns:
        str: "LinkLocal;" if either IP is in link-local range, None otherwise
    """
    logger = logging.getLogger(__name__)

    try:
        # Link-local address range

        # Check if source IP is in link-local range
        if is_ip_in_range(record["src_ip"], link_local_range):
            return "LinkLocal;"

        # Check if destination IP is in link-local range
        if is_ip_in_range(record["dst_ip"], link_local_range):
            return "LinkLocal;"

        return None

    except Exception as e:
        log_error(logger, f"[ERROR] Error checking for link-local address: {e}")
        return None


def tag_custom(record, tag_entries):
    """
    Apply custom tags to flows based on matching criteria similar to ignorelisting.

    Args:
        record: Flow record to check
        tag_entries: List of tag entries in format [tag_name, tag_src_ip, tag_dst_ip, tag_dst_port, tag_protocol]

    Returns:
        str: Custom tags to be applied or None if no matches
    """
    logger = logging.getLogger(__name__)

    if not tag_entries:
        return None

    applied_tags = []

    for tag_name, tag_src_ip, tag_dst_ip, tag_dst_port, tag_protocol in tag_entries:
        try:
            # Check for matches using wildcard pattern similar to ignorelist
            src_match = (
                tag_src_ip == record["src_ip"]
                or tag_src_ip == record["dst_ip"]
                or tag_src_ip == "*"
            )
            dst_match = (
                tag_dst_ip == record["dst_ip"]
                or tag_dst_ip == record["src_ip"]
                or tag_dst_ip == "*"
            )

            # JSON decodes quoted ports as strings, while flow records use integers.
            if tag_dst_port == "*":
                port_match = True
            elif isinstance(tag_dst_port, bool):
                port_match = False
            elif isinstance(tag_dst_port, int):
                port_match = tag_dst_port in (
                    record["src_port"],
                    record["dst_port"],
                )
            elif isinstance(tag_dst_port, str) and tag_dst_port.isdigit():
                numeric_port = int(tag_dst_port)
                port_match = numeric_port in (
                    record["src_port"],
                    record["dst_port"],
                )
            else:
                port_match = False

            # Protocol check - handle string conversion for wildcard
            protocol_match = (
                tag_protocol == "*" or int(tag_protocol) == record["protocol"]
            )

            # If all criteria match, add the tag
            if src_match and dst_match and port_match and protocol_match:
                applied_tags.append(f"{tag_name};")
                # log_info(logger, f"[INFO] Custom tag '{tag_name}' applied to flow: {record['src_ip']} -> {record['dst_ip']}:{record['dst_port']}")

        except (ValueError, KeyError, TypeError) as e:
            log_error(logger, f"[ERROR] Error applying custom tag: {e}")

    # Return all matched tags as a single string
    if applied_tags:
        return "".join(applied_tags)
    return None


def apply_tags(
    record,
    ignorelist_entries,
    broadcast_addresses,
    tag_entries,
    config_dict,
    link_local_range,
    matched_ignorelist_ids=None,
):
    """
    Apply multiple tagging functions to one or more rows. For each row, append the tag to the tags position.

    Args:
        record: Flow record to tag
        ignorelist_entries: List of ignorelist entries from the database
        broadcast_addresses: Set of broadcast addresses
        tag_entries: List of custom tag entries
        matched_ignorelist_ids: Optional set receiving every matching rule ID

    Returns:
        record: Updated record with tags
    """
    # Initialize tags if not present
    if "tags" not in record:
        record["tags"] = ""

    # Apply existing tags
    if ignorelist_entries:
        ignorelist_tag = tag_ignorelist(
            record, ignorelist_entries, matched_ignorelist_ids
        )
        if ignorelist_tag:
            record["tags"] += f"{ignorelist_tag}"

    broadcast_tag = tag_broadcast(record, broadcast_addresses)
    if broadcast_tag:
        record["tags"] += f"{broadcast_tag}"

    multicast_tag = tag_multicast(record)
    if multicast_tag:
        record["tags"] += f"{multicast_tag}"

    linklocal_tag = tag_linklocal(record, link_local_range)
    if linklocal_tag:
        record["tags"] += f"{linklocal_tag}"

    if config_dict.get("AlertOnCustomTags", 0) > 0:
        # Apply custom tags
        if tag_entries:
            custom_tags = tag_custom(record, tag_entries)
            if custom_tags:
                record["tags"] += custom_tags

    return record
