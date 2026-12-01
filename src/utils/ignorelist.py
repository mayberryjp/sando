def matches_ignorelist_flow(record, src_ip, dst_ip, dst_port, protocol):
    """Match a directed service rule or its replies, preserving endpoint pairing."""
    forward = (
        (src_ip == "*" or src_ip == record["src_ip"])
        and (dst_ip == "*" or dst_ip == record["dst_ip"])
        and (dst_port == "*" or dst_port == record["dst_port"])
    )
    reply = (
        (src_ip == "*" or src_ip == record["dst_ip"])
        and (dst_ip == "*" or dst_ip == record["src_ip"])
        and (dst_port == "*" or dst_port == record["src_port"])
    )
    return (forward or reply) and (
        protocol == "*" or int(protocol) == record["protocol"]
    )


def build_ignorelist_flow_filter(
    src_ip, dst_ip, dst_port, protocol, *, flow_json=False
):
    """Build the same service/reply predicate for stored flows or alert flow JSON."""
    columns = (
        tuple(f"json_extract(flow, '$[{index}]')" for index in range(5))
        if flow_json
        else ("src_ip", "dst_ip", "src_port", "dst_port", "protocol")
    )
    branches = []
    params = []
    for source, destination, port in (
        (columns[0], columns[1], columns[3]),
        (columns[1], columns[0], columns[2]),
    ):
        conditions = []
        for column, value in ((source, src_ip), (destination, dst_ip)):
            if value != "*":
                conditions.append(f"{column} = ?")
                params.append(value)
        if dst_port != "*":
            conditions.append(f"CAST({port} AS TEXT) = ?")
            params.append(str(dst_port))
        branches.append("(" + (" AND ".join(conditions) or "1=1") + ")")
    predicate = "(" + " OR ".join(branches) + ")"
    if protocol != "*":
        predicate += f" AND CAST({columns[4]} AS TEXT) = ?"
        params.append(str(protocol))
    return predicate, params
