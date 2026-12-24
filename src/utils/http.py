def etag_matches(if_none_match, etag):
    """Check If-None-Match using weak comparison for a generated ETag."""
    return if_none_match is not None and (
        if_none_match.strip() == "*"
        or any(
            candidate.strip() in (etag, "W/" + etag)
            for candidate in if_none_match.split(",")
        )
    )
