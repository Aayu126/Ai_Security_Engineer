"""
Safe secret redaction utility to prevent sensitive credentials from leaking into logs or reports.
"""


def mask_secret(secret: str) -> str:
    """
    Redact a secret string to ensure sensitive material is never leaked.
    Example: 'AKIA_SAMPLE_KEY_STRING' -> 'AKIA************RING'
    """
    if not secret:
        return ""
    length = len(secret)
    if length <= 6:
        return "*" * length
    if length <= 12:
        return secret[:2] + ("*" * (length - 4)) + secret[-2:]
    return secret[:4] + ("*" * (length - 8)) + secret[-4:]
