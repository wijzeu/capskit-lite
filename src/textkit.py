def squash(text):
    """Collapse runs of whitespace into one space."""
    return " ".join(text.split())


def token_count(text):
    return len(text.split())


def tail_token(text):
    parts = text.split()
    return parts[-1] if parts else ""


def head_token(text):
    parts = text.split()
    return parts[0] if parts else ""
