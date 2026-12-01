"""Recurring behavior templates, without host names, record IDs or labels."""
import hashlib
import re
from functools import lru_cache

VARIABLES = re.compile(
    r"(?<=users[\\/])[^\\/\s]+|(?<=/home/)[^/\s]+|"
    r"\b[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\b|"
    r"\b[a-z]+\.[a-z]+(?:-admin)?\b(?=['@\\\s])|"
    r"\b(?:[a-z0-9+/=]{50,}|0x[0-9a-f]+|\d+(?:[.:-]\d+)*)\b"
)


@lru_cache(maxsize=32768)
def signature(value):
    # Keep options, command names, and file extensions, abstract changing values.
    return hashlib.blake2s(VARIABLES.sub("~", value).encode(), digest_size=10).hexdigest()


def profile_keys(text, source, event_id):
    return signature(source + ":" + event_id + ":" + text), signature("launch:" + text.split("\n", 1)[0])
