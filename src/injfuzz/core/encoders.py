"""Output encodings for payloads.

raw               : payload unchanged
urlencode         : percent-encode everything that is not strictly safe so that
                    reserved characters also encode (& -> %26, ' -> %27, space -> %20)
double-urlencode  : urlencode applied twice
json-escape       : escape so the payload is safe inside a JSON string value
                    (" -> \", \\ -> \\\\, etc.) without surrounding quotes
all               : raw + every other encoding, deduplicated, order preserved
"""

import json
from urllib.parse import quote
from typing import List


def _urlencode(text: str) -> str:
    # safe='' so reserved characters such as & / = ? also get percent-encoded.
    return quote(text, safe="")


def _double_urlencode(text: str) -> str:
    return _urlencode(_urlencode(text))


def _json_escape(text: str) -> str:
    # json.dumps wraps the value in quotes; strip them to get just the escaped body.
    dumped = json.dumps(text)
    return dumped[1:-1]


_SINGLE = {
    "raw": lambda t: t,
    "urlencode": _urlencode,
    "double-urlencode": _double_urlencode,
    "json-escape": _json_escape,
}


def encode(text: str, mode: str) -> List[str]:
    """Return the encoded variants of `text` for the given mode.

    Returns a list because the "all" mode expands one payload into several.
    """
    if mode == "all":
        variants = [text, _urlencode(text), _double_urlencode(text), _json_escape(text)]
        # Deduplicate while preserving order (raw first).
        seen = set()
        ordered = []
        for variant in variants:
            if variant not in seen:
                seen.add(variant)
                ordered.append(variant)
        return ordered

    func = _SINGLE.get(mode)
    if func is None:
        raise ValueError("unknown encoding mode: %s" % mode)
    return [func(text)]
