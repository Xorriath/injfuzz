"""Technique selection / filtering.

`auto` and `all` keep every applicable payload (ordering.py then sorts them
highest-confidence first). A specific technique keeps only payloads tagged with
it; `error` is treated as a superset of `syntax` since the probe payloads that
trigger DB errors are the same quote/parenthesis probes.
"""

from injfuzz.core.models import TECHNIQUES  # noqa: F401  (re-exported for the engine)


def keep(requested: str, technique: str) -> bool:
    if requested in ("auto", "all"):
        return True
    if requested == "error":
        return technique in ("error", "syntax")
    return technique == requested
