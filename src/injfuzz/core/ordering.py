"""Finalize raw engine output: apply encoding, order by technique, deduplicate.

This is shared by all engines so that "highest-confidence first" ordering and
order-preserving deduplication behave identically everywhere.
"""

from dataclasses import replace
from typing import List

from injfuzz.core.encoders import encode
from injfuzz.core.models import Payload, TECHNIQUE_ORDER


def _technique_rank(technique: str) -> int:
    try:
        return TECHNIQUE_ORDER.index(technique)
    except ValueError:
        return len(TECHNIQUE_ORDER)


def finalize(payloads: List[Payload], encoding: str) -> List[Payload]:
    """Encode, stable-sort by technique priority, then dedupe preserving order."""
    # 1. Expand each payload into its encoded variant(s).
    expanded: List[Payload] = []
    for payload in payloads:
        for text in encode(payload.text, encoding):
            expanded.append(replace(payload, text=text))

    # 2. Stable sort by technique priority. Stable => within a technique the
    #    engine's emission order (and thus aggressiveness tiers) is preserved.
    expanded.sort(key=lambda p: _technique_rank(p.technique))

    # 3. Deduplicate on the final text, keeping the first (highest-priority)
    #    occurrence.
    seen = set()
    out: List[Payload] = []
    for payload in expanded:
        if payload.text in seen:
            continue
        seen.add(payload.text)
        out.append(payload)
    return out
