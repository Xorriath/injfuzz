"""Shared data structures used by every injection engine.

These are deliberately injection-type-agnostic: an SQLi engine, a future NoSQLi
engine, etc. all speak in terms of GenRequest -> list[Payload] -> GenResult.
"""

from dataclasses import dataclass, field
from typing import List, Optional


# ---- Technique ordering (highest-confidence first) ------------------------
# Used to sort the final payload list. Lower index = emitted earlier.
TECHNIQUE_ORDER = [
    "time",
    "boolean",
    "error",
    "syntax",
    "sort_diff",
    "stacked",
    "union_probe",
]

# Techniques a user may request on the command line.
TECHNIQUES = ["auto", "all"] + TECHNIQUE_ORDER

AGGRESSIVENESS = ["minimal", "normal", "exhaustive"]

ENCODINGS = ["raw", "urlencode", "double-urlencode", "json-escape", "all"]


@dataclass(frozen=True)
class Payload:
    """A single generated payload plus the metadata we need for ordering/notes."""

    text: str
    technique: str          # one of TECHNIQUE_ORDER
    dbms: str               # which DBMS family produced it (or "generic")
    context: str            # which context produced it
    time_based: bool        # True if intended to cause a measurable delay


@dataclass
class GenRequest:
    """A fully-parsed generation request handed to an engine."""

    engine: str
    dbs: List[str]
    contexts: List[str]
    technique: str = "auto"
    delay: int = 5
    aggressive: str = "normal"
    encoding: str = "raw"
    # Column-completion depth for INSERT/UPDATE value contexts. None => derive
    # from aggressiveness. N => sweep 1..N trailing columns.
    columns: Optional[int] = None


@dataclass
class GenResult:
    """Everything needed to write payloads.txt, notes.md and metadata.json."""

    request: GenRequest
    payloads: List[Payload]
    limitations: List[str] = field(default_factory=list)
    # Contexts that received at least one time-based payload vs. those that
    # had to fall back to non-time techniques. Populated by the engine.
    time_contexts: List[str] = field(default_factory=list)
    fallback_contexts: List[str] = field(default_factory=list)
    # Free-form notes the engine wants surfaced (e.g. unverified DBMS warnings).
    warnings: List[str] = field(default_factory=list)

    @property
    def time_payload_count(self) -> int:
        return sum(1 for p in self.payloads if p.time_based)

    @property
    def fallback_payload_count(self) -> int:
        return sum(1 for p in self.payloads if not p.time_based)
