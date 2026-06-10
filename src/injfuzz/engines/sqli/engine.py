"""The SQL injection engine: ties contexts, techniques and DBMS facts together."""

from typing import List

from injfuzz.core.engine import InjectionEngine
from injfuzz.core.models import GenRequest, GenResult, Payload, TECHNIQUES
from injfuzz.core.ordering import finalize
from injfuzz.engines.sqli import contexts, primitives
from injfuzz.engines.sqli import techniques as tech


# Static limitations surfaced in notes.md/metadata.json for every run.
_LIMITATIONS = [
    "Strict identifier-only slots usually cannot be broken out of.",
    "ASC/DESC-only direction slots generally cannot execute a delay primitive.",
    "Async/background and cached queries hide timing differences.",
    "Prepared statements that bind only safe values are not injectable.",
    "Blocked or permission-restricted delay functions defeat time-based tests.",
    "Unreachable execution paths never run the payload.",
    "WAF-normalized or filtered input may neutralize payloads.",
    "Custom SQL dialect behavior may differ from these templates.",
]


class SqliEngine(InjectionEngine):
    name = "sqli"
    help = "Generate context-aware SQL injection fuzzlists."

    def list_dbs(self) -> List[str]:
        return list(primitives.SUPPORTED_DBS)

    def list_contexts(self) -> List[str]:
        return list(contexts.CONTEXTS)

    def list_techniques(self) -> List[str]:
        return list(TECHNIQUES)

    def _effective_dbs(self, dbs: List[str]) -> List[str]:
        """`unknown` expands to every supported family; otherwise keep as given."""
        if "unknown" in dbs:
            return [d for d in primitives.SUPPORTED_DBS if d != "unknown"]
        return dbs

    def generate(self, request: GenRequest) -> GenResult:
        effective_dbs = self._effective_dbs(request.dbs)

        raw: List[Payload] = []
        for context in request.contexts:
            for db in effective_dbs:
                for payload in contexts.build(context, db, request.delay,
                                              request.aggressive, request.columns):
                    if tech.keep(request.technique, payload.technique):
                        raw.append(payload)

        payloads = finalize(raw, request.encoding)

        # Coverage: which requested contexts ended up with a time-based payload.
        contexts_with_time = {p.context for p in payloads if p.time_based}
        time_contexts = [c for c in request.contexts if c in contexts_with_time]
        fallback_contexts = [c for c in request.contexts if c not in contexts_with_time]

        warnings = self._build_warnings(request, effective_dbs)

        return GenResult(
            request=request,
            payloads=payloads,
            limitations=list(_LIMITATIONS),
            time_contexts=time_contexts,
            fallback_contexts=fallback_contexts,
            warnings=warnings,
        )

    def _build_warnings(self, request: GenRequest, effective_dbs: List[str]) -> List[str]:
        warnings: List[str] = []

        unverified = [d for d in effective_dbs if not primitives.is_verified(d)]
        if unverified:
            warnings.append(
                "Payloads for these DBMS are NOT source-verified and may need manual "
                "adjustment: %s." % ", ".join(unverified))

        families = {primitives.family(d) for d in effective_dbs}
        if "mssql" in families:
            warnings.append(
                "MSSQL/Sybase: WAITFOR is a statement, so inline (in-WHERE) timing uses a "
                "resource-heavy sysusers cross-join; WAITFOR itself appears only in the "
                "stacked_query context.")
        if "sqlite" in families:
            warnings.append(
                "SQLite has no sleep function; timing relies on a heavy RANDOMBLOB hash, "
                "and no ORDER BY time vector is offered (none source-verified).")

        time_heavy = {"mssql", "sqlite", "db2", "firebird", "teradata"} & families
        if time_heavy:
            warnings.append(
                "Heavy-query delays can load the target DB noticeably; tune --delay and "
                "avoid running them at scale.")

        return warnings
