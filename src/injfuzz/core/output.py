"""Write payloads.txt, notes.md and metadata.json beside the chosen --out file."""

import json
import os
from typing import List

from injfuzz.core.models import GenResult


def _sibling(out_path: str, name: str) -> str:
    directory = os.path.dirname(os.path.abspath(out_path))
    return os.path.join(directory, name)


def write_payloads(out_path: str, result: GenResult) -> None:
    """One payload per line, no comments, already deduped/ordered."""
    lines = [p.text for p in result.payloads]
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
        if lines:
            handle.write("\n")


def write_notes(out_path: str, result: GenResult) -> str:
    """Human-readable notes.md describing coverage and limitations."""
    req = result.request
    path = _sibling(out_path, "notes.md")
    md: List[str] = []
    md.append("# injfuzz notes")
    md.append("")
    md.append("Generated payloads for **manual** testing only. This tool does not")
    md.append("send requests, scan, or exploit. Load `%s` into Burp Intruder/Repeater."
              % os.path.basename(out_path))
    md.append("")
    md.append("## Configuration")
    md.append("- Engine: `%s`" % req.engine)
    md.append("- DBMS: %s" % ", ".join("`%s`" % d for d in req.dbs))
    md.append("- Contexts: %s" % ", ".join("`%s`" % c for c in req.contexts))
    md.append("- Technique: `%s`" % req.technique)
    md.append("- Delay: `%s` seconds" % req.delay)
    md.append("- Encoding: `%s`" % req.encoding)
    md.append("- Aggressiveness: `%s`" % req.aggressive)
    if req.columns is not None:
        md.append("- Column-completion sweep: 1..`%s` (INSERT/UPDATE contexts)" % req.columns)
    md.append("")
    md.append("## Coverage")
    md.append("- Total payloads: %d" % len(result.payloads))
    md.append("- Time-based payloads: %d" % result.time_payload_count)
    md.append("- Fallback (non-time) payloads: %d" % result.fallback_payload_count)
    if result.time_contexts:
        md.append("- Contexts that received time payloads: %s"
                  % ", ".join("`%s`" % c for c in result.time_contexts))
    if result.fallback_contexts:
        md.append("- Contexts that required non-time fallbacks: %s"
                  % ", ".join("`%s`" % c for c in result.fallback_contexts))
    md.append("")

    if result.warnings:
        md.append("## Warnings")
        for warning in result.warnings:
            md.append("- %s" % warning)
        md.append("")

    md.append("## Limitations")
    md.append("This tool does **not** claim complete SQLi detection. Some cases")
    md.append("cannot be proven by static payload fuzzing alone:")
    for limitation in result.limitations:
        md.append("- %s" % limitation)
    md.append("")
    md.append("## Using the timing payloads in Burp")
    md.append("- Send the list through Intruder (Sniper) at the injection point.")
    md.append("- Sort results by the **Response received** / response-time column;")
    md.append("  a payload that adds ~%ss over the baseline indicates blind SQLi." % req.delay)
    md.append("- For boolean pairs, compare the responses to the `1=1` vs `1=2`")
    md.append("  variants of the same payload — a stable content-length difference")
    md.append("  is the signal.")
    md.append("")

    text = "\n".join(md) + "\n"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def write_metadata(out_path: str, result: GenResult) -> str:
    req = result.request
    path = _sibling(out_path, "metadata.json")
    data = {
        "tool": "injfuzz",
        "engine": req.engine,
        "dbms": req.dbs,
        "contexts": req.contexts,
        "techniques": [req.technique],
        "delay": req.delay,
        "aggressive": req.aggressive,
        "columns": req.columns,
        "encoding": req.encoding,
        "payload_count": len(result.payloads),
        "time_payload_count": result.time_payload_count,
        "fallback_payload_count": result.fallback_payload_count,
        "limitations": result.limitations,
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
    return path
