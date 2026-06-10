"""Command-line interface for injfuzz.

    injfuzz --list-dbs | --list-contexts | --list-techniques | --list-engines
    injfuzz sqli --db mysql --context where_string --technique auto --delay 5 --out payloads.txt

The tool only writes payload files. It never sends requests, scans, or exploits.
"""

import argparse
import sys
from typing import List, Optional

from injfuzz.core import output, registry
from injfuzz.core.engine import InjectionEngine
from injfuzz.core.models import AGGRESSIVENESS, GenRequest


def _parse_csv(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _add_engine_subparser(subparsers, engine: InjectionEngine) -> None:
    parser = subparsers.add_parser(engine.name, help=engine.help, description=engine.help)
    parser.add_argument(
        "--db", default="unknown",
        help="DBMS, single or comma-separated (e.g. mysql or mysql,mssql). "
             "'unknown' expands to all supported families. Default: unknown.")
    parser.add_argument(
        "--context", required=False,
        help="Injection context(s), single or comma-separated. See --list-contexts.")
    parser.add_argument(
        "--technique", default="auto", choices=engine.list_techniques(),
        help="Technique to emit. Default: auto.")
    parser.add_argument("--delay", type=int, default=5,
                        help="Delay in seconds for time-based payloads. Default: 5.")
    parser.add_argument("--aggressive", default="normal", choices=AGGRESSIVENESS,
                        help="Breadth of variants. Default: normal.")
    parser.add_argument("--columns", type=int, default=None,
                        help="INSERT/UPDATE only: sweep 1..N trailing columns for the "
                             "column-completion payloads (uses NULL/'' fillers). "
                             "Default: derived from --aggressive (1/2/3).")

    encoding = parser.add_mutually_exclusive_group()
    encoding.add_argument("--urlencode", action="store_const", const="urlencode",
                          dest="encoding", help="URL-encode payloads (& -> %%26).")
    encoding.add_argument("--double-urlencode", action="store_const",
                          const="double-urlencode", dest="encoding",
                          help="URL-encode payloads twice.")
    encoding.add_argument("--json-escape", action="store_const", const="json-escape",
                          dest="encoding", help="Escape payloads for a JSON string value.")
    encoding.add_argument("--all-encodings", action="store_const", const="all",
                          dest="encoding", help="Emit raw plus every encoding variant.")
    parser.set_defaults(encoding="raw")

    parser.add_argument("--out", help="Output file for payloads (one per line).")
    parser.add_argument("--no-notes", action="store_true",
                        help="Do not write notes.md beside --out.")
    parser.add_argument("--no-metadata", action="store_true",
                        help="Do not write metadata.json beside --out.")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="injfuzz",
        description="Context-aware injection fuzzlist generator. "
                    "Generates payload files only — never sends traffic.")
    parser.add_argument("--list-engines", action="store_true",
                        help="List available injection engines.")
    parser.add_argument("--list-dbs", action="store_true",
                        help="List supported DBMS for the engine (default: sqli).")
    parser.add_argument("--list-contexts", action="store_true",
                        help="List supported contexts for the engine (default: sqli).")
    parser.add_argument("--list-techniques", action="store_true",
                        help="List supported techniques for the engine (default: sqli).")

    subparsers = parser.add_subparsers(dest="engine", metavar="ENGINE")
    for name in registry.engine_names():
        _add_engine_subparser(subparsers, registry.get_engine(name))
    return parser


def _print_list(title: str, items: List[str]) -> None:
    print(title)
    for item in items:
        print("  %s" % item)


def _handle_lists(args, parser: argparse.ArgumentParser) -> Optional[int]:
    """Handle the --list-* flags. Returns an exit code if one was handled."""
    if args.list_engines:
        _print_list("engines:", registry.engine_names())
        return 0

    if args.list_dbs or args.list_contexts or args.list_techniques:
        # List flags default to the sqli engine unless a subcommand was given.
        engine_name = args.engine if args.engine else "sqli"
        engine = registry.get_engine(engine_name)
        if args.list_dbs:
            _print_list("dbs:", engine.list_dbs())
        if args.list_contexts:
            _print_list("contexts:", engine.list_contexts())
        if args.list_techniques:
            _print_list("techniques:", engine.list_techniques())
        return 0

    return None


def _validate(values: List[str], allowed: List[str], label: str,
              parser: argparse.ArgumentParser) -> None:
    for value in values:
        if value not in allowed:
            parser.error("unknown %s: %r (see --list-%ss)" % (label, value, label))


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    handled = _handle_lists(args, parser)
    if handled is not None:
        return handled

    if args.engine is None:
        parser.print_help()
        return 1

    engine = registry.get_engine(args.engine)

    if not args.out:
        parser.error("--out is required to generate payloads")
    if not args.context:
        parser.error("--context is required (see --list-contexts)")

    dbs = _parse_csv(args.db)
    contexts = _parse_csv(args.context)
    if not dbs:
        parser.error("--db must name at least one DBMS")
    if not contexts:
        parser.error("--context must name at least one context")
    _validate(dbs, engine.list_dbs(), "db", parser)
    _validate(contexts, engine.list_contexts(), "context", parser)
    if args.delay < 0:
        parser.error("--delay must be >= 0")
    if args.columns is not None and args.columns < 1:
        parser.error("--columns must be >= 1")

    request = GenRequest(
        engine=engine.name,
        dbs=dbs,
        contexts=contexts,
        technique=args.technique,
        delay=args.delay,
        aggressive=args.aggressive,
        encoding=args.encoding,
        columns=args.columns,
    )
    result = engine.generate(request)

    output.write_payloads(args.out, result)
    print("wrote %d payloads -> %s" % (len(result.payloads), args.out))
    if not args.no_notes:
        notes_path = output.write_notes(args.out, result)
        print("wrote notes      -> %s" % notes_path)
    if not args.no_metadata:
        meta_path = output.write_metadata(args.out, result)
        print("wrote metadata   -> %s" % meta_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
