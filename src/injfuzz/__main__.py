"""Allow `python -m injfuzz` to behave like the installed `injfuzz` command."""

from injfuzz.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
