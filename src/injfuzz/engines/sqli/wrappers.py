"""Breakout prefixes per context, widened by aggressiveness.

A "prefix" is the text that escapes the current syntactic position so that a
following ` OR <cond>` (or `; <stmt>`) becomes valid. e.g. for a single-quoted
string value the prefix is `'`; for `id IN ('a','b')` it is `'x')`.
"""

from typing import List


def _tiered(minimal: List[str], normal_extra: List[str],
            exhaustive_extra: List[str], aggressive: str) -> List[str]:
    """Cumulative tiers: normal includes minimal; exhaustive includes both."""
    result = list(minimal)
    if aggressive in ("normal", "exhaustive"):
        result += normal_extra
    if aggressive == "exhaustive":
        result += exhaustive_extra
    return result


def where_string(aggressive: str) -> List[str]:
    return _tiered(["'"], ['"', "')", '")'], ["'))", '"))', "`"], aggressive)


def where_numeric(aggressive: str) -> List[str]:
    # Leading value tokens; ` OR <cond>` is appended after a space.
    return _tiered(["1"], ["0", "1)", "-1"], ["1))", "0)"], aggressive)


def where_parenthesized(aggressive: str) -> List[str]:
    return _tiered(["1)", "')"], ["1))", "'))"], ['")', '"))'], aggressive)


def in_list_string(aggressive: str) -> List[str]:
    return _tiered(["'x')"], ["')", "'x'))"], ["'))"], aggressive)


def in_list_numeric(aggressive: str) -> List[str]:
    return _tiered(["1)"], ["1))"], ["0)"], aggressive)


def like_pattern(aggressive: str) -> List[str]:
    return _tiered(["%'"], ["%')", "%'))"], ['%"', '%")'], aggressive)


def json_string(aggressive: str) -> List[str]:
    # JSON-context breakouts: the leading quote is already backslash-escaped.
    return _tiered(['\\"'], ['\\")', '\\"}'], ['\\"))'], aggressive)


def stacked(aggressive: str) -> List[str]:
    return _tiered(["'", "1"], ['"', ")", "')", '")', ""], ["1)", "`"], aggressive)


def generic(aggressive: str) -> List[str]:
    return _tiered(
        ["'", '"'],
        ["`", "')", '")', ")", ";"],
        ["'))", '"))', "`)", ");", "));"],
        aggressive,
    )
