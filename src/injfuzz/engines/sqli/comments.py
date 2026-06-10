"""Comment terminators used to swallow the trailing part of the original query.

`-- -` works on every supported DBMS (-- to end-of-line; the trailing `-` only
matters for MySQL, which requires a whitespace/char after `--`). `#` is a MySQL
extra. `/**/` is NOT a line terminator, so it is never used to *end* a payload.
"""

from typing import List

from injfuzz.engines.sqli import primitives as P


def comment_styles(db: str, aggressive: str) -> List[str]:
    fam = P.family(db)
    if aggressive == "exhaustive" and fam == "mysql":
        return ["-- -", "#"]
    # `-- -` is the safe universal default for every family.
    return ["-- -"]
