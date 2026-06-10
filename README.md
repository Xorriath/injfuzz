# injfuzz

**Context-aware injection fuzzlist generator.** Give it the likely injection
*context* (and optionally the DBMS) and it deterministically generates the set of
payloads that could plausibly work there — time-based first, then boolean,
error/syntax, sort-differential, stacked, and UNION probes as fallbacks.

It **only writes payload files** for manual testing in tools like Burp
Intruder/Repeater. It never sends requests, scans, or exploits anything.

SQL injection is implemented today. The architecture is built so NoSQLi, XPath,
LDAP and SSTI engines can be added later as `injfuzz <type> ...` subcommands.

## Why context-aware beats one universal list

A single mega-wordlist wastes requests and still misses cases, because the right
payload depends on *where* your input lands:

- An `ORDER BY` expression slot needs `(SELECT 1 FROM pg_sleep(5))`, not `' OR SLEEP(5)-- -`.
- An `ORDER BY` direction slot (`ASC`/`DESC` only) usually can't run a delay at
  all — you need sort-differential probes instead.
- A strict identifier slot needs breakout/identifier probes, not quoted booleans.
- **MSSQL can't run `WAITFOR` inline** in a `WHERE` clause (it's a statement, not
  an expression) — so inline timing has to use a heavy `sysusers` cross-join, and
  `WAITFOR` only appears in stacked-query contexts. A naive universal list emits
  `' OR WAITFOR ...`, which is a syntax error. injfuzz never does.

Payload primitives were verified against sqlmap's payload definitions and
PayloadsAllTheThings rather than guessed.

## Install

```bash
pipx install git+https://github.com/Xorriath/injfuzz
# or from a local checkout:
pipx install .
# or run without installing:
PYTHONPATH=src python3 -m injfuzz --list-contexts
```

Pure standard library — no runtime dependencies.

## Usage

```bash
injfuzz --list-dbs
injfuzz --list-contexts
injfuzz --list-techniques

injfuzz sqli --db mysql    --context where_string  --technique auto --delay 5 --out payloads.txt
injfuzz sqli --db postgres --context order_by_expr --out payloads.txt
injfuzz sqli --db unknown  --context order_by_direction --out payloads.txt
injfuzz sqli --db mysql,postgres,mssql --context where_string,order_by_expr --aggressive exhaustive --out payloads.txt
```

`--db` takes one value or a comma-separated list; `unknown` expands to every
supported family (deduplicated). `--context` likewise accepts a list.

### Options

| Flag | Meaning |
|------|---------|
| `--db` | DBMS, single or csv. `unknown` = all families. |
| `--context` | Injection context(s), single or csv. |
| `--technique` | `auto` (default), `time`, `boolean`, `error`, `syntax`, `sort_diff`, `stacked`, `union_probe`, `all`. |
| `--delay N` | Delay seconds for time-based payloads (default 5). |
| `--aggressive` | `minimal` / `normal` (default) / `exhaustive` — breadth of breakout & comment variants. |
| `--columns N` | INSERT/UPDATE value contexts only: sweep `1..N` trailing columns for the column-completion payloads, with type-agnostic `NULL`/`''` fillers. Default depth derives from `--aggressive` (1/2/3). |
| `--urlencode` / `--double-urlencode` / `--json-escape` / `--all-encodings` | Output encoding (default raw). `--urlencode` encodes reserved chars too, e.g. `&`→`%26`. |
| `--out FILE` | Payload output file (one payload per line). |
| `--no-notes` / `--no-metadata` | Skip the sidecar `notes.md` / `metadata.json`. |

### Output

Beside `--out` you also get `notes.md` (coverage, which contexts got time
payloads vs fallbacks, warnings, limitations) and `metadata.json` (machine-
readable counts), unless disabled.

## Using it with Burp

1. Send the request to **Intruder**, mark the injection point, load `payloads.txt`
   as a **Sniper** payload set.
2. **Time-based:** add/show the response-time column ("Response received"). A
   payload that adds ~`--delay` seconds over the baseline indicates blind SQLi.
3. **Boolean differential:** compare the responses for the `1=1` vs `1=2` variants
   of the same payload — a stable content-length/word difference is the signal.
4. **Sort differential (ORDER BY):** compare row ordering between `1 ASC` and
   `1 DESC` style payloads to confirm an injectable sort expression.

## Using it with ffuf

For blind/time-based detection, ffuf can filter on response time directly — no
Burp needed. Generate a URL-encoded list (body/query values must be encoded) and
match on milliseconds-to-first-byte:

```bash
injfuzz sqli --db mysql,postgres,mssql --context where_numeric --technique time --urlencode --out payloads.txt
ffuf -u 'http://TARGET/api/getprofile?id=FUZZSQLI' -w payloads.txt:FUZZSQLI -mt '>4500' -t 1
```

- `-mt '>4500'` matches responses slower than 4.5s (for a 5s `--delay`). It reads
  time-to-first-byte in **milliseconds**.
- Use **low threads** (`-t 1`) for time-based runs — concurrency scatters response
  times and causes false positives. (Header/boolean checks can use more threads.)
- Make sure `-timeout` exceeds your delay (default 10s is fine for `--delay 5`).
- A `[INFO] Timeout while 'time' matcher is active` line is usually **also a hit**:
  an `OR SLEEP()` payload evaluates the sleep once per scanned row, so a multi-row
  table multiplies the delay past the timeout. The `(SELECT ... FROM (SELECT(SLEEP(n)))x)`
  variant in the list sleeps exactly once and gives the clean, matchable delay.

For non-blind techniques (boolean/auth-bypass), match on the differing response
instead of time — e.g. status, size, or a redirect `Location` via `-mr`/`-fr`
(those regexes search the full response, headers included).

## Limitations

Static payload fuzzing cannot prove every case. notes.md spells these out per
run: identifier-only and `ASC`/`DESC`-only slots, async/cached queries, prepared
statements that bind only safe values, blocked or permission-restricted delay
functions, unreachable paths, WAF normalization, and custom dialect behavior.
DBMS whose primitives were not source-verified (e.g. db2, firebird, h2, hsqldb,
hana, clickhouse, teradata, redshift) are flagged in notes.md as best-effort.

## Development

```bash
python3 -m unittest discover -s tests
```
