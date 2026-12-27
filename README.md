# svdb-connector

A small Python module that looks up a CVE or GHSA id in
[SVDB](https://svdb.positive.security/), the Structured Vulnerability Database
by [Positive Security](https://positive.security/). It returns the record's
status and its **adjusted severity**: the score SVDB computes with its
[severity logic](https://svdb.positive.security/severity) (`reprio_severity`).

Needs Python 3.12 or later and nothing beyond the standard library.

## Usage

```python
from svdb_connector import Status, get_adjusted_severity

status, severity = get_adjusted_severity("CVE-2026-120614")
if status is Status.OK:
    print(f"adjusted severity: {severity}")  # adjusted severity: 6.0
```

From the command line, which prints one tab-separated line per id:

```console
$ python svdb_connector.py CVE-2026-120614 GHSA-m5w8-4gq2-6f8x
CVE-2026-120614	OK	6.0
GHSA-m5w8-4gq2-6f8x	OK	7.0
```

Errors, such as an invalid id or an unreachable SVDB, go to stderr and make the
exit status 1. `--help` shows the usage.

## Interface

### `get_adjusted_severity(vuln_id, *, timeout=10.0) -> tuple[Status, float | int | None]`

- `vuln_id`: a CVE id (`CVE-2021-44228`) or a GHSA id (`GHSA-m5w8-4gq2-6f8x`),
  case-insensitive. SVDB keys its records by CVE id; a GHSA id finds a record
  only for an advisory that has no CVE.
- `timeout`: seconds to wait for SVDB.

Returns `(status, severity)`. `severity` is SVDB's `reprio_severity` as a
`float`. If that is missing, it is the whole-number `reprio_severity_int` as an
`int`. If both are missing, it is `None`.

### `Status`

A `StrEnum`. When several apply, the first one in this table wins:

| Status | Value | Meaning | Severity |
|---|---|---|---|
| `NOT_FOUND` | `not-found` | SVDB has no record for the id (yet) | `None` |
| `REJECTED` | `rejected` | Rejected CVE, or withdrawn GitHub advisory | SVDB's value if it has one, else `None` |
| `NO_ADJUSTED_SEVERITY` | `no-adjusted-severity` | The record has no adjusted severity | `None` |
| `DISPUTED` | `disputed` | The vulnerability's validity is disputed | `float` or `int` |
| `OK` | `OK` | A valid record, including CVEs that NVD has not analysed yet (such as NVD status "Received") | `float` or `int` |

### Errors

- `ValueError`: `vuln_id` is not a CVE or GHSA id.
- `SvdbError`: SVDB could not be reached, answered with an HTTP error other
  than 404, or sent something the module does not understand.

## Using SVDB's data

The module sends one request per lookup. SVDB asks automated clients not to
fetch its records one by one in bulk or send high volumes of queries. For bulk
use, it offers full and daily exports on its
[Downloads page](https://svdb.positive.security/downloads); downloading them
requires accepting their licence. The data is free for internal use; other uses
have terms (see [Licence and sources](https://svdb.positive.security/legal)).

## Development

The dependencies are in three requirements files. Each includes the one before
it:

| File | For | Contains |
|---|---|---|
| `requirements.txt` | running the module | nothing: the standard library is enough |
| `requirements-tests.txt` | running the tests | coverage |
| `requirements-dev.txt` | CI: building and type checking | build, mypy |

```console
pip install -r requirements-dev.txt       # everything below
python -m unittest -v                     # the tests mock all HTTP requests
python -m coverage run -m unittest && python -m coverage report
python -m mypy                            # type check, in strict mode
python -m build                           # wheel and sdist, in dist/
```

The code is fully typed: mypy runs in strict mode (configured in
`pyproject.toml`), so every function needs type annotations.

On every push to `main` and every pull request, GitHub Actions builds the
package, type-checks it and runs the tests with coverage on Python 3.12 to 3.15.

## License

The code is under the [MIT License](LICENSE). That licence does not cover
SVDB's data, which has its own terms.
