"""Look up CVE and GHSA ids in SVDB, the Structured Vulnerability Database.

:func:`get_adjusted_severity` returns a record's status and its adjusted
severity (``reprio_severity``) from https://svdb.positive.security/.

The record comes from ``/api/vuln/<id>``, the JSON endpoint the site's own
``/vuln/<id>`` page loads it from. Records are keyed by CVE id, or by GHSA id
for GitHub advisories that have no CVE.

SVDB asks automated clients not to crawl it record by record or send
high-volume queries. For bulk work (a full sync, thousands of ids) use its
CSV/SQLite exports at https://svdb.positive.security/downloads instead; their
licence needs a person's explicit confirmation before download. The data is
free for internal use; other uses have terms
(https://svdb.positive.security/legal).

Command line: ``python svdb_connector.py CVE-2026-120614 ...``
"""

__all__ = ["Severity", "Status", "SvdbError", "get_adjusted_severity", "main"]
__version__ = "0.1.0"

import argparse
import enum
import http.client
import json
import re
import sys
import urllib.error
import urllib.parse
from collections.abc import Sequence
from http import HTTPStatus
from typing import Any, Final, TypeGuard
from urllib.request import Request, urlopen

BASE_URL: Final = "https://svdb.positive.security"
USER_AGENT: Final = f"svdb-connector/{__version__} (Python urllib)"
DEFAULT_TIMEOUT: Final = 10.0

# The id format of the CVE Record Format schema, and GitHub's GHSA id format.
# re.ASCII stops IGNORECASE from matching non-ASCII letters, such as the long s
# (U+017F) for "s".
_CVE_RE: Final = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}", re.IGNORECASE | re.ASCII)
_GHSA_RE: Final = re.compile(
    r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.IGNORECASE | re.ASCII
)

# SVDB's record_status values (schema v4.9).
_KNOWN_RECORD_STATUSES: Final = frozenset(
    {"active", "awaiting-analysis", "disputed", "rejected"}
)

type Severity = float | int | None


class Status(enum.StrEnum):
    """Outcome of a lookup."""

    # Valid record with an adjusted severity: SVDB's record_status "active" or
    # "awaiting-analysis".
    #
    # SVDB does not pass NVD's vulnStatus through; it folds it into record_status
    # (per SVDB's /schema.json, v4.9):
    #   Received, Awaiting Analysis, Undergoing Analysis -> "awaiting-analysis"
    #   Rejected (or a withdrawn GitHub advisory)        -> "rejected"
    #   anything else (Analyzed, Modified, Deferred)     -> "active"
    # unless the vulnerability's validity is disputed, which gives "disputed".
    # The schema does not say which wins when a record is both disputed and
    # rejected or awaiting analysis.
    #
    # So a fresh CVE that NVD lists as "Received" (not analysed yet) comes back
    # as OK. SVDB scores such records from the CNA's description, CWE and CVSS,
    # so their severity is usable, and most new CVEs sit in that state for a
    # while. NVD's exact status is in the record's "base_status" field.
    OK = "OK"
    # The vulnerability's validity is contested (NVD "disputed" tag, or SVDB
    # found the claim contested).
    DISPUTED = "disputed"
    # CVE record rejected, or GitHub advisory withdrawn, by its issuer.
    REJECTED = "rejected"
    # SVDB has the record but no adjusted severity for it.
    NO_ADJUSTED_SEVERITY = "no-adjusted-severity"
    # SVDB has no record for the id (yet).
    NOT_FOUND = "not-found"


class SvdbError(Exception):
    """SVDB could not be reached, or sent an answer this module does not understand."""


def get_adjusted_severity(
    vuln_id: str, *, timeout: float = DEFAULT_TIMEOUT
) -> tuple[Status, Severity]:
    """Return ``(status, adjusted_severity)`` for a CVE or GHSA id.

    ``adjusted_severity`` is the record's ``reprio_severity`` as a float. If
    that is missing, it is the whole-number ``reprio_severity_int`` as an int.
    If both are missing, it is None.

    The status is the first of these that applies:

    - ``NOT_FOUND``: SVDB has no record for the id. Severity is None.
    - ``REJECTED``: rejected CVE or withdrawn advisory. Severity is SVDB's
      value if it has one, else None.
    - ``NO_ADJUSTED_SEVERITY``: the record has no adjusted severity. Severity
      is None.
    - ``DISPUTED``: the vulnerability's validity is disputed.
    - ``OK``: everything else.

    The id is case-insensitive and may have surrounding whitespace.

    Raises:
        ValueError: ``vuln_id`` is not a CVE or GHSA id.
        SvdbError: the request failed, SVDB answered with an HTTP error other
            than 404 or a body that is not a JSON record, or the record has a
            ``record_status`` this module does not know.
    """
    record = _fetch_record(_normalize_id(vuln_id), timeout)
    if record is None:
        return Status.NOT_FOUND, None
    return _classify(record)


def _normalize_id(vuln_id: str) -> str:
    candidate = vuln_id.strip()
    if _CVE_RE.fullmatch(candidate):
        return candidate.upper()
    if _GHSA_RE.fullmatch(candidate):
        return "GHSA" + candidate[4:].lower()
    raise ValueError(f"not a CVE or GHSA id: {vuln_id!r}")


def _fetch_record(vuln_id: str, timeout: float) -> dict[str, Any] | None:
    """Return the record as a dict, or None if SVDB has none (HTTP 404)."""
    url = f"{BASE_URL}/api/vuln/{urllib.parse.quote(vuln_id)}"
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    request = Request(url, headers=headers)
    try:
        # Follows redirects: SVDB sends a request for an id that was replaced
        # on to the record that replaced it.
        with urlopen(request, timeout=timeout) as response:
            body = response.read()
    except urllib.error.HTTPError as exc:
        exc.close()  # it holds the error response
        if exc.code == HTTPStatus.NOT_FOUND:
            return None
        raise SvdbError(f"SVDB answered HTTP {exc.code} for {vuln_id}") from exc
    except (OSError, http.client.HTTPException) as exc:
        # URLError (DNS, refused connection, TLS), timeouts, dropped connections
        raise SvdbError(f"could not fetch {vuln_id} from SVDB: {exc}") from exc

    try:
        record = json.loads(body)
    except ValueError as exc:  # JSONDecodeError, UnicodeDecodeError
        raise SvdbError(f"SVDB's answer for {vuln_id} is not JSON") from exc
    if not isinstance(record, dict):
        raise SvdbError(f"SVDB's answer for {vuln_id} is not a record")
    return record


def _classify(record: dict[str, Any]) -> tuple[Status, Severity]:
    record_status = record.get("record_status")
    # The type check comes first: an unhashable value, such as a list, would
    # make the set lookup raise TypeError.
    if (
        not isinstance(record_status, str)
        or record_status not in _KNOWN_RECORD_STATUSES
    ):
        vuln_id = record.get("vuln_id")
        raise SvdbError(f"unknown record_status {record_status!r} for {vuln_id}")

    severity = _adjusted_severity(record)
    if record_status == "rejected":
        return Status.REJECTED, severity
    if severity is None:
        return Status.NO_ADJUSTED_SEVERITY, None
    if record_status == "disputed":
        return Status.DISPUTED, severity
    return Status.OK, severity


def _adjusted_severity(record: dict[str, Any]) -> Severity:
    value = record.get("reprio_severity")
    if _is_number(value):
        return float(value)
    value = record.get("reprio_severity_int")
    if _is_number(value):
        return int(value)
    return None


def _is_number(value: object) -> TypeGuard[int | float]:
    # bool is a subclass of int, but JSON true and false are not numbers.
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line, and return its exit status.

    Prints one tab-separated line per id to stdout: the id, the status and the
    adjusted severity. Errors go to stderr, and make the exit status 1.
    """
    parser = argparse.ArgumentParser(
        description="Look up CVE or GHSA ids in SVDB, the Structured Vulnerability"
        " Database (https://svdb.positive.security/).",
    )
    parser.add_argument("vuln_ids", nargs="+", metavar="ID", help="a CVE or GHSA id")
    args = parser.parse_args(argv)

    exit_status = 0
    for vuln_id in args.vuln_ids:
        try:
            status, severity = get_adjusted_severity(vuln_id)
        except (ValueError, SvdbError) as exc:
            print(f"{parser.prog}: error: {exc}", file=sys.stderr)
            exit_status = 1
        else:
            print(f"{vuln_id}\t{status}\t{severity}")
    return exit_status


if __name__ == "__main__":
    sys.exit(main())
