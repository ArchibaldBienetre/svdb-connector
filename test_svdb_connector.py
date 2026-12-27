"""Tests for svdb_connector. HTTP is mocked at urlopen, so they need no network.

Run with: python -m unittest -v
"""

import email.message
import io
import json
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from typing import Final
from unittest import mock
from urllib.request import Request

from svdb_connector import (
    DEFAULT_TIMEOUT,
    Status,
    SvdbError,
    get_adjusted_severity,
    main,
)

API: Final = "https://svdb.positive.security/api/vuln/"


def record(
    vuln_id: str = "CVE-2021-44228",
    record_status: object = "active",
    reprio_severity: float | None = 9.6,
    reprio_severity_int: int | None = 10,
) -> dict[str, object]:
    """Return the fields of an SVDB record that the connector reads.

    A real record has many more.
    """
    return {
        "vuln_id": vuln_id,
        "record_status": record_status,
        "reprio_severity": reprio_severity,
        "reprio_severity_int": reprio_severity_int,
    }


def response(body: bytes) -> mock.MagicMock:
    """Return what urlopen returns for an HTTP 200: a context manager."""
    http_response = mock.MagicMock()
    http_response.__enter__.return_value.read.return_value = body
    return http_response


def json_response(payload: object) -> mock.MagicMock:
    """Return an HTTP 200 response with ``payload`` as its JSON body."""
    return response(json.dumps(payload).encode())


def http_error(code: int) -> urllib.error.HTTPError:
    """Return the exception urlopen raises for an HTTP error status."""
    return urllib.error.HTTPError(API, code, "error", email.message.Message(), None)


# Each test method gets the mock of urlopen as its urlopen argument.
@mock.patch("svdb_connector.urlopen", autospec=True)
class GetAdjustedSeverityTest(unittest.TestCase):
    def requested_url(self, urlopen: mock.MagicMock) -> str:
        """Return the URL of the request urlopen was last called with."""
        request: Request = urlopen.call_args.args[0]
        return request.full_url

    # --- one per status ---

    def test_normal_cve_is_ok(self, urlopen: mock.MagicMock) -> None:
        urlopen.return_value = json_response(record())
        self.assertEqual(get_adjusted_severity("CVE-2021-44228"), (Status.OK, 9.6))
        self.assertEqual(self.requested_url(urlopen), API + "CVE-2021-44228")
        urlopen.assert_called_once_with(mock.ANY, timeout=DEFAULT_TIMEOUT)

    def test_disputed(self, urlopen: mock.MagicMock) -> None:
        urlopen.return_value = json_response(
            record(record_status="disputed", reprio_severity=3.2, reprio_severity_int=3)
        )
        self.assertEqual(get_adjusted_severity("CVE-2023-1234"), (Status.DISPUTED, 3.2))

    def test_rejected(self, urlopen: mock.MagicMock) -> None:
        urlopen.return_value = json_response(
            record(record_status="rejected", reprio_severity=0.5, reprio_severity_int=1)
        )
        self.assertEqual(get_adjusted_severity("CVE-2023-1234"), (Status.REJECTED, 0.5))

    def test_no_adjusted_severity(self, urlopen: mock.MagicMock) -> None:
        urlopen.return_value = json_response(
            record(reprio_severity=None, reprio_severity_int=None)
        )
        self.assertEqual(
            get_adjusted_severity("CVE-2023-1234"), (Status.NO_ADJUSTED_SEVERITY, None)
        )

    def test_not_found(self, urlopen: mock.MagicMock) -> None:
        urlopen.side_effect = http_error(404)
        self.assertEqual(
            get_adjusted_severity("CVE-2099-0001"), (Status.NOT_FOUND, None)
        )

    # --- GHSA ---

    def test_ghsa(self, urlopen: mock.MagicMock) -> None:
        urlopen.return_value = json_response(
            record(
                vuln_id="GHSA-m5w8-4gq2-6f8x", reprio_severity=7, reprio_severity_int=7
            )
        )
        # Upper case is normalized to GHSA's canonical form.
        status, severity = get_adjusted_severity("GHSA-M5W8-4GQ2-6F8X")
        self.assertEqual((status, severity), (Status.OK, 7.0))
        self.assertIsInstance(severity, float)
        self.assertEqual(self.requested_url(urlopen), API + "GHSA-m5w8-4gq2-6f8x")

    # --- edge cases of the mapping ---

    def test_awaiting_analysis_counts_as_ok(self, urlopen: mock.MagicMock) -> None:
        urlopen.return_value = json_response(
            record(
                record_status="awaiting-analysis",
                reprio_severity=6,
                reprio_severity_int=6,
            )
        )
        self.assertEqual(get_adjusted_severity(" cve-2026-120614 "), (Status.OK, 6.0))
        self.assertEqual(self.requested_url(urlopen), API + "CVE-2026-120614")

    def test_falls_back_to_int_severity(self, urlopen: mock.MagicMock) -> None:
        urlopen.return_value = json_response(
            record(reprio_severity=None, reprio_severity_int=7)
        )
        status, severity = get_adjusted_severity("CVE-2023-1234")
        self.assertEqual((status, severity), (Status.OK, 7))
        self.assertIsInstance(severity, int)

    def test_rejected_wins_over_missing_severity(self, urlopen: mock.MagicMock) -> None:
        urlopen.return_value = json_response(
            record(
                record_status="rejected", reprio_severity=None, reprio_severity_int=None
            )
        )
        self.assertEqual(
            get_adjusted_severity("CVE-2023-1234"), (Status.REJECTED, None)
        )

    # --- failures raise instead of returning a status ---

    def test_invalid_id_raises_value_error(self, urlopen: mock.MagicMock) -> None:
        invalid_ids = [
            "",
            "CVE-2023",
            "CVE-2023-123",  # sequence number shorter than 4 digits
            "CVE-2023-" + "1" * 20,  # longer than 19 digits
            "CVE-\uff12\uff10\uff12\uff13-1234",  # fullwidth digits
            "GHSA-1111-2222-3333",  # "1" is not in GHSA's alphabet
            "GH\u017fA-m5w8-4gq2-6f8x",  # long s, which IGNORECASE alone matches to s
        ]
        for vuln_id in invalid_ids:
            with self.subTest(vuln_id=vuln_id), self.assertRaises(ValueError):
                get_adjusted_severity(vuln_id)
        urlopen.assert_not_called()

    def test_server_error_raises_svdb_error(self, urlopen: mock.MagicMock) -> None:
        urlopen.side_effect = http_error(503)
        with self.assertRaises(SvdbError):
            get_adjusted_severity("CVE-2023-1234")

    def test_network_error_raises_svdb_error(self, urlopen: mock.MagicMock) -> None:
        urlopen.side_effect = urllib.error.URLError("connection refused")
        with self.assertRaises(SvdbError):
            get_adjusted_severity("CVE-2023-1234")

    def test_answer_that_is_not_json_raises_svdb_error(
        self, urlopen: mock.MagicMock
    ) -> None:
        urlopen.return_value = response(b"<html>maintenance</html>")
        with self.assertRaises(SvdbError):
            get_adjusted_severity("CVE-2023-1234")

    def test_answer_that_is_not_a_record_raises_svdb_error(
        self, urlopen: mock.MagicMock
    ) -> None:
        urlopen.return_value = json_response(["CVE-2023-1234"])
        with self.assertRaises(SvdbError):
            get_adjusted_severity("CVE-2023-1234")

    def test_unknown_record_status_raises_svdb_error(
        self, urlopen: mock.MagicMock
    ) -> None:
        for record_status in ("something-new", None, ["active"]):
            urlopen.return_value = json_response(record(record_status=record_status))
            with (
                self.subTest(record_status=record_status),
                self.assertRaises(SvdbError),
            ):
                get_adjusted_severity("CVE-2023-1234")


@mock.patch("svdb_connector.urlopen", autospec=True)
class MainTest(unittest.TestCase):
    def test_prints_one_line_per_id(self, urlopen: mock.MagicMock) -> None:
        urlopen.side_effect = [json_response(record()), http_error(404)]
        with redirect_stdout(io.StringIO()) as stdout:
            exit_status = main(["CVE-2021-44228", "CVE-2099-0001"])
        self.assertEqual(exit_status, 0)
        self.assertEqual(
            stdout.getvalue(),
            "CVE-2021-44228\tOK\t9.6\nCVE-2099-0001\tnot-found\tNone\n",
        )

    def test_reports_errors_on_stderr_and_exits_with_1(
        self, urlopen: mock.MagicMock
    ) -> None:
        urlopen.return_value = json_response(record())
        with (
            redirect_stdout(io.StringIO()) as stdout,
            redirect_stderr(io.StringIO()) as stderr,
        ):
            exit_status = main(["not-an-id", "CVE-2021-44228"])
        self.assertEqual(exit_status, 1)
        self.assertEqual(stdout.getvalue(), "CVE-2021-44228\tOK\t9.6\n")
        self.assertIn("not a CVE or GHSA id: 'not-an-id'", stderr.getvalue())

    def test_no_ids_is_a_usage_error(self, urlopen: mock.MagicMock) -> None:
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            main([])
        self.assertEqual(raised.exception.code, 2)
        urlopen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
