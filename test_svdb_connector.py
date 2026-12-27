"""Tests for svdb_connector, with the HTTP layer (urlopen) mocked. Run: python -m unittest -v"""

import json
import unittest
import urllib.error
from unittest import mock

from svdb_connector import Status, SvdbError, get_adjusted_severity

API = "https://svdb.positive.security/api/vuln/"


def record(vuln_id="CVE-2021-44228", record_status="active", reprio_severity=9.6, reprio_severity_int=10):
    """The fields of an SVDB record the connector reads (a real one has many more)."""
    return {
        "vuln_id": vuln_id,
        "record_status": record_status,
        "reprio_severity": reprio_severity,
        "reprio_severity_int": reprio_severity_int,
    }


def json_response(payload):
    """What urlopen returns for an HTTP 200 with a JSON body, used as a context manager."""
    response = mock.MagicMock()
    response.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    return response


def http_error(code):
    return urllib.error.HTTPError(API, code, "error", hdrs=None, fp=None)


@mock.patch("svdb_connector.urlopen")
class GetAdjustedSeverityTest(unittest.TestCase):
    def requested_url(self, urlopen):
        return urlopen.call_args.args[0].full_url

    # --- one per status ---

    def test_normal_cve_is_ok(self, urlopen):
        urlopen.return_value = json_response(record())
        self.assertEqual(get_adjusted_severity("CVE-2021-44228"), (Status.OK, 9.6))
        self.assertEqual(self.requested_url(urlopen), API + "CVE-2021-44228")

    def test_disputed(self, urlopen):
        urlopen.return_value = json_response(record(record_status="disputed", reprio_severity=3.2, reprio_severity_int=3))
        self.assertEqual(get_adjusted_severity("CVE-2023-1234"), (Status.DISPUTED, 3.2))

    def test_rejected(self, urlopen):
        urlopen.return_value = json_response(record(record_status="rejected", reprio_severity=0.5, reprio_severity_int=1))
        self.assertEqual(get_adjusted_severity("CVE-2023-1234"), (Status.REJECTED, 0.5))

    def test_no_adjusted_severity(self, urlopen):
        urlopen.return_value = json_response(record(reprio_severity=None, reprio_severity_int=None))
        self.assertEqual(get_adjusted_severity("CVE-2023-1234"), (Status.NO_ADJUSTED_SEVERITY, None))

    def test_not_found(self, urlopen):
        urlopen.side_effect = http_error(404)
        self.assertEqual(get_adjusted_severity("CVE-2099-0001"), (Status.NOT_FOUND, None))

    # --- GHSA ---

    def test_ghsa(self, urlopen):
        urlopen.return_value = json_response(record(vuln_id="GHSA-m5w8-4gq2-6f8x", reprio_severity=7, reprio_severity_int=7))
        status, severity = get_adjusted_severity("GHSA-M5W8-4GQ2-6F8X")  # normalized to the canonical form
        self.assertEqual((status, severity), (Status.OK, 7.0))
        self.assertIsInstance(severity, float)
        self.assertEqual(self.requested_url(urlopen), API + "GHSA-m5w8-4gq2-6f8x")

    # --- edge cases of the mapping ---

    def test_awaiting_analysis_counts_as_ok(self, urlopen):
        urlopen.return_value = json_response(record(record_status="awaiting-analysis", reprio_severity=6, reprio_severity_int=6))
        self.assertEqual(get_adjusted_severity(" cve-2026-120614 "), (Status.OK, 6.0))
        self.assertEqual(self.requested_url(urlopen), API + "CVE-2026-120614")

    def test_falls_back_to_int_severity(self, urlopen):
        urlopen.return_value = json_response(record(reprio_severity=None, reprio_severity_int=7))
        status, severity = get_adjusted_severity("CVE-2023-1234")
        self.assertEqual((status, severity), (Status.OK, 7))
        self.assertIsInstance(severity, int)

    def test_rejected_wins_over_missing_severity(self, urlopen):
        urlopen.return_value = json_response(record(record_status="rejected", reprio_severity=None, reprio_severity_int=None))
        self.assertEqual(get_adjusted_severity("CVE-2023-1234"), (Status.REJECTED, None))

    # --- failures raise instead of returning a status ---

    def test_invalid_id_raises_value_error(self, urlopen):
        with self.assertRaises(ValueError):
            get_adjusted_severity("CVE-2023")
        urlopen.assert_not_called()

    def test_server_error_raises_svdb_error(self, urlopen):
        urlopen.side_effect = http_error(503)
        with self.assertRaises(SvdbError):
            get_adjusted_severity("CVE-2023-1234")

    def test_unknown_record_status_raises_svdb_error(self, urlopen):
        urlopen.return_value = json_response(record(record_status="something-new"))
        with self.assertRaises(SvdbError):
            get_adjusted_severity("CVE-2023-1234")


if __name__ == "__main__":
    unittest.main()
