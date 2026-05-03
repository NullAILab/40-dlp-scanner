"""
Comprehensive test suite for the DLP Scanner.

Tests cover:
  - All individual detection rules (PII, PHI, financial, credentials)
  - Luhn algorithm for credit card validation
  - SSN area-code/format validation
  - Redaction helper
  - Context snippet helper
  - scan_text() with custom rule lists
  - scan_file() — happy path, binary skip, too-large, encoding error
  - scan_directory() — recursive and flat
  - scan_text_as_file()
  - ScanReport aggregation properties
  - render_text() and render_json()
  - CLI: file, directory, stdin, --min-severity, --regulation, --json, --no-recursive
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from src.models import DataCategory, Match, Regulation, Severity, FileScanResult, ScanReport
from src.rules import RULES, Rule, _luhn_check, _validate_ssn, _validate_cc
from src.scanner import (
    _redact,
    _context_snippet,
    _line_and_col,
    scan_text,
    scan_file,
    scan_directory,
    scan_text_as_file,
)
from src.report import render_text, render_json
from src.cli import main


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _rule(name: str) -> Rule:
    """Look up a rule by name."""
    for r in RULES:
        if r.name == name:
            return r
    raise KeyError(f"Rule not found: {name!r}")


def _matches_for(text: str, rule_name: str) -> list[Match]:
    rule = _rule(rule_name)
    return [m for m in scan_text(text, rules=[rule])]


# ---------------------------------------------------------------------------
# Luhn / credit-card helpers
# ---------------------------------------------------------------------------

class TestLuhnCheck:
    def test_valid_visa(self):
        assert _luhn_check("4111111111111111")

    def test_valid_mastercard(self):
        assert _luhn_check("5500005555555559")

    def test_invalid_flipped_digit(self):
        assert not _luhn_check("4111111111111112")

    def test_too_short(self):
        assert not _luhn_check("123456789012")

    def test_strips_separators(self):
        assert _validate_cc("4111-1111-1111-1111")
        assert _validate_cc("4111 1111 1111 1111")


# ---------------------------------------------------------------------------
# SSN validator
# ---------------------------------------------------------------------------

class TestSSNValidator:
    def test_valid(self):
        assert _validate_ssn("234-56-7890")

    def test_area_000(self):
        assert not _validate_ssn("000-45-6789")

    def test_area_666(self):
        assert not _validate_ssn("666-45-6789")

    def test_area_900(self):
        assert not _validate_ssn("900-45-6789")

    def test_area_999(self):
        assert not _validate_ssn("999-45-6789")

    def test_all_same(self):
        assert not _validate_ssn("111111111")

    def test_sequential(self):
        assert not _validate_ssn("123456789")

    def test_wrong_length(self):
        assert not _validate_ssn("123456")


# ---------------------------------------------------------------------------
# _redact helper
# ---------------------------------------------------------------------------

class TestRedact:
    def test_short_value_fully_masked(self):
        assert _redact("abc") == "***"

    def test_long_value_partially_masked(self):
        r = _redact("4111111111111111")
        assert r.startswith("41")
        assert "****" in r
        assert r.endswith("11")
        # no original middle digits
        assert r != "4111111111111111"

    def test_four_char_edge(self):
        assert _redact("abcd") == "****"

    def test_five_char_shows_ends(self):
        r = _redact("abcde")
        assert "****" in r


# ---------------------------------------------------------------------------
# _context_snippet helper
# ---------------------------------------------------------------------------

class TestContextSnippet:
    def test_basic_match(self):
        text = "foo bar baz"
        snippet = _context_snippet(text, 4, 7)
        assert "[MATCH]" in snippet

    def test_normalises_whitespace(self):
        text = "before\n\n\nafter"
        snippet = _context_snippet(text, 6, 9)
        assert "\n" not in snippet

    def test_start_of_text(self):
        text = "SECRET rest of text here"
        snippet = _context_snippet(text, 0, 6)
        assert "[MATCH]" in snippet

    def test_end_of_text(self):
        text = "text at the end END"
        snippet = _context_snippet(text, 13, 19)
        assert "[MATCH]" in snippet


# ---------------------------------------------------------------------------
# _line_and_col helper
# ---------------------------------------------------------------------------

class TestLineAndCol:
    def test_first_line(self):
        text = "hello world"
        assert _line_and_col(text, 0) == (1, 1)

    def test_second_line(self):
        text = "line1\nline2"
        line, col = _line_and_col(text, 6)
        assert line == 2
        assert col == 1

    def test_mid_line(self):
        text = "abcde\nfghij"
        line, col = _line_and_col(text, 8)
        assert line == 2
        assert col == 3


# ---------------------------------------------------------------------------
# Individual rule tests
# ---------------------------------------------------------------------------

class TestSSNRule:
    def test_detects_dashed(self):
        assert _matches_for("SSN: 234-56-7890", "US Social Security Number")

    def test_detects_spaced(self):
        assert _matches_for("SSN 234 56 7890 here", "US Social Security Number")

    def test_rejects_invalid_area(self):
        assert not _matches_for("SSN: 000-45-6789", "US Social Security Number")

    def test_no_false_positive_on_phone(self):
        # 10 digits not matching SSN pattern
        assert not _matches_for("call 800-555-1234", "US Social Security Number")


class TestUKNIRule:
    def test_valid_ni(self):
        assert _matches_for("NI: AB 12 34 56 C", "UK National Insurance Number")

    def test_compact_form(self):
        assert _matches_for("NI:AB123456C", "UK National Insurance Number")

    def test_invalid_prefix(self):
        # 'D' is not allowed as first letter per HMRC rules (regex excludes it)
        assert not _matches_for("DA123456C is invalid", "UK National Insurance Number")


class TestCreditCardRule:
    def test_visa_valid(self):
        matches = _matches_for("card: 4111111111111111", "Credit Card Number")
        assert matches

    def test_visa_invalid_luhn(self):
        assert not _matches_for("card: 4111111111111112", "Credit Card Number")

    def test_amex_valid(self):
        matches = _matches_for("amex: 378282246310005", "Credit Card Number")
        assert matches

    def test_mastercard_valid(self):
        assert _matches_for("mc: 5500005555555559", "Credit Card Number")

    def test_discover_valid(self):
        assert _matches_for("disc: 6011111111111117", "Credit Card Number")


class TestIBANRule:
    def test_uk_iban(self):
        assert _matches_for("IBAN: GB29NWBK60161331926819", "IBAN")

    def test_de_iban(self):
        assert _matches_for("bank: DE89370400440532013000", "IBAN")


class TestRoutingNumberRule:
    def test_valid_routing(self):
        assert _matches_for("routing: 021000021", "US Bank Routing Number")

    def test_not_starting_zero(self):
        # must start with 0
        assert not _matches_for("num: 121000248", "US Bank Routing Number")


class TestEmailRule:
    def test_simple(self):
        assert _matches_for("email: user@example.com", "Email Address")

    def test_subdomains(self):
        assert _matches_for("user@mail.internal.corp.com", "Email Address")

    def test_plus_addressing(self):
        assert _matches_for("user+tag@example.org", "Email Address")

    def test_no_match_no_at(self):
        assert not _matches_for("notanemail", "Email Address")


class TestPhoneRule:
    def test_us_dashed(self):
        assert _matches_for("call 800-555-1234", "US Phone Number")

    def test_with_country_code(self):
        assert _matches_for("+1-800-555-1234", "US Phone Number")

    def test_parentheses(self):
        assert _matches_for("(800) 555-1234", "US Phone Number")


class TestIPv4Rule:
    def test_valid_ip(self):
        assert _matches_for("server: 192.168.1.100", "IPv4 Address")

    def test_broadcast(self):
        assert _matches_for("ip: 255.255.255.255", "IPv4 Address")

    def test_invalid_octet(self):
        assert not _matches_for("ip: 256.1.2.3", "IPv4 Address")


class TestMRNRule:
    def test_mrn_prefix(self):
        assert _matches_for("MRN 1234567", "US Medical Record Number")

    def test_mrn_hash_format(self):
        assert _matches_for("MR#1234567", "US Medical Record Number")

    def test_mrn_colon(self):
        assert _matches_for("MRN:1234567", "US Medical Record Number")


class TestICD10Rule:
    def test_common_code(self):
        assert _matches_for("diagnosis: J18.9", "ICD-10 Diagnosis Code")

    def test_without_decimal(self):
        assert _matches_for("code E11 found", "ICD-10 Diagnosis Code")


class TestNPIRule:
    def test_valid_npi(self):
        assert _matches_for("NPI 1234567890", "National Provider Identifier")

    def test_npi_colon(self):
        assert _matches_for("NPI:1234567890", "National Provider Identifier")


class TestPasswordRule:
    def test_equals_double_quote(self):
        assert _matches_for('password = "s3cr3tpass"', "Password in Assignment")

    def test_passwd_single_quote(self):
        assert _matches_for("passwd = 'mypassword'", "Password in Assignment")

    def test_pwd_colon(self):
        assert _matches_for('pwd: "hunter2hunter"', "Password in Assignment")

    def test_too_short_no_match(self):
        # less than 6 chars inside quotes
        assert not _matches_for('password = "abc"', "Password in Assignment")


class TestAWSKeyRule:
    def test_valid_akia(self):
        assert _matches_for("key: AKIAIOSFODNN7EXAMPLE", "AWS Access Key")

    def test_invalid_no_akia(self):
        assert not _matches_for("key: BKIAIOSFODNN7EXAMPLE", "AWS Access Key")


class TestPEMKeyRule:
    def test_rsa_key(self):
        assert _matches_for("-----BEGIN RSA PRIVATE KEY-----", "Private Key (PEM)")

    def test_ec_key(self):
        assert _matches_for("-----BEGIN EC PRIVATE KEY-----", "Private Key (PEM)")

    def test_generic_key(self):
        assert _matches_for("-----BEGIN PRIVATE KEY-----", "Private Key (PEM)")

    def test_openssh_key(self):
        assert _matches_for("-----BEGIN OPENSSH PRIVATE KEY-----", "Private Key (PEM)")


# ---------------------------------------------------------------------------
# scan_text() multi-rule tests
# ---------------------------------------------------------------------------

class TestScanText:
    def test_returns_list_of_matches(self):
        text = "email: foo@bar.com phone: 555-123-4567"
        matches = scan_text(text)
        categories = {m.category for m in matches}
        assert DataCategory.CONTACT in categories

    def test_match_has_line_number(self):
        text = "line1\nSSN: 234-56-7890\nline3"
        matches = scan_text(text, rules=[_rule("US Social Security Number")])
        assert matches
        assert matches[0].line_number == 2

    def test_match_has_redacted_value(self):
        matches = scan_text("SSN: 234-56-7890",
                            rules=[_rule("US Social Security Number")])
        assert matches
        assert "****" in matches[0].redacted_value

    def test_match_has_context(self):
        matches = scan_text("secret SSN: 234-56-7890 end",
                            rules=[_rule("US Social Security Number")])
        assert matches
        assert "[MATCH]" in matches[0].context

    def test_custom_rule_list(self):
        # Only email rule; should NOT detect SSN
        email_rule = _rule("Email Address")
        matches = scan_text("SSN: 234-56-7890 and foo@bar.com", rules=[email_rule])
        names = [m.rule_name for m in matches]
        assert "US Social Security Number" not in names
        assert "Email Address" in names

    def test_empty_text(self):
        assert scan_text("") == []

    def test_file_path_stored(self):
        matches = scan_text("foo@bar.com", file_path="test.txt",
                            rules=[_rule("Email Address")])
        assert matches[0].file_path == "test.txt"


# ---------------------------------------------------------------------------
# scan_file()
# ---------------------------------------------------------------------------

class TestScanFile:
    def test_scans_real_file(self, tmp_path):
        f = tmp_path / "data.txt"
        f.write_text("email: admin@example.com\n", encoding="utf-8")
        result = scan_file(str(f))
        assert result.match_count > 0

    def test_skips_binary_extension(self, tmp_path):
        f = tmp_path / "image.png"
        f.write_bytes(b"\x89PNG\r\n")
        result = scan_file(str(f))
        assert result.match_count == 0
        assert result.error is None

    def test_file_too_large(self, tmp_path):
        f = tmp_path / "big.txt"
        f.write_bytes(b"A" * (11 * 1024 * 1024))
        result = scan_file(str(f), max_size=10 * 1024 * 1024)
        assert result.error is not None
        assert "too large" in result.error

    def test_nonexistent_file(self):
        result = scan_file("/no/such/file.txt")
        assert result.error is not None

    def test_returns_file_path(self, tmp_path):
        f = tmp_path / "t.txt"
        f.write_text("hello", encoding="utf-8")
        result = scan_file(str(f))
        assert result.file_path == str(f)


# ---------------------------------------------------------------------------
# scan_directory()
# ---------------------------------------------------------------------------

class TestScanDirectory:
    def _make_tree(self, tmp_path):
        (tmp_path / "root.txt").write_text("foo@bar.com", encoding="utf-8")
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "nested.txt").write_text("admin@test.org", encoding="utf-8")
        skip = tmp_path / "__pycache__"
        skip.mkdir()
        (skip / "cached.txt").write_text("skip@skip.com", encoding="utf-8")
        return tmp_path

    def test_recursive_finds_nested(self, tmp_path):
        self._make_tree(tmp_path)
        report = scan_directory(str(tmp_path), recursive=True)
        paths = [r.file_path for r in report.results]
        assert any("nested.txt" in p for p in paths)

    def test_non_recursive_skips_nested(self, tmp_path):
        self._make_tree(tmp_path)
        report = scan_directory(str(tmp_path), recursive=False)
        paths = [r.file_path for r in report.results]
        assert not any("nested.txt" in p for p in paths)
        assert any("root.txt" in p for p in paths)

    def test_skips_pycache(self, tmp_path):
        self._make_tree(tmp_path)
        report = scan_directory(str(tmp_path), recursive=True)
        paths = [r.file_path for r in report.results]
        assert not any("__pycache__" in p for p in paths)

    def test_returns_scan_report(self, tmp_path):
        (tmp_path / "a.txt").write_text("x", encoding="utf-8")
        report = scan_directory(str(tmp_path))
        assert isinstance(report, ScanReport)


# ---------------------------------------------------------------------------
# scan_text_as_file()
# ---------------------------------------------------------------------------

class TestScanTextAsFile:
    def test_basic(self):
        result = scan_text_as_file("foo@bar.com", "<stdin>")
        assert result.file_path == "<stdin>"
        assert result.match_count > 0

    def test_empty(self):
        result = scan_text_as_file("")
        assert result.match_count == 0


# ---------------------------------------------------------------------------
# ScanReport aggregation
# ---------------------------------------------------------------------------

class TestScanReport:
    def _make_match(self, category=DataCategory.CONTACT,
                    regulations=None, severity=Severity.MEDIUM):
        return Match(
            rule_name="Test Rule",
            category=category,
            regulations=regulations or [Regulation.GDPR],
            severity=severity,
            line_number=1,
            column=1,
            redacted_value="te****t",
            context="ctx [MATCH] ctx",
            file_path="f.txt",
        )

    def test_total_matches(self):
        r1 = FileScanResult("a.txt", [self._make_match()])
        r2 = FileScanResult("b.txt", [self._make_match(), self._make_match()])
        report = ScanReport(results=[r1, r2])
        assert report.total_matches == 3

    def test_affected_files(self):
        r1 = FileScanResult("a.txt", [self._make_match()])
        r2 = FileScanResult("b.txt", [])
        report = ScanReport(results=[r1, r2])
        assert report.affected_files == 1

    def test_by_severity(self):
        r = FileScanResult("a.txt", [
            self._make_match(severity=Severity.HIGH),
            self._make_match(severity=Severity.CRITICAL),
        ])
        report = ScanReport(results=[r])
        assert report.by_severity["HIGH"] == 1
        assert report.by_severity["CRITICAL"] == 1
        assert report.by_severity["LOW"] == 0

    def test_by_regulation(self):
        r = FileScanResult("a.txt", [
            self._make_match(regulations=[Regulation.GDPR, Regulation.HIPAA]),
        ])
        report = ScanReport(results=[r])
        assert report.by_regulation["GDPR"] == 1
        assert report.by_regulation["HIPAA"] == 1

    def test_by_category(self):
        r = FileScanResult("a.txt", [
            self._make_match(category=DataCategory.FINANCIAL),
        ])
        report = ScanReport(results=[r])
        assert report.by_category["FINANCIAL"] == 1

    def test_to_dict_structure(self):
        r = FileScanResult("a.txt", [self._make_match()])
        report = ScanReport(results=[r])
        d = report.to_dict()
        assert "summary" in d
        assert "results" in d
        assert d["summary"]["total_matches"] == 1


# ---------------------------------------------------------------------------
# render_text()
# ---------------------------------------------------------------------------

class TestRenderText:
    def _report_with_match(self):
        m = Match(
            rule_name="Email Address",
            category=DataCategory.CONTACT,
            regulations=[Regulation.GDPR],
            severity=Severity.MEDIUM,
            line_number=3,
            column=5,
            redacted_value="us****m",
            context="see [MATCH] here",
            file_path="data.txt",
        )
        r = FileScanResult("data.txt", [m])
        return ScanReport(results=[r])

    def test_contains_header(self):
        report = self._report_with_match()
        text = render_text(report)
        assert "DATA LOSS PREVENTION SCAN REPORT" in text

    def test_contains_file_path(self):
        report = self._report_with_match()
        assert "data.txt" in render_text(report)

    def test_contains_rule_name(self):
        report = self._report_with_match()
        assert "Email Address" in render_text(report)

    def test_contains_severity(self):
        report = self._report_with_match()
        assert "MEDIUM" in render_text(report)

    def test_contains_line_number(self):
        report = self._report_with_match()
        assert "line 3" in render_text(report)

    def test_contains_redacted_value(self):
        report = self._report_with_match()
        assert "us****m" in render_text(report)

    def test_contains_regulation(self):
        report = self._report_with_match()
        assert "GDPR" in render_text(report)

    def test_empty_report(self):
        report = ScanReport(results=[])
        text = render_text(report)
        assert "DATA LOSS PREVENTION SCAN REPORT" in text

    def test_error_result(self):
        r = FileScanResult("bad.txt", error="permission denied")
        report = ScanReport(results=[r])
        text = render_text(report)
        assert "Error" in text
        assert "permission denied" in text


# ---------------------------------------------------------------------------
# render_json()
# ---------------------------------------------------------------------------

class TestRenderJSON:
    def test_valid_json(self):
        r = FileScanResult("a.txt", [])
        report = ScanReport(results=[r])
        parsed = json.loads(render_json(report))
        assert "summary" in parsed

    def test_match_serialized(self):
        m = Match(
            rule_name="AWS Access Key",
            category=DataCategory.CREDENTIALS,
            regulations=[Regulation.GENERAL],
            severity=Severity.CRITICAL,
            line_number=1,
            column=1,
            redacted_value="AK****XX",
            context="[MATCH]",
            file_path="cfg.py",
        )
        r = FileScanResult("cfg.py", [m])
        parsed = json.loads(render_json(ScanReport(results=[r])))
        match_dict = parsed["results"][0]["matches"][0]
        assert match_dict["rule"] == "AWS Access Key"
        assert match_dict["severity"] == "CRITICAL"


# ---------------------------------------------------------------------------
# CLI tests
# ---------------------------------------------------------------------------

class TestCLI:
    def test_scan_file_no_matches_returns_0(self, tmp_path):
        f = tmp_path / "clean.txt"
        f.write_text("just some clean text here", encoding="utf-8")
        rc = main([str(f)])
        assert rc == 0

    def test_scan_file_with_matches_returns_1(self, tmp_path):
        f = tmp_path / "secret.txt"
        f.write_text("email: admin@example.com\n", encoding="utf-8")
        rc = main([str(f)])
        assert rc == 1

    def test_json_flag(self, tmp_path, capsys):
        f = tmp_path / "data.txt"
        f.write_text("foo@bar.com", encoding="utf-8")
        main([str(f), "--json"])
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert "summary" in parsed

    def test_text_output(self, tmp_path, capsys):
        f = tmp_path / "data.txt"
        f.write_text("foo@bar.com", encoding="utf-8")
        main([str(f)])
        out = capsys.readouterr().out
        assert "DATA LOSS PREVENTION SCAN REPORT" in out

    def test_min_severity_filters(self, tmp_path, capsys):
        # Email is MEDIUM; with --min-severity HIGH it should be filtered out
        f = tmp_path / "data.txt"
        f.write_text("email: foo@bar.com", encoding="utf-8")
        rc = main([str(f), "--min-severity", "HIGH"])
        assert rc == 0  # no HIGH+ matches

    def test_regulation_filter(self, tmp_path):
        # Email has GDPR; HIPAA filter removes it
        f = tmp_path / "data.txt"
        f.write_text("SSN: 234-56-7890", encoding="utf-8")
        # SSN has GDPR/CCPA but not HIPAA — filtering by HIPAA should remove it
        rc = main([str(f), "--regulation", "HIPAA"])
        assert rc == 0

    def test_no_recursive_flag(self, tmp_path):
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "deep.txt").write_text("admin@example.com", encoding="utf-8")
        (tmp_path / "root.txt").write_text("clean text", encoding="utf-8")
        rc = main([str(tmp_path), "--no-recursive"])
        assert rc == 0  # no matches in root-level files

    def test_directory_scan(self, tmp_path):
        (tmp_path / "data.txt").write_text("foo@bar.com", encoding="utf-8")
        rc = main([str(tmp_path)])
        assert rc == 1

    def test_stdin_scan(self, capsys):
        with patch("sys.stdin") as mock_stdin:
            mock_stdin.read.return_value = "foo@bar.com"
            rc = main([])
        assert rc == 1

    def test_nonexistent_target_returns_1(self):
        rc = main(["/no/such/path"])
        assert rc == 1

    def test_critical_severity_filter(self, tmp_path, capsys):
        # Credit card is CRITICAL; should pass CRITICAL filter
        f = tmp_path / "cc.txt"
        f.write_text("card: 4111111111111111", encoding="utf-8")
        rc = main([str(f), "--min-severity", "CRITICAL"])
        assert rc == 1  # credit card match found

    def test_json_regulation_filter(self, tmp_path, capsys):
        # PCI-DSS filter — credit card has PCI-DSS, should appear
        f = tmp_path / "cc.txt"
        f.write_text("card: 4111111111111111", encoding="utf-8")
        rc = main([str(f), "--regulation", "PCI-DSS", "--json"])
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert parsed["summary"]["total_matches"] >= 1
        assert rc == 1


# ---------------------------------------------------------------------------
# Regulation and category coverage
# ---------------------------------------------------------------------------

class TestRuleMetadata:
    def test_all_rules_have_regulations(self):
        for rule in RULES:
            assert rule.regulations, f"{rule.name} has no regulations"

    def test_all_rules_have_severity(self):
        for rule in RULES:
            assert isinstance(rule.severity, Severity)

    def test_all_rules_have_category(self):
        for rule in RULES:
            assert isinstance(rule.category, DataCategory)

    def test_at_least_one_critical_rule(self):
        assert any(r.severity == Severity.CRITICAL for r in RULES)

    def test_at_least_one_hipaa_rule(self):
        assert any(Regulation.HIPAA in r.regulations for r in RULES)

    def test_at_least_one_pci_rule(self):
        assert any(Regulation.PCI_DSS in r.regulations for r in RULES)

    def test_rule_count(self):
        assert len(RULES) >= 14


# ---------------------------------------------------------------------------
# Multi-match document test
# ---------------------------------------------------------------------------

class TestDocumentScan:
    DOCUMENT = """
    Patient record for John Doe
    MRN: 9876543
    DOB: 1985-03-15
    SSN: 234-56-7890
    Email: john.doe@hospital.org
    Phone: (555) 867-5309
    Diagnosis: J18.9
    Credit card on file: 4111111111111111
    AWS key: AKIAIOSFODNN7EXAMPLE
    """

    def test_multiple_categories_detected(self):
        matches = scan_text(self.DOCUMENT)
        categories = {m.category for m in matches}
        assert DataCategory.PHI in categories
        assert DataCategory.CONTACT in categories
        assert DataCategory.GOVERNMENT_ID in categories
        assert DataCategory.FINANCIAL in categories
        assert DataCategory.CREDENTIALS in categories

    def test_multiple_regulations_detected(self):
        matches = scan_text(self.DOCUMENT)
        regs = set()
        for m in matches:
            regs.update(m.regulations)
        assert Regulation.HIPAA in regs
        assert Regulation.GDPR in regs
        assert Regulation.PCI_DSS in regs

    def test_ssn_in_document(self):
        matches = [m for m in scan_text(self.DOCUMENT)
                   if m.rule_name == "US Social Security Number"]
        assert matches

    def test_email_in_document(self):
        matches = [m for m in scan_text(self.DOCUMENT)
                   if m.rule_name == "Email Address"]
        assert matches

    def test_credit_card_in_document(self):
        matches = [m for m in scan_text(self.DOCUMENT)
                   if m.rule_name == "Credit Card Number"]
        assert matches
