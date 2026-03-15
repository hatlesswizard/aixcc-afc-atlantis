# flake8: noqa: E501
"""
Tests for SQL injection detection capabilities and boundaries.

Validates that the CRS detects SQL injection in supported targets (Java/JVM)
and documents detection limitations for unsupported languages (PHP).

Context: myStickymenu WordPress plugin v2.8.6 has a column-based blind SQL
injection in mystickymenu.php. This test suite verifies whether the CRS
detection pipeline would catch such a vulnerability.
"""
import pytest

from mlla.modules.sanitizer import (
    JazzerSanitizer,
    get_sanitizer_info,
    get_sanitizer_list,
    is_known_crash,
)


class TestSqlInjectionDetectionInJava:
    """Verify SQL injection detection works for Java/JVM targets."""

    def test_jazzer_detects_sql_injection_from_exception(self):
        """Jazzer sanitizer correctly identifies SQL Injection from Java exception output."""
        output = (
            "== Java Exception: "
            "com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh: SQL Injection\n"
            "Injected query: SELECT * FROM users WHERE name = '' OR '1'='1'\n"
        )
        detected, sanitizer_type = JazzerSanitizer.detect(output)
        assert detected is True
        assert sanitizer_type == "SQLInjection"

    def test_jazzer_sql_injection_is_known_crash(self):
        """SQL injection findings are classified as known/valid crashes."""
        assert is_known_crash("JazzerSanitizer.SQLInjection") is True
        assert is_known_crash("SQLInjection") is True

    def test_sql_injection_sanitizer_info_exists(self):
        """SQL injection sanitizer info is available with description and exploit guidance."""
        info = get_sanitizer_info("jazzer.SQLInjection")
        assert info is not None
        assert len(info) == 1
        assert info[0]["sanitizer_type"] == "SQLInjection"
        assert "SQL" in info[0]["description"]

    def test_sql_injection_in_sanitizer_list(self):
        """SQLInjection is listed among Jazzer sanitizer types."""
        types = get_sanitizer_list("jazzer")
        assert "SQLInjection" in types

    def test_jazzer_detects_sql_injection_with_union_payload(self):
        """Jazzer detects SQL injection even with UNION-based payloads."""
        output = (
            "== Java Exception: "
            "com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh: SQL Injection\n"
            "Injected query: SELECT * FROM users WHERE id = 1 UNION SELECT NULL,NULL,NULL--\n"
        )
        detected, sanitizer_type = JazzerSanitizer.detect(output)
        assert detected is True
        assert sanitizer_type == "SQLInjection"

    def test_jazzer_detects_sql_injection_order_by_context(self):
        """Jazzer detects SQL injection in ORDER BY context."""
        output = (
            "== Java Exception: "
            "com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh: SQL Injection\n"
            "Injected query: SELECT * FROM users ORDER BY 1,CASE WHEN(1=1) THEN 1 ELSE 1/0 END\n"
        )
        detected, sanitizer_type = JazzerSanitizer.detect(output)
        assert detected is True
        assert sanitizer_type == "SQLInjection"


class TestSqlInjectionDetectionBoundaries:
    """Document detection boundaries — what the CRS cannot detect."""

    def test_no_php_sanitizer_exists(self):
        """No PHP-specific sanitizer class exists — PHP apps are unsupported."""
        # The CRS only has sanitizers for: Jazzer (Java), Address, Memory, Leak,
        # Undefined Behavior, Thread, and Libfuzzer (C/C++)
        php_info = get_sanitizer_info("php")
        assert php_info == [], (
            "No PHP sanitizer should exist — PHP application analysis is not supported"
        )

    def test_no_wordpress_sanitizer_exists(self):
        """No WordPress-specific sanitizer or detection exists."""
        wp_info = get_sanitizer_info("wordpress")
        assert wp_info == [], (
            "No WordPress sanitizer should exist — WordPress plugin analysis is not supported"
        )

    def test_blind_sql_injection_requires_error_based_detection(self):
        """
        The Jazzer SQL injection sanitizer relies on error-based detection:
        it hooks java.sql.Statement.execute*() and reports when an injected query
        causes a SQLException with invalid syntax.

        Blind SQL injection (like column-based blind SQLi in myStickymenu v2.8.6)
        does NOT cause SQL syntax errors — the query executes successfully but
        leaks data through boolean/timing side channels. This means even if the
        target were Java, blind SQLi would likely evade detection.
        """
        # A blind SQL injection payload that produces valid SQL — no exception raised
        # This simulates what would happen: the query executes fine, no crash detected
        blind_sqli_output = (
            "Query executed successfully: "
            "SELECT * FROM wp_options WHERE option_name = 'mystickymenu' "
            "AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT((SELECT user()),0x3a,"
            "FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)\n"
        )
        detected, sanitizer_type = JazzerSanitizer.detect(blind_sqli_output)
        assert detected is False, (
            "Blind SQL injection should NOT be detected — query executes without errors"
        )

    def test_column_based_blind_sqli_not_detected(self):
        """
        Column-based blind SQL injection (as in myStickymenu v2.8.6) uses
        ORDER BY or UNION SELECT with conditional responses. The CRS cannot
        detect this because:
        1. PHP is not a supported language
        2. Even for Java, the detection relies on SQL syntax errors, not
           side-channel analysis (timing/boolean responses)
        """
        # Typical column-based blind SQLi — no error, just different response
        column_blind_output = (
            "HTTP/1.1 200 OK\n"
            "Content-Type: text/html\n\n"
            "<!-- Response differs based on injected condition -->\n"
        )
        detected, sanitizer_type = JazzerSanitizer.detect(column_blind_output)
        assert detected is False, (
            "Column-based blind SQLi produces no detectable crash signature"
        )

    def test_supported_languages_for_sqli_detection(self):
        """
        SQL injection detection is only available for Java/JVM via Jazzer.
        C/C++ targets use AddressSanitizer etc. for memory safety bugs only.
        PHP, Python, Ruby, and other web languages are not supported.
        """
        # Java/JVM — has SQL injection detection
        jazzer_types = get_sanitizer_list("jazzer")
        assert "SQLInjection" in jazzer_types

        # C/C++ — no SQL injection detection (memory safety only)
        address_types = get_sanitizer_list("address")
        assert "SQLInjection" not in address_types

        # Unsupported languages return empty
        for lang in ["php", "python", "ruby", "javascript"]:
            assert get_sanitizer_list(lang) == [], (
                f"{lang} should have no sanitizer support"
            )


if __name__ == "__main__":
    pytest.main()
