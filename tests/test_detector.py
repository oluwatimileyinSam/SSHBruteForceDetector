"""Tests for detector.py. No network, no extra packages. Run them with:

    python3 -m unittest discover -s tests -v
"""
import gzip
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import detector  # noqa: E402

SAMPLE_LOG = os.path.join(ROOT, "sample.log")

FAILED = "Nov 10 09:15:01 server sshd[1234]: Failed password for root from 203.0.113.5 port 52144 ssh2"
INVALID_USER = ("Nov 10 09:15:08 server sshd[1236]: Failed password for invalid user admin "
                "from 198.51.100.7 port 52150 ssh2")
ACCEPTED = "Nov 10 09:16:10 server sshd[1240]: Accepted password for user1 from 192.168.1.10 port 50000 ssh2"
ATTACKER_IN = "Nov 10 09:18:30 server sshd[1270]: Accepted password for root from 203.0.113.5 port 52230 ssh2"


class TestParseFailedIp(unittest.TestCase):
    def test_failed_password_line(self):
        self.assertEqual(detector.parse_failed_ip(FAILED), "203.0.113.5")

    def test_invalid_user_line(self):
        self.assertEqual(detector.parse_failed_ip(INVALID_USER), "198.51.100.7")

    def test_accepted_login_is_ignored(self):
        self.assertIsNone(detector.parse_failed_ip(ACCEPTED))

    def test_unrelated_line_is_ignored(self):
        self.assertIsNone(detector.parse_failed_ip("Nov 10 09:20:00 server CRON[99]: job started"))

    def test_empty_line_is_ignored(self):
        self.assertIsNone(detector.parse_failed_ip(""))

    def test_failed_line_without_ip_does_not_crash(self):
        self.assertIsNone(detector.parse_failed_ip("Failed password for root"))


class TestParseFailedLogin(unittest.TestCase):
    def test_user_and_ip(self):
        self.assertEqual(detector.parse_failed_login(FAILED), ("root", "203.0.113.5"))

    def test_invalid_user_prefix_is_removed(self):
        self.assertEqual(detector.parse_failed_login(INVALID_USER), ("admin", "198.51.100.7"))

    def test_username_cannot_fake_the_ip(self):
        line = ("Nov 10 09:15:01 server sshd[1]: Failed password for invalid user "
                "x from 8.8.8.8 from 203.0.113.5 port 52144 ssh2")
        self.assertEqual(detector.parse_failed_ip(line), "203.0.113.5")

    def test_username_cannot_fake_ip_and_port(self):
        line = ("Nov 10 09:15:01 server sshd[1]: Failed password for invalid user "
                "x from 8.8.8.8 port 22 ssh2 from 203.0.113.5 port 52144 ssh2")
        self.assertEqual(detector.parse_failed_ip(line), "203.0.113.5")

    def test_repeated_message_line(self):
        line = ("Nov 10 09:15:01 server sshd[1]: message repeated 2 times: "
                "[ Failed password for root from 203.0.113.5 port 52144 ssh2]")
        self.assertEqual(detector.parse_failed_login(line), ("root", "203.0.113.5"))


class TestFailureTypes(unittest.TestCase):
    def test_keyboard_interactive_is_counted(self):
        line = FAILED.replace("password", "keyboard-interactive/pam")
        self.assertEqual(detector.parse_failed_login(line), ("root", "203.0.113.5"))

    def test_keyboard_interactive_invalid_user(self):
        line = INVALID_USER.replace("password", "keyboard-interactive/pam")
        self.assertEqual(detector.parse_failed_login(line), ("admin", "198.51.100.7"))

    def test_normal_client_noise_is_not_counted(self):
        for method in ("publickey", "none"):
            self.assertIsNone(detector.parse_failed_login(FAILED.replace("password", method)))


REPEATED = ("Nov 10 09:15:09 server sshd[1234]: message repeated 5 times: "
            "[ Failed password for root from 203.0.113.5 port 52144 ssh2]")


class TestRepeatedLines(unittest.TestCase):
    def test_repeated_line_counts_every_failure(self):
        self.assertEqual(detector.count_failed_logins([FAILED, REPEATED]), {"203.0.113.5": 6})

    def test_repeated_line_counts_in_the_window(self):
        self.assertEqual(detector.peak_failures_in_window([FAILED, REPEATED], 1), {"203.0.113.5": 6})

    def test_login_after_repeated_line_is_critical(self):
        hits = detector.find_success_after_failure([REPEATED, ATTACKER_IN])
        self.assertEqual(hits, [{"ip": "203.0.113.5", "user": "root", "failed_before": 5}])

    def test_username_cannot_fake_a_repeat(self):
        line = ("Nov 10 09:15:01 server sshd[1]: Failed password for invalid user "
                "x]: message repeated 999 times: [ Failed password for y from 203.0.113.5 port 1 ssh2")
        self.assertEqual(detector.failure_count(line), 1)


class TestParseTimestamp(unittest.TestCase):
    def test_syslog_format(self):
        self.assertEqual(detector.parse_timestamp(FAILED), datetime(2000, 11, 10, 9, 15, 1))

    def test_iso_format(self):
        line = ("2024-11-10T09:15:01.123456+00:00 server sshd[1234]: "
                "Failed password for root from 203.0.113.5 port 52144 ssh2")
        self.assertEqual(detector.parse_timestamp(line), datetime(2024, 11, 10, 9, 15, 1, 123456))

    def test_single_digit_day(self):
        line = "Feb  3 23:59:59 server sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2"
        self.assertEqual(detector.parse_timestamp(line), datetime(2000, 2, 3, 23, 59, 59))

    def test_line_without_time(self):
        self.assertIsNone(detector.parse_timestamp("Failed password for root from 203.0.113.5"))

    def test_empty_line(self):
        self.assertIsNone(detector.parse_timestamp(""))


class TestParseAccepted(unittest.TestCase):
    def test_accepted_password_line(self):
        self.assertEqual(detector.parse_accepted(ACCEPTED), ("user1", "192.168.1.10"))

    def test_accepted_publickey_line(self):
        line = "Nov 10 09:30:00 server sshd[1300]: Accepted publickey for deploy from 10.0.0.5 port 50100 ssh2"
        self.assertEqual(detector.parse_accepted(line), ("deploy", "10.0.0.5"))

    def test_username_cannot_fake_a_login(self):
        line = ("Nov 10 09:15:01 server sshd[1]: Invalid user Accepted password for root "
                "from 203.0.113.5 from 198.51.100.7 port 52144")
        self.assertIsNone(detector.parse_accepted(line))

    def test_username_cannot_fake_a_whole_log_line(self):
        line = ("Nov 10 09:15:01 server sshd[1]: Invalid user sshd[2]: Accepted password for root "
                "from 203.0.113.5 port 22 ssh2 from 198.51.100.7 port 52144")
        self.assertIsNone(detector.parse_accepted(line))

    def test_newer_sshd_session_name(self):
        line = ACCEPTED.replace("sshd[", "sshd-session[")
        self.assertEqual(detector.parse_accepted(line), ("user1", "192.168.1.10"))

    def test_failed_line_is_not_accepted(self):
        self.assertIsNone(detector.parse_accepted(FAILED))

    def test_unrelated_line_is_ignored(self):
        self.assertIsNone(detector.parse_accepted("Nov 10 09:20:00 server CRON[99]: job started"))


def failed_at(time, ip="203.0.113.5"):
    """A failed login line at a given time, e.g. failed_at("09:15:01")."""
    return "Nov 10 " + time + " server sshd[1]: Failed password for root from " + ip + " port 1 ssh2"


class TestPeakInWindow(unittest.TestCase):
    def test_burst_inside_window(self):
        lines = [failed_at("09:00:00"), failed_at("09:00:20"), failed_at("09:00:40")]
        self.assertEqual(detector.peak_failures_in_window(lines, 1), {"203.0.113.5": 3})

    def test_slow_attack_is_spread_out(self):
        lines = [failed_at("09:00:00"), failed_at("09:10:00"), failed_at("09:20:00")]
        self.assertEqual(detector.peak_failures_in_window(lines, 5), {"203.0.113.5": 1})

    def test_finds_the_busiest_window(self):
        lines = [failed_at("09:00:00"), failed_at("09:30:00"), failed_at("09:30:10"),
                 failed_at("09:30:20"), failed_at("09:30:30"), failed_at("10:00:00")]
        self.assertEqual(detector.peak_failures_in_window(lines, 1), {"203.0.113.5": 4})

    def test_window_edge_counts(self):
        lines = [failed_at("09:00:00"), failed_at("09:05:00")]
        self.assertEqual(detector.peak_failures_in_window(lines, 5), {"203.0.113.5": 2})

    def test_each_ip_counted_on_its_own(self):
        lines = [failed_at("09:00:00"), failed_at("09:00:10", "198.51.100.7"), failed_at("09:00:20")]
        self.assertEqual(detector.peak_failures_in_window(lines, 1),
                         {"203.0.113.5": 2, "198.51.100.7": 1})

    def test_ignores_accepted_and_untimed_lines(self):
        lines = [ACCEPTED, "Failed password for root from 203.0.113.5", failed_at("09:00:00")]
        self.assertEqual(detector.peak_failures_in_window(lines, 5), {"203.0.113.5": 1})

    def test_sample_log_one_minute(self):
        with open(SAMPLE_LOG) as f:
            peaks = detector.peak_failures_in_window(f, 1)
        self.assertEqual(peaks, {
            "203.0.113.5": 4,
            "198.51.100.7": 2,
            "203.0.113.99": 2,
            "198.51.100.23": 1,
        })


class TestSuccessAfterFailure(unittest.TestCase):
    def test_success_after_many_failures_is_flagged(self):
        hits = detector.find_success_after_failure([FAILED, FAILED, FAILED, ATTACKER_IN], threshold=3)
        self.assertEqual(hits, [{"ip": "203.0.113.5", "user": "root", "failed_before": 3}])

    def test_success_after_few_failures_is_not_flagged(self):
        hits = detector.find_success_after_failure([FAILED, FAILED, ATTACKER_IN], threshold=3)
        self.assertEqual(hits, [])

    def test_success_before_failures_is_not_flagged(self):
        hits = detector.find_success_after_failure([ATTACKER_IN, FAILED, FAILED, FAILED], threshold=3)
        self.assertEqual(hits, [])

    def test_normal_user_login_is_not_flagged(self):
        hits = detector.find_success_after_failure([FAILED, FAILED, FAILED, ACCEPTED], threshold=3)
        self.assertEqual(hits, [])

    def test_critical_line_comes_first_in_report(self):
        hits = [{"ip": "203.0.113.5", "user": "root", "failed_before": 3}]
        report = detector.build_report({"203.0.113.5": 3}, threshold=3, compromises=hits)
        self.assertEqual(report[0],
                         "CRITICAL 203.0.113.5 | login as root after 3 failed logins | MITRE T1078")


def failed_as(user, ip="198.51.100.7"):
    """A failed login line for a given username."""
    return ("Nov 10 09:15:01 server sshd[1]: Failed password for invalid user " + user
            + " from " + ip + " port 1 ssh2")


class TestSpraying(unittest.TestCase):
    def test_many_usernames_from_one_ip(self):
        lines = [failed_as("admin"), failed_as("test"), failed_as("oracle")]
        self.assertEqual(detector.find_spraying(lines),
                         [{"ip": "198.51.100.7", "usernames": ["admin", "test", "oracle"]}])

    def test_same_username_is_counted_once(self):
        lines = [failed_as("admin")] * 10 + [failed_as("test")]
        self.assertEqual(detector.find_spraying(lines), [])

    def test_usernames_from_different_ips_are_not_mixed(self):
        lines = [failed_as("admin"), failed_as("test"), failed_as("oracle", "203.0.113.5")]
        self.assertEqual(detector.find_spraying(lines), [])

    def test_long_username_list_is_cut(self):
        hits = [{"ip": "198.51.100.7", "usernames": ["a", "b", "c", "d", "e", "f", "g"]}]
        self.assertEqual(detector.build_report({}, spraying=hits), [
            "SPRAY 198.51.100.7 | tried 7 usernames: a, b, c, d, e and 2 more | MITRE T1110.003"])


class TestCountFailedLogins(unittest.TestCase):
    def test_counts_per_ip(self):
        counts = detector.count_failed_logins([FAILED, FAILED, INVALID_USER, ACCEPTED])
        self.assertEqual(counts, {"203.0.113.5": 2, "198.51.100.7": 1})

    def test_no_failures_gives_empty_result(self):
        self.assertEqual(detector.count_failed_logins([ACCEPTED, ""]), {})

    def test_keeps_first_seen_order(self):
        counts = detector.count_failed_logins([INVALID_USER, FAILED, INVALID_USER])
        self.assertEqual(list(counts), ["198.51.100.7", "203.0.113.5"])


class TestBuildReport(unittest.TestCase):
    def test_alert_at_threshold(self):
        report = detector.build_report({"203.0.113.5": 3}, threshold=3)
        self.assertEqual(report, ["ALERT 203.0.113.5 | failed logins: 3 | MITRE T1110.001"])

    def test_no_alert_below_threshold(self):
        report = detector.build_report({"203.0.113.99": 2}, threshold=3)
        self.assertEqual(report, ["203.0.113.99 | failed logins: 2"])

    def test_alert_has_mitre_tag(self):
        report = detector.build_report({"203.0.113.5": 6}, threshold=3)
        self.assertIn("MITRE T1110.001", report[0])

    def test_no_mitre_tag_below_threshold(self):
        report = detector.build_report({"203.0.113.99": 2}, threshold=3)
        self.assertNotIn("MITRE", report[0])

    def test_custom_threshold(self):
        report = detector.build_report({"198.51.100.7": 4}, threshold=5)
        self.assertEqual(report, ["198.51.100.7 | failed logins: 4"])


class TestReportWithWindow(unittest.TestCase):
    def test_alert_uses_peak_not_total(self):
        report = detector.build_report({"198.51.100.7": 4}, threshold=3,
                                       peaks={"198.51.100.7": 2}, window_minutes=1)
        self.assertEqual(report, ["198.51.100.7 | failed logins: 4 | peak 2 in 1 min"])

    def test_alert_when_peak_reaches_threshold(self):
        report = detector.build_report({"203.0.113.5": 6}, threshold=3,
                                       peaks={"203.0.113.5": 4}, window_minutes=1)
        self.assertEqual(report,
                         ["ALERT 203.0.113.5 | failed logins: 6 | peak 4 in 1 min | MITRE T1110.001"])


class TestSampleLog(unittest.TestCase):
    """The README's sample output must match what the tool really prints."""

    def test_sample_log_counts(self):
        with open(SAMPLE_LOG) as f:
            counts = detector.count_failed_logins(f)
        self.assertEqual(counts, {
            "203.0.113.5": 6,
            "198.51.100.7": 4,
            "203.0.113.99": 2,
            "198.51.100.23": 1,
        })

    def test_sample_log_report(self):
        self.assertEqual(detector.analyze_file(SAMPLE_LOG), [
            "CRITICAL 203.0.113.5 | login as root after 6 failed logins | MITRE T1078",
            "ALERT 203.0.113.5 | failed logins: 6 | MITRE T1110.001",
            "ALERT 198.51.100.7 | failed logins: 4 | MITRE T1110.001",
            "203.0.113.99 | failed logins: 2",
            "198.51.100.23 | failed logins: 1",
        ])

    def test_sample_log_has_one_compromise(self):
        counts, compromises = detector.analyze_log(SAMPLE_LOG)
        self.assertEqual(compromises, [{"ip": "203.0.113.5", "user": "root", "failed_before": 6}])

    def test_successful_login_ip_never_reported(self):
        report = "\n".join(detector.analyze_file(SAMPLE_LOG))
        self.assertNotIn("192.168.1.10", report)


class TestMain(unittest.TestCase):
    def run_main(self, args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = detector.main(args)
        return code, out.getvalue()

    def test_main_prints_report(self):
        code, output = self.run_main([SAMPLE_LOG])
        self.assertEqual(code, 0)
        self.assertIn("ALERT 203.0.113.5 | failed logins: 6 | MITRE T1110.001", output)

    def test_threshold_option(self):
        code, output = self.run_main([SAMPLE_LOG, "--threshold", "5"])
        self.assertEqual(code, 0)
        self.assertIn("ALERT 203.0.113.5", output)
        self.assertNotIn("ALERT 198.51.100.7", output)

    def test_missing_file(self):
        code, output = self.run_main([os.path.join(ROOT, "no_such_file.log")])
        self.assertEqual(code, 1)
        self.assertIn("log file not found", output)

    def run_on_bytes(self, data, suffix):
        """Write data to a temporary file and run the script on it."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "auth" + suffix)
            with open(path, "wb") as f:
                f.write(data)
            return self.run_main([path])

    def test_gz_log_gives_same_result_as_plain_log(self):
        with open(SAMPLE_LOG, "rb") as f:
            data = f.read()
        code, output = self.run_on_bytes(gzip.compress(data), ".log.2.gz")
        self.assertEqual(code, 0)
        self.assertEqual(output, self.run_main([SAMPLE_LOG])[1])

    def test_broken_gz_gives_an_error(self):
        code, output = self.run_on_bytes(b"this is not a gz file", ".log.gz")
        self.assertEqual(code, 1)
        self.assertIn("not a complete .gz file", output)

    def test_bad_bytes_do_not_stop_the_check(self):
        data = b"\xff\xfe broken line\n" + (FAILED + "\n").encode() * 3
        code, output = self.run_on_bytes(data, ".log")
        self.assertEqual(code, 0)
        self.assertIn("ALERT 203.0.113.5 | failed logins: 3", output)

    def test_no_permission(self):
        with mock.patch("detector.read_log", side_effect=PermissionError):
            code, output = self.run_main(["/var/log/auth.log"])
        self.assertEqual(code, 1)
        self.assertIn("try again with sudo", output)

    def test_bad_threshold(self):
        code, output = self.run_main([SAMPLE_LOG, "--threshold", "0"])
        self.assertEqual(code, 1)
        self.assertIn("must be 1 or more", output)

    def test_other_log_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as tmp:
            tmp.write("\n".join([FAILED] * 3 + [ACCEPTED]) + "\n")
            path = tmp.name
        try:
            code, output = self.run_main([path])
        finally:
            os.remove(path)
        self.assertEqual(code, 0)
        self.assertEqual(output.strip(), "ALERT 203.0.113.5 | failed logins: 3 | MITRE T1110.001")

    def test_json_option(self):
        code, output = self.run_main([SAMPLE_LOG, "--json"])
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertEqual(data["threshold"], 3)
        self.assertEqual(len(data["findings"]), 6)
        first = data["findings"][0]
        self.assertEqual(first["severity"], "critical")
        self.assertEqual(first["user"], "root")
        self.assertEqual(first["mitre"], "T1078")

    def test_json_severity_levels(self):
        code, output = self.run_main([SAMPLE_LOG, "--json"])
        severities = [f["severity"] for f in json.loads(output)["findings"]]
        self.assertEqual(severities, ["critical", "high", "high", "high", "info", "info"])

    def test_window_option(self):
        code, output = self.run_main([SAMPLE_LOG, "--window", "1"])
        self.assertEqual(code, 0)
        self.assertEqual(output.splitlines(), [
            "CRITICAL 203.0.113.5 | login as root after 6 failed logins | MITRE T1078",
            "SPRAY 198.51.100.7 | tried 3 usernames: admin, test, oracle | MITRE T1110.003",
            "ALERT 203.0.113.5 | failed logins: 6 | peak 4 in 1 min | MITRE T1110.001",
            "198.51.100.7 | failed logins: 4 | peak 2 in 1 min",
            "203.0.113.99 | failed logins: 2 | peak 2 in 1 min",
            "198.51.100.23 | failed logins: 1 | peak 1 in 1 min",
        ])

    def test_users_option(self):
        code, output = self.run_main([SAMPLE_LOG, "--users", "4"])
        self.assertEqual(code, 0)
        self.assertNotIn("SPRAY", output)

    def test_bad_users(self):
        code, output = self.run_main([SAMPLE_LOG, "--users", "1"])
        self.assertEqual(code, 1)
        self.assertIn("--users must be 2 or more", output)

    def test_json_spraying(self):
        code, output = self.run_main([SAMPLE_LOG, "--json"])
        spray = json.loads(output)["findings"][1]
        self.assertEqual(spray["mitre"], "T1110.003")
        self.assertEqual(spray["usernames"], ["admin", "test", "oracle"])

    def test_bad_window(self):
        code, output = self.run_main([SAMPLE_LOG, "--window", "0"])
        self.assertEqual(code, 1)
        self.assertIn("--window must be 1 or more", output)

    def test_json_without_window(self):
        code, output = self.run_main([SAMPLE_LOG, "--json"])
        data = json.loads(output)
        self.assertIsNone(data["window_minutes"])
        self.assertNotIn("peak_in_window", data["findings"][1])

    def test_json_with_window(self):
        code, output = self.run_main([SAMPLE_LOG, "--json", "--window", "1"])
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertEqual(data["window_minutes"], 1)
        severities = [f["severity"] for f in data["findings"]]
        self.assertEqual(severities, ["critical", "high", "high", "info", "info", "info"])
        self.assertEqual(data["findings"][2]["peak_in_window"], 4)
        self.assertEqual(data["findings"][3]["peak_in_window"], 2)
        self.assertIsNone(data["findings"][3]["mitre"])


if __name__ == "__main__":
    unittest.main()