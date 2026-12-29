"""SSH Brute Force Detector.

Reads an SSH authentication log and counts failed logins per source IP.
Any IP at or above the threshold is flagged with ALERT and tagged with
MITRE ATT&CK T1110.001 (Brute Force: Password Guessing).

If an IP that already hit the threshold then logs in successfully, it is
flagged CRITICAL: the password may have been guessed. That is tagged with
MITRE ATT&CK T1078 (Valid Accounts).

An IP that tries several different usernames is flagged SPRAY and tagged with
MITRE ATT&CK T1110.003 (Brute Force: Password Spraying).

With --window, an IP only gets ALERT when it reaches the threshold inside
that many minutes, the way a SIEM rule counts ("5 failures in 1 minute").

Usage:
    python3 detector.py                      # reads sample.log, threshold 3
    python3 detector.py /var/log/auth.log    # reads another log
    python3 detector.py /var/log/auth.log.2.gz   # reads a rotated, compressed log
    python3 detector.py sample.log --threshold 5
    python3 detector.py --window 1           # ALERT only on 3+ failures in 1 minute
    python3 detector.py --json               # JSON output for a SIEM or ticket
"""
import argparse
import gzip
import json
import re
import sys
from datetime import datetime, timedelta

DEFAULT_LOG = "sample.log"
DEFAULT_THRESHOLD = 3
DEFAULT_USERS = 3
MAX_NAMES_SHOWN = 5

# MITRE ATT&CK techniques
MITRE_BRUTE_FORCE = "T1110.001"  # Brute Force: Password Guessing
MITRE_SPRAYING = "T1110.003"     # Brute Force: Password Spraying
MITRE_VALID_ACCOUNTS = "T1078"   # Valid Accounts (login with a guessed password)


# The attacker chooses the username, so it cannot be trusted. Someone can log in
# as "x from 8.8.8.8" to make the log line show a fake address. sshd writes the
# real address last, so the pattern is tied to the end of the line.
#
# Servers that ask for the password through PAM write "keyboard-interactive/pam"
# instead of "password". "Failed publickey" and "Failed none" are left out:
# normal SSH clients cause them before the real login.
FAILED_LOGIN = re.compile(
    r"Failed (?:password|keyboard-interactive\S*) for (?:invalid user )?(.*) from (\S+)"
    r"(?: port \d+)?(?: ssh\d?)?\]?\s*$"
)


# Same problem for successful logins. A username like "Accepted password for root"
# is copied into the log, so the text only counts right after "sshd[pid]: ".
ACCEPTED_LOGIN = re.compile(
    r"^[^\[\]]*sshd[^\[\]\s]*\[\d+\]: Accepted \S+ for (.*) from (\S+) port \d+"
)


REPEATED = re.compile(r"\]: message repeated (\d+) times: \[ $")


def parse_failed_login(line):
    """Return (user, ip) if the line is a failed SSH login, else None."""
    match = FAILED_LOGIN.search(line)
    if match is None:
        return None
    return match.group(1), match.group(2)


def failure_count(line):
    """Return how many failed logins one log line stands for.

    To save space, rsyslog can fold identical lines into one:
    "message repeated 5 times: [ Failed password for root from ... ]"
    That is 5 failures, not 1. Only the text before "Failed" is checked,
    because the attacker controls the username after it.
    """
    if parse_failed_login(line) is None:
        return 0
    match = REPEATED.search(line.split("Failed ", 1)[0])
    if match is None:
        return 1
    return int(match.group(1))


def parse_failed_ip(line):
    """Return the source IP if the line is a failed SSH login, else None."""
    login = parse_failed_login(line)
    if login is None:
        return None
    return login[1]


def parse_timestamp(line):
    """Return the time at the start of a log line as a datetime, else None.

    Works for the classic syslog format ("Nov 10 09:15:01 server sshd...")
    and the ISO format newer Ubuntu and Debian servers write
    ("2024-11-10T09:15:01.123456+00:00 server sshd...").

    Classic syslog lines have no year, so the year is set to 2000 (a leap
    year, so Feb 29 still works). Only the gaps between lines matter here.
    """
    parts = line.split()
    if not parts:
        return None
    # ISO format: the whole timestamp is the first word
    try:
        stamp = datetime.fromisoformat(parts[0])
        return stamp.replace(tzinfo=None)  # same server clock, so drop the offset
    except ValueError:
        pass
    # Classic syslog format: the first three words, e.g. "Nov 10 09:15:01"
    if len(parts) < 3:
        return None
    try:
        return datetime.strptime("2000 " + " ".join(parts[:3]), "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_accepted(line):
    """Return (user, ip) if the line is a successful SSH login, else None.

    Works for both "Accepted password" and "Accepted publickey" lines.
    """
    match = ACCEPTED_LOGIN.search(line)
    if match is None:
        return None
    return match.group(1), match.group(2)


def peak_failures_in_window(lines, window_minutes):
    """For each IP, find the most failed logins inside any time window of
    `window_minutes` minutes. Returns a dict: ip -> peak count.

    This is how a SIEM rule counts: "10 failures in 5 minutes" is a burst,
    10 failures spread over a whole day is usually a user with a bad memory.
    Failed lines without a readable time are skipped. A "message repeated"
    line has one time for all its failures, so they count as one burst.
    """
    times = {}
    for line in lines:
        ip = parse_failed_ip(line)
        if ip is None:
            continue
        stamp = parse_timestamp(line)
        if stamp is None:
            continue
        times.setdefault(ip, []).extend([stamp] * failure_count(line))

    window = timedelta(minutes=window_minutes)
    peaks = {}
    for ip, stamps in times.items():
        stamps.sort()
        best = 0
        start = 0
        # Slide the window: move `start` forward until the first and last
        # failure fit inside the window, then count what is inside.
        for end in range(len(stamps)):
            while stamps[end] - stamps[start] > window:
                start += 1
            best = max(best, end - start + 1)
        peaks[ip] = best
    return peaks


def count_failed_logins(lines):
    """Count failed logins per IP. Keeps the order IPs first appear in."""
    counts = {}
    for line in lines:
        ip = parse_failed_ip(line)
        if ip is None:
            continue
        counts[ip] = counts.get(ip, 0) + failure_count(line)
    return counts


def find_success_after_failure(lines, threshold=DEFAULT_THRESHOLD):
    """Find successful logins from IPs that already had `threshold` or more
    failed logins. Returns a list of dicts: ip, user, failed_before."""
    failed_so_far = {}
    hits = []
    for line in lines:
        ip = parse_failed_ip(line)
        if ip is not None:
            failed_so_far[ip] = failed_so_far.get(ip, 0) + failure_count(line)
            continue
        accepted = parse_accepted(line)
        if accepted is None:
            continue
        user, ip = accepted
        if failed_so_far.get(ip, 0) >= threshold:
            hits.append({"ip": ip, "user": user, "failed_before": failed_so_far[ip]})
    return hits


def find_spraying(lines, min_users=DEFAULT_USERS):
    """Find IPs with failed logins for `min_users` or more different usernames.
    Returns a list of dicts: ip, usernames (in the order they were tried)."""
    names = {}
    for line in lines:
        login = parse_failed_login(line)
        if login is None:
            continue
        user, ip = login
        tried = names.setdefault(ip, [])
        if user not in tried:
            tried.append(user)
    return [{"ip": ip, "usernames": tried} for ip, tried in names.items()
            if len(tried) >= min_users]


def build_report(counts, threshold=DEFAULT_THRESHOLD, compromises=(),
                 peaks=None, window_minutes=None, spraying=()):
    """Turn the results into report lines.

    CRITICAL lines (success after many failures) come first, because they
    are the ones an analyst must look at right away. Then SPRAY lines (one IP,
    many usernames). Then one line per IP;
    IPs at or above threshold get ALERT and the MITRE ATT&CK technique ID.

    If `peaks` is given (from peak_failures_in_window), an IP only gets ALERT
    when its peak inside the window reaches the threshold, and each line
    shows that peak.
    """
    report = []
    for hit in compromises:
        report.append("CRITICAL " + hit["ip"] + " | login as " + hit["user"]
                      + " after " + str(hit["failed_before"]) + " failed logins"
                      + " | MITRE " + MITRE_VALID_ACCOUNTS)
    for hit in spraying:
        names = hit["usernames"]
        shown = ", ".join(names[:MAX_NAMES_SHOWN])
        if len(names) > MAX_NAMES_SHOWN:
            shown += " and " + str(len(names) - MAX_NAMES_SHOWN) + " more"
        report.append("SPRAY " + hit["ip"] + " | tried " + str(len(names))
                      + " usernames: " + shown + " | MITRE " + MITRE_SPRAYING)
    for ip, total in counts.items():
        line = ip + " | failed logins: " + str(total)
        score = total
        if peaks is not None:
            score = peaks.get(ip, 0)
            line += " | peak " + str(score) + " in " + str(window_minutes) + " min"
        if score >= threshold:
            report.append("ALERT " + line + " | MITRE " + MITRE_BRUTE_FORCE)
        else:
            report.append(line)
    return report


def build_findings(counts, threshold=DEFAULT_THRESHOLD, compromises=(), peaks=None,
                   spraying=()):
    """Same results as build_report, as a list of dicts (for --json).

    With `peaks`, each IP also gets peak_in_window, and severity follows it.
    """
    findings = []
    for hit in compromises:
        findings.append({
            "severity": "critical",
            "ip": hit["ip"],
            "user": hit["user"],
            "failed_logins": hit["failed_before"],
            "description": "successful login after repeated failed logins",
            "mitre": MITRE_VALID_ACCOUNTS,
        })
    for hit in spraying:
        findings.append({
            "severity": "high",
            "ip": hit["ip"],
            "usernames": hit["usernames"],
            "description": "failed logins for many different usernames",
            "mitre": MITRE_SPRAYING,
        })
    for ip, total in counts.items():
        score = total if peaks is None else peaks.get(ip, 0)
        alert = score >= threshold
        finding = {
            "severity": "high" if alert else "info",
            "ip": ip,
            "failed_logins": total,
            "description": "repeated failed SSH logins" if alert else "failed SSH logins below threshold",
            "mitre": MITRE_BRUTE_FORCE if alert else None,
        }
        if peaks is not None:
            finding["peak_in_window"] = score
        findings.append(finding)
    return findings


def read_log(path):
    """Read a log file and return its lines. Files ending in .gz are unpacked.

    Bytes that are not valid text are replaced, so one bad line cannot stop
    the whole check.
    """
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        return f.readlines()


def analyze_log(path, threshold=DEFAULT_THRESHOLD):
    """Read a log file once. Returns (counts, compromises)."""
    lines = read_log(path)
    return count_failed_logins(lines), find_success_after_failure(lines, threshold)


def analyze_file(path, threshold=DEFAULT_THRESHOLD):
    """Read a log file and return the report lines."""
    counts, compromises = analyze_log(path, threshold)
    return build_report(counts, threshold, compromises)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Flag IPs with repeated failed SSH logins.")
    parser.add_argument("logfile", nargs="?", default=DEFAULT_LOG,
                        help="log file to read (default: sample.log)")
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD,
                        help="failed logins needed to raise an ALERT (default: 3)")
    parser.add_argument("--window", type=int, default=None, metavar="MINUTES",
                        help="only ALERT when the threshold is reached inside this many minutes")
    parser.add_argument("--users", type=int, default=DEFAULT_USERS,
                        help="different usernames from one IP needed to raise SPRAY (default: 3)")
    parser.add_argument("--json", action="store_true",
                        help="print the results as JSON instead of text")
    args = parser.parse_args(argv)

    if args.threshold < 1:
        print("Error: --threshold must be 1 or more")
        return 1
    if args.users < 2:
        print("Error: --users must be 2 or more")
        return 1
    if args.window is not None and args.window < 1:
        print("Error: --window must be 1 or more minutes")
        return 1

    try:
        lines = read_log(args.logfile)
    except FileNotFoundError:
        print("Error: log file not found: " + args.logfile)
        return 1
    except PermissionError:
        print("Error: no permission to read " + args.logfile + " (try again with sudo)")
        return 1
    except (gzip.BadGzipFile, EOFError):
        print("Error: not a complete .gz file: " + args.logfile)
        return 1

    counts = count_failed_logins(lines)
    compromises = find_success_after_failure(lines, args.threshold)
    spraying = find_spraying(lines, args.users)
    peaks = None
    if args.window is not None:
        peaks = peak_failures_in_window(lines, args.window)

    if args.json:
        output = {
            "logfile": args.logfile,
            "threshold": args.threshold,
            "window_minutes": args.window,
            "findings": build_findings(counts, args.threshold, compromises, peaks, spraying),
        }
        print(json.dumps(output, indent=2))
        return 0

    for line in build_report(counts, args.threshold, compromises, peaks, args.window, spraying):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())