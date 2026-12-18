"""SSH Brute Force Detector.

Reads an SSH authentication log and counts failed logins per source IP.
Any IP at or above the threshold is flagged with ALERT and tagged with
MITRE ATT&CK T1110.001 (Brute Force: Password Guessing).

Usage:
    python3 detector.py                      # reads sample.log, threshold 3
    python3 detector.py /var/log/auth.log    # reads another log
    python3 detector.py sample.log --threshold 5
"""
import argparse
import sys

DEFAULT_LOG = "sample.log"
DEFAULT_THRESHOLD = 3

# MITRE ATT&CK technique for repeated failed logins from one IP
MITRE_BRUTE_FORCE = "T1110.001"  # Brute Force: Password Guessing


def parse_failed_ip(line):
    """Return the source IP if the line is a failed SSH login, else None."""
    if "Failed password" not in line or "from " not in line:
        return None
    parts = line.split("from ")[1].split()
    if not parts:
        return None
    return parts[0]


def count_failed_logins(lines):
    """Count failed logins per IP. Keeps the order IPs first appear in."""
    counts = {}
    for line in lines:
        ip = parse_failed_ip(line)
        if ip is None:
            continue
        if ip in counts:
            counts[ip] += 1
        else:
            counts[ip] = 1
    return counts


def build_report(counts, threshold=DEFAULT_THRESHOLD):
    """Turn the counts into report lines. IPs at or above threshold get ALERT
    and the MITRE ATT&CK technique ID."""
    report = []
    for ip, total in counts.items():
        if total >= threshold:
            report.append("ALERT " + ip + " | failed logins: " + str(total)
                          + " | MITRE " + MITRE_BRUTE_FORCE)
        else:
            report.append(ip + " | failed logins: " + str(total))
    return report


def analyze_file(path, threshold=DEFAULT_THRESHOLD):
    """Read a log file and return the report lines."""
    with open(path) as f:
        counts = count_failed_logins(f)
    return build_report(counts, threshold)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Flag IPs with repeated failed SSH logins.")
    parser.add_argument("logfile", nargs="?", default=DEFAULT_LOG,
                        help="log file to read (default: sample.log)")
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD,
                        help="failed logins needed to raise an ALERT (default: 3)")
    args = parser.parse_args(argv)

    if args.threshold < 1:
        print("Error: --threshold must be 1 or more")
        return 1

    try:
        report = analyze_file(args.logfile, args.threshold)
    except FileNotFoundError:
        print("Error: log file not found: " + args.logfile)
        return 1

    for line in report:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())