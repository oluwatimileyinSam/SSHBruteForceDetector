# SSH Brute Force Detector

[![tests](https://github.com/oluwatimileyinSam/SSHBruteForceDetector/actions/workflows/tests.yml/badge.svg)](https://github.com/oluwatimileyinSam/SSHBruteForceDetector/actions/workflows/tests.yml)

A small Python script that reads an SSH authentication log and flags IP addresses with repeated failed logins, the basic pattern of a brute force or password guessing attack.

## How it works

The script reads the log line by line. When a line contains "Failed password" or "Failed keyboard-interactive" (the same thing on servers that ask through PAM), it pulls out the source IP and adds one to that IP's count. A line like "message repeated 5 times: [ Failed password ... ]" counts as 5, because syslog folds identical lines into one. At the end it prints every IP with its number of failed logins. Any IP at or above the threshold gets ALERT in front. Unrelated lines are ignored.

It also watches successful logins. If an IP that already failed at or above the threshold then logs in, the script prints a CRITICAL line first: the attacker may have guessed the password. Normal logins from IPs with no failures are not reported.

It also counts how many different usernames each IP tried. Three or more gives a SPRAY line, because one IP walking through a list of accounts is a different attack from one IP hammering a single account. This count covers the whole log, even with --window, because spraying is often slow on purpose.

The default threshold is 3. Raise it to reduce noise, lower it to catch slower attacks.

With --window the script also reads the time on each line and only raises ALERT when an IP reaches the threshold inside that many minutes. That is how a SIEM rule counts: 5 failures in 1 minute is a script guessing passwords, 5 failures across a whole day is usually a person who forgot their password. It reads both the classic syslog time (Nov 10 09:15:01) and the ISO time newer Ubuntu and Debian servers write (2024-11-10T09:15:01.123456+00:00).

## Run it

    git clone https://github.com/oluwatimileyinSam/SSHBruteForceDetector.git
    cd SSHBruteForceDetector
    python3 detector.py

Options:

    python3 detector.py /var/log/auth.log        # read another log file
    python3 detector.py /var/log/auth.log.2.gz   # read a rotated, compressed log
    python3 detector.py sample.log --threshold 5 # change the alert threshold
    python3 detector.py --window 1               # ALERT only on 3+ failures inside 1 minute
    python3 detector.py --users 5                # SPRAY only on 5+ different usernames
    python3 detector.py --json                   # JSON output for a SIEM or ticket

No extra packages needed.

## Sample output

    CRITICAL 203.0.113.5 | login as root after 6 failed logins | MITRE T1078
    SPRAY 198.51.100.7 | tried 3 usernames: admin, test, oracle | MITRE T1110.003
    ALERT 203.0.113.5 | failed logins: 6 | MITRE T1110.001
    ALERT 198.51.100.7 | failed logins: 4 | MITRE T1110.001
    203.0.113.99 | failed logins: 2
    198.51.100.23 | failed logins: 1

With --window 1 the slower IP drops out of ALERT, because it never fails 3 times inside one minute:

    CRITICAL 203.0.113.5 | login as root after 6 failed logins | MITRE T1078
    SPRAY 198.51.100.7 | tried 3 usernames: admin, test, oracle | MITRE T1110.003
    ALERT 203.0.113.5 | failed logins: 6 | peak 4 in 1 min | MITRE T1110.001
    198.51.100.7 | failed logins: 4 | peak 2 in 1 min
    203.0.113.99 | failed logins: 2 | peak 2 in 1 min
    198.51.100.23 | failed logins: 1 | peak 1 in 1 min

With --json each finding has severity (critical, high or info), ip, description and mitre, plus failed_logins or, for SPRAY, the list of usernames, so it can be sent to a SIEM or pasted into a ticket. With --window it also has window_minutes and a peak_in_window for each IP.

## MITRE ATT&CK mapping

| Finding | Technique | Why |
|---|---|---|
| ALERT | T1110.001 Brute Force: Password Guessing | many failed passwords from one IP |
| SPRAY | T1110.003 Brute Force: Password Spraying | one IP failed on several different accounts |
| CRITICAL | T1078 Valid Accounts | the same IP then logged in, so a real account may be in the attacker's hands |

SPRAY is a lead, not proof. The log never shows the password that was tried, so the script cannot tell one password on many accounts from many passwords on many accounts.

## Do not trust the username

The attacker picks the username, and sshd writes it into the log. Logging in as `x from 8.8.8.8` gives a line with two addresses:

    Failed password for invalid user x from 8.8.8.8 from 203.0.113.5 port 52144 ssh2

An earlier version of this script read the first one, so an attacker could hide their own IP and get an innocent one blocked. sshd writes the real address last, so the script now reads the end of the line. Tests cover this case.

The same trick can fake a successful login. The username `Accepted password for root from 8.8.8.8` gives this line, where nobody logged in:

    Invalid user Accepted password for root from 8.8.8.8 from 203.0.113.5 port 52144

So "Accepted" only counts when it comes right after `sshd[pid]:`, where sshd itself writes it.

## Triage steps for a CRITICAL

1. Check the IP on AbuseIPDB or VirusTotal.
2. Confirm with the account owner if the login was theirs.
3. If not: disable the account or reset its password, end its sessions, and block the IP.
4. Look at what the account did after the login (commands, new users, cron jobs, SSH keys added).

## Running tests

    python3 -m unittest discover -s tests -v

78 unittest tests cover line parsing, fake addresses in usernames, timestamps, counting, username spraying, the threshold, the time window, the CRITICAL check, the JSON output, the command line options and the sample output above. GitHub Actions runs them on every push (badge at the top).

## In a real SOC

On a Linux server the same lines are in /var/log/auth.log. Older days are in auth.log.1, auth.log.2.gz and so on, and the script reads those too, so you can check when an attack started. A SIEM rule does the same job: count failed SSH logins per source IP in a time window and alert above a limit. A second rule catches a success after many failures, which this script now does too. The --window option is the same idea as a SIEM rule like "10 failures in 5 minutes", for example a Splunk search with bin _time span=5m and stats count by src_ip.

## Skills shown

Log analysis, Linux authentication logs, brute force detection logic, time window correlation, MITRE ATT&CK mapping, JSON output, Python, unit testing, CI with GitHub Actions.

## Author

Oluwatimileyin Fagoyinbo | [LinkedIn](https://linkedin.com/in/oluwatimileyin-fagoyinbo-b08885247)
