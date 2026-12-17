# SSH Brute Force Detector

[![tests](https://github.com/oluwatimileyinSam/SSHBruteForceDetector/actions/workflows/tests.yml/badge.svg)](https://github.com/oluwatimileyinSam/SSHBruteForceDetector/actions/workflows/tests.yml)

A small Python script that reads an SSH authentication log and flags IP addresses with repeated failed logins, the basic pattern of a brute force or password guessing attack.

## How it works

The script reads the log line by line. When a line contains "Failed password", it pulls out the source IP and adds one to that IP's count. At the end it prints every IP with its number of failed logins. Any IP at or above the threshold gets ALERT in front. Successful logins and unrelated lines are ignored.

The default threshold is 3. Raise it to reduce noise, lower it to catch slower attacks.

## Run it

    git clone https://github.com/oluwatimileyinSam/SSHBruteForceDetector.git
    cd SSHBruteForceDetector
    python3 detector.py

Options:

    python3 detector.py /var/log/auth.log        # read another log file
    python3 detector.py sample.log --threshold 5 # change the alert threshold

No extra packages needed.

## Sample output

    ALERT 203.0.113.5 | failed logins: 6
    ALERT 198.51.100.7 | failed logins: 4
    203.0.113.99 | failed logins: 2
    198.51.100.23 | failed logins: 1

## Running tests

    python3 -m unittest discover -s tests -v

20 unittest tests cover line parsing, counting, the threshold, the command line options and the sample output above. GitHub Actions runs them on every push (badge at the top).

## In a real SOC

On a Linux server the same lines are in /var/log/auth.log. A SIEM rule does the same job: count failed SSH logins per source IP in a time window and alert above a limit. Next step for this script: add a time window, and flag an IP that fails many times and then succeeds (possible compromised account).

## Skills shown

Log analysis, Linux authentication logs, brute force detection logic, Python, unit testing, CI with GitHub Actions.

## Author

Oluwatimileyin Fagoyinbo | [LinkedIn](https://linkedin.com/in/oluwatimileyin-fagoyinbo-b08885247)
