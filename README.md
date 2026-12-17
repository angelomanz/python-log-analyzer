
# Python SSH Log Analyzer

A lightweight Python security automation tool that parses Linux authentication logs (`auth.log`), identifies failed SSH login patterns, and flags potential brute-force attackers based on configurable thresholds.

## Objective
Manual log review does not scale during security incidents. This script automates triage by extracting Indicators of Compromise (source IP addresses and targeted usernames) and alerting when failed attempts exceed normal baseline behavior.

## Features
- **Regex Log Parsing:** Extracts source IPs and usernames from both valid and invalid user login failures.
- **Brute-Force Detection:** Flags IP addresses exceeding a configurable failed-attempt threshold (`BRUTE_FORCE_THRESHOLD = 3`).
- **Zero External Dependencies:** Built exclusively with Python's standard library (`re`, `collections`).

## Usage
1. Clone the repository:
   ```bash
   git clone [https://github.com/angelomanz/python-log-analyzer.git](https://github.com/angelomanz/python-log-analyzer.git)
   cd python-log-analyzer
