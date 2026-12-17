import re
from collections import Counter

LOG_FILE = "sample_auth.log"
BRUTE_FORCE_THRESHOLD = 3


def parse_auth_log(file_path):
    """Parses SSH auth logs for failed login attempts and extracts source IPs."""
    failed_ips = []
    targeted_users = []

    pattern = re.compile(
        r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
    )

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line in file:
                match = pattern.search(line)
                if match:
                    username, ip_address = match.groups()
                    targeted_users.append(username)
                    failed_ips.append(ip_address)
    except FileNotFoundError:
        print(f"[ERROR] Log file '{file_path}' not found.")
        return Counter(), Counter()

    return Counter(failed_ips), Counter(targeted_users)


def generate_report(ip_counts, user_counts):
    """Prints a security summary and flags IPs exceeding the brute-force threshold."""
    print("=" * 50)
    print("SSH AUTHENTICATION LOG ANALYSIS REPORT")
    print("=" * 50)
    print(f"Total Failed Login Attempts: {sum(ip_counts.values())}\n")

    print("[!] High-Risk IPs (Brute-Force Candidates):")
    flagged = False
    for ip, count in ip_counts.most_common():
        if count >= BRUTE_FORCE_THRESHOLD:
            print(f"  - {ip}: {count} failed attempts [ALERT]")
            flagged = True
    if not flagged:
        print("  - None exceeded threshold.")

    print("\n[*] Most Targeted Usernames:")
    for user, count in user_counts.most_common(5):
        print(f"  - {user}: {count} attempts")
    print("=" * 50)


if __name__ == "__main__":
    ips, users = parse_auth_log(LOG_FILE)
    generate_report(ips, users)
