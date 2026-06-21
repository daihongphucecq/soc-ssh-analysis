#!/usr/bin/env python3
"""
analyze.py - turn a raw SSH auth log into ranked, defensible signal.

Dependency-free. Parses OpenSSH "Failed password" lines and reports:
  - total failed SSH logins
  - top source IPs by attempt count
  - top targeted usernames (the bot default-account playbook)

Usage:
    python3 analyze.py /var/log/auth.log          # a real server
    python3 analyze.py sample/auth.sample.log      # the included synthetic demo

The aggregate numbers published on dhf.io.vn come from running this on my own
server's auth logs. The committed sample/ data is small + synthetic so the
script runs out of the box and the logic is verifiable.
"""
import re
import sys
from collections import Counter

# OpenSSH: "Failed password for <user> from <ip> port ..."
#          "Failed password for invalid user <user> from <ip> port ..."
FAIL = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def analyze(path):
    total = 0
    by_ip = Counter()
    by_user = Counter()
    with open(path, "r", errors="ignore") as fh:
        for line in fh:
            m = FAIL.search(line)
            if not m:
                continue
            total += 1
            by_ip[m.group("ip")] += 1
            by_user[m.group("user")] += 1
    return total, by_ip, by_user


def table(title, counter, n=15):
    print(f"\n{title}")
    width = max((len(k) for k, _ in counter.most_common(n)), default=4)
    for key, count in counter.most_common(n):
        print(f"  {count:>9,}  {key:<{width}}")


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)
    total, by_ip, by_user = analyze(sys.argv[1])
    print(f"Total failed SSH logins: {total:,}")
    print(f"Distinct source IPs:     {len(by_ip):,}")
    root = by_user.get("root", 0)
    if root:
        print(f"Attempts targeting root: {root:,}  ({root * 100 // max(total, 1)}% of all failures)")
    busiest = by_ip.most_common(1)
    if busiest:
        print(f"Busiest single source:   {busiest[0][1]:,} from {busiest[0][0]}")
    table("Top source IPs:", by_ip)
    table("Top targeted usernames:", by_user)


if __name__ == "__main__":
    main()
