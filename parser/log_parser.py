import re
from datetime import datetime

LOG_PATTERN = re.compile(
    r"(?P<month_day_time>\w+\s+\d+\s+\d+:\d+:\d+)"    # e.g. "Aug 16 21:30:07"
    r".*sshd\[\d+\]:\s+"                                # skip past "devserver sshd[51245]: "
    r"(?P<event>Failed password|Accepted password)"    # the event type
    r"(?:\s+for)?"                                      # optional "for"
    r"(?:\s+invalid user)?"                             # optional "invalid user" phrase
    r"\s+(?P<user>\S+)"                                 # the username
    r"\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"             # the source IP
)

def parse_line(line):
    match = LOG_PATTERN.search(line)
    if not match:
        return None

    timestamp = datetime.strptime(match.group("month_day_time"), "%b %d %H:%M:%S")
    timestamp = timestamp.replace(year=2026)  # log format has no year, so we assume current year

    return {
        "timestamp": timestamp,
        "event": "failed" if "Failed" in match.group("event") else "accepted",
        "user": match.group("user"),
        "ip": match.group("ip"),
    }