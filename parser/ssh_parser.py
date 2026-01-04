import re
from datetime import datetime

FAILED_LOGIN_REGEX = re.compile(
    r'(?P<month>\w+)\s+'
    r'(?P<day>\d+)\s+'
    r'(?P<time>\d+:\d+:\d+)\s+'
    r'\S+\s+'
    r'sshd\[\d+\]:\s+'
    r'Failed password for\s+'
    r'(?:invalid user\s+)?'
    r'(?P<user>\w+)\s+'
    r'from\s+'
    r'(?P<ip>[\d.]+)'
)
FAILED_PUBLICKEY_REGEX = re.compile(
    r'(?P<month>\w+)\s+'
    r'(?P<day>\d+)\s+'
    r'(?P<time>\d+:\d+:\d+)\s+'
    r'\S+\s+'
    r'sshd\[\d+\]:\s+'
    r'Failed publickey for\s+'
    r'(?:invalid user\s+)?'
    r'(?P<user>\w+)\s+'
    r'from\s+'
    r'(?P<ip>[\d.]+)'
)
ACCEPTED_PASSWORD_REGEX = re.compile(
    r'(?P<month>\w+)\s+'
    r'(?P<day>\d+)\s+'
    r'(?P<time>\d+:\d+:\d+)\s+'
    r'\S+\s+'
    r'sshd\[\d+\]:\s+'
    r'Accepted password for\s+'
    r'(?P<user>\w+)\s+'
    r'from\s+'
    r'(?P<ip>[\d.]+)'
)
ACCEPTED_PUBLICKEY_REGEX = re.compile(
    r'(?P<month>\w+)\s+'
    r'(?P<day>\d+)\s+'
    r'(?P<time>\d+:\d+:\d+)\s+'
    r'\S+\s+'
    r'sshd\[\d+\]:\s+'
    r'Accepted publickey for\s+'
    r'(?P<user>\w+)\s+'
    r'from\s+'
    r'(?P<ip>[\d.]+)'
)

SSH_PATTERNS = [
    ("AUTH", "FAILURE", "password", FAILED_LOGIN_REGEX),
    ("AUTH", "FAILURE", "publickey", FAILED_PUBLICKEY_REGEX),
    ("AUTH", "SUCCESS", "password", ACCEPTED_PASSWORD_REGEX),
    ("AUTH", "SUCCESS", "publickey", ACCEPTED_PUBLICKEY_REGEX)
]

def parse_ssh_line(line: str):
    for category, outcome, method, regex in SSH_PATTERNS:
        match = regex.search(line)
        if match:
            timestamp_str = (
                f"{match.group('month')} "
                f"{match.group('day')} "
                f"{match.group('time')}"
            )
            
            timestamp = datetime.strptime(timestamp_str, "%b %d %H:%M:%S")
            now = datetime.now()
            timestamp = timestamp.replace(year = now.year)

            return {
                "timestamp": timestamp,
                "event_category": category,
                "outcome": outcome,
                "auth_method": method,
                "username": match.group("user"),
                "source_ip": match.group("ip"),
                "service": "ssh",
                "raw_log": line.strip()
            }

    return None