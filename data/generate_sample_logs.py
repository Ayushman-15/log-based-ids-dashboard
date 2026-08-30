"""
Generates a realistic fake SSH auth.log file for testing our IDS.
Mixes normal logins with a simulated brute-force attack.
"""
import random
from datetime import datetime, timedelta

random.seed(42)  # reproducible output

normal_users = ["ayushman", "deploy", "backup"]
normal_ips = ["192.168.1.10", "192.168.1.15", "10.0.0.5"]

attacker_ip = "185.220.101.45"
attacker_usernames = ["admin", "root", "test", "oracle", "postgres", "ubuntu", "user", "guest"]

lines = []
start_time = datetime(2026, 8, 16, 20, 0, 0)

# Normal traffic spread across a few hours
current = start_time
for _ in range(15):
    current += timedelta(minutes=random.randint(5, 40))
    user = random.choice(normal_users)
    ip = random.choice(normal_ips)
    port = random.randint(40000, 60000)
    lines.append((current, f"Accepted password for {user} from {ip} port {port} ssh2"))

# Simulated brute-force burst: many failed attempts, same IP, short window
attack_start = start_time + timedelta(hours=1, minutes=30)
current = attack_start
for i in range(12):
    current += timedelta(seconds=random.randint(2, 8))  # fast, automated pace
    user = random.choice(attacker_usernames)
    port = random.randint(40000, 60000)
    lines.append((current, f"Failed password for invalid user {user} from {attacker_ip} port {port} ssh2"))

# One legit failed login mixed in (user mistyped password - should NOT be flagged as attack)
legit_fail_time = start_time + timedelta(minutes=12)
lines.append((legit_fail_time, f"Failed password for ayushman from 192.168.1.10 port 51234 ssh2"))

lines.sort(key=lambda x: x[0])

with open("sample_auth.log", "w") as f:
    for ts, msg in lines:
        timestamp_str = ts.strftime("%b %d %H:%M:%S").replace(" 0", "  ")  # syslog-style spacing
        f.write(f"{timestamp_str} devserver sshd[{random.randint(10000,99999)}]: {msg}\n")

print(f"Generated {len(lines)} log lines to sample_auth.log")