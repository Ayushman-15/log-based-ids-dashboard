import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from parser.log_parser import parse_line
from detector.brute_force_detector import detect_brute_force

def main():
    log_file_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'sample_auth.log')

    with open(log_file_path, 'r') as f:
        lines = f.readlines()

    events = []
    for line in lines:
        result = parse_line(line)
        if result:
            events.append(result)

    print(f"Parsed {len(events)} events\n")

    flagged = detect_brute_force(events, threshold=5, window_seconds=60)

    if flagged:
        print("BRUTE FORCE DETECTED:\n")
        for alert in flagged:
            print(f"  IP: {alert['ip']}")
            print(f"  Failed attempts: {alert['failed_attempts']}")
            print(f"  First attempt: {alert['first_attempt']}")
            print(f"  Last attempt: {alert['last_attempt']}")
            print(f"  Usernames tried: {alert['usernames_tried']}")
            print()
    else:
        print("No brute force patterns detected.")

if __name__ == "__main__":
    main()