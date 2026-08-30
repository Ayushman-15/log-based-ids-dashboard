from collections import defaultdict
from datetime import timedelta


def detect_brute_force(events, threshold=5, window_seconds=60):
    """
    Flags any IP address that has 'threshold' or more failed login
    attempts within any 'window_seconds' time span.
    """
    # Step 1: keep only the failed login events, ignore successful ones
    failed_events = [e for e in events if e["event"] == "failed"]

    # Step 2: group failed events by source IP
    # defaultdict(list) means: if a key doesn't exist yet, treat it as an empty list
    events_by_ip = defaultdict(list)
    for event in failed_events:
        events_by_ip[event["ip"]].append(event)

    flagged_ips = []

    # Step 3: for each IP, check if enough failures happened close together in time
    for ip, ip_events in events_by_ip.items():
        # sort this IP's events by time, oldest first
        ip_events.sort(key=lambda e: e["timestamp"])

        # sliding window: for each event, count how many other events for this IP
        # fall within 'window_seconds' AFTER it
        for i in range(len(ip_events)):
            window_start = ip_events[i]["timestamp"]
            window_end = window_start + timedelta(seconds=window_seconds)

            # count events between window_start and window_end
            count_in_window = sum(
                1 for e in ip_events
                if window_start <= e["timestamp"] <= window_end
            )

            if count_in_window >= threshold:
                flagged_ips.append({
                    "ip": ip,
                    "failed_attempts": len(ip_events),
                    "first_attempt": ip_events[0]["timestamp"],
                    "last_attempt": ip_events[-1]["timestamp"],
                    "usernames_tried": list(set(e["user"] for e in ip_events)),
                })
                break  # no need to keep checking this IP, it's already flagged

    return flagged_ips