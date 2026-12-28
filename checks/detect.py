"""Finds attacks in the log of the notes API.

python -m checks.detect app.log
"""

import json
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta

WINDOW = timedelta(minutes=5)
FAILED_LOGINS, MISSING_PAGES, REFUSED, TOKEN_ADDRESSES = 10, 20, 50, 3


def read_events(lines):
    """Other programs may write into the same log, so lines that do not fit are skipped."""
    for line in lines:
        try:
            event = json.loads(line)
            event["time"] = datetime.fromisoformat(event["time"])
            if {"ip", "user", "path", "status"} <= event.keys():
                yield event
        except (ValueError, KeyError, TypeError):
            continue


def detect(events):
    """Alerts as (time, name, who). Each one is reported once."""
    recent, seen, alerts = defaultdict(deque), set(), []

    def remember(key, event, value=None):
        queue = recent[key]
        queue.append((event["time"], value))
        while event["time"] - queue[0][0] > WINDOW:
            queue.popleft()
        return queue

    def alert(event, name, who):
        if (name, who) not in seen:
            seen.add((name, who))
            alerts.append((event["time"], name, who))

    for event in events:
        ip, user = event["ip"], event["user"]
        if event["status"] == 401:
            if len(remember(("401", ip), event)) >= FAILED_LOGINS:
                alert(event, "many wrong tokens", ip)
        elif event["status"] == 404:
            if len(remember(("404", ip), event)) >= MISSING_PAGES:
                alert(event, "searching for hidden pages or notes", ip)
        elif event["status"] == 429:
            # One client that ignores "wait" for a moment is normal, one that never stops is not
            if len(remember(("429", ip), event)) >= REFUSED:
                alert(event, "flooding the server", ip)
        if user:
            if ("many wrong tokens", ip) in seen:
                alert(event, "valid token after many wrong ones", "{0} from {1}".format(user, ip))
            if len({address for _, address in remember(("user", user), event, ip)}) >= TOKEN_ADDRESSES:
                alert(event, "one user from many addresses", user)
    return alerts


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as file:
        found = detect(read_events(file))
    for time, name, who in found:
        print("{0}  {1}: {2}".format(time.isoformat(), name, who))
    print("{0} alerts".format(len(found)))
    sys.exit(1 if found else 0)
