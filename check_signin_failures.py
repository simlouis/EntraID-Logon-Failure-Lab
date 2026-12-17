#!/usr/bin/env python3

import argparse
import json
import sys
import urllib.request
from datetime import timedelta
from pathlib import Path

from azure.identity import DefaultAzureCredential
from azure.monitor.query import LogsQueryClient, LogsQueryStatus

QUERY = """
SigninLogs
| where TimeGenerated > ago(15m) and ResultType != "0"
| summarize
    FailureCount = count(),
    FirstAttempt = min(TimeGenerated),
    LastAttempt = max(TimeGenerated),
    IPAddresses = make_set(IPAddress),
    Apps = make_set(AppDisplayName),
    ResultTypes = make_set(ResultType)
    by UserPrincipalName, bin(TimeGenerated, 5m)
| where FailureCount > 5
| sort by LastAttempt desc
"""

STATE_FILE = Path(__file__).with_name("alert_state.json")


def notify(topic: str, message: str) -> None:
    request = urllib.request.Request(
        f"https://ntfy.sh/{topic}", data=message.encode("utf-8"),
        headers={"Title": "Sign-in monitor", "Priority": "high"})
    urllib.request.urlopen(request, timeout=15).close()


def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return {"seen": [], "failing": False}


def fetch_rows(workspace_id: str) -> list:
    client = LogsQueryClient(DefaultAzureCredential())
    response = client.query_workspace(workspace_id, QUERY, timespan=timedelta(hours=1))
    if response.status != LogsQueryStatus.SUCCESS:
        raise RuntimeError(f"Partial results: {response.partial_error}")
    table = response.tables[0]
    return [dict(zip(table.columns, row)) for row in table.rows]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace-id", required=True, help="Workspace ID (GUID)")
    parser.add_argument("--topic", required=True, help="Your private ntfy.sh topic name")
    parser.add_argument("--test", action="store_true", help="Send a test notification and exit")
    args = parser.parse_args()

    if args.test:
        notify(args.topic, "Test notification")
        return 0

    state = load_state()
    try:
        rows = fetch_rows(args.workspace_id)
        # One alert per user per 5-minute window, across repeated runs
        keys = [f"{r['UserPrincipalName']}|{r['TimeGenerated']}" for r in rows]
        new = [r for r, k in zip(rows, keys) if k not in state["seen"]]
        if new:
            # Usernames and IPs are left out because ntfy topics are not private
            worst = max(r["FailureCount"] for r in new)
            notify(args.topic, f"{len(new)} new burst(s) of failed sign-ins "
                               f"(max {worst}). Check Log Analytics.")
        state = {"seen": (state["seen"] + [k for k in keys if k not in state["seen"]])[-200:],
                 "failing": False}
        code = 1 if rows else 0
    except Exception as exc:  # an unattended monitor must report any failure
        print(f"Error: {exc}", file=sys.stderr)
        if not state["failing"]:
            notify(args.topic, f"Monitor is failing: {type(exc).__name__}")
        state["failing"] = True
        code = 2

    STATE_FILE.write_text(json.dumps(state))
    return code


if __name__ == "__main__":
    sys.exit(main())
