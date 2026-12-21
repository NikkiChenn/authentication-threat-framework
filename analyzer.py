"""Offline, evidence-backed authentication detection for authorized logs."""
import argparse
import csv
import hashlib
import ipaddress
import json
from collections import Counter, defaultdict
from bisect import bisect_left
from datetime import datetime, timedelta, timezone
from pathlib import Path

REQUIRED = {"event_id", "timestamp", "username", "source_ip", "status"}


def load_events(path):
    """Validate the whole file; fail with a line number rather than silently drop data."""
    events, ids = [], set()
    with Path(path).open(newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        if not REQUIRED.issubset(reader.fieldnames or []) or len(set(reader.fieldnames or [])) != len(reader.fieldnames or []):
            raise ValueError("Missing or duplicate CSV columns")
        for row in reader:
            try:
                if None in row or any(not (row.get(k) or "").strip() for k in REQUIRED):
                    raise ValueError("Incomplete or malformed record")
                if row["event_id"] in ids:
                    raise ValueError("Duplicate event ID")
                if row["status"] not in {"SUCCESS", "FAILURE"}:
                    raise ValueError("Invalid status")
                ip = str(ipaddress.ip_address(row["source_ip"]))
                t = datetime.fromisoformat(row["timestamp"])
                t = t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t.astimezone(timezone.utc)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"Line {reader.line_num}: {exc}") from exc
            ids.add(row["event_id"])
            # Keep original fields unchanged; normalized values are internal only.
            events.append({**row, "raw": row, "time": t, "normalized_ip": ip})
    return sorted(events, key=lambda e: e["time"])


def qualifies(n, users, rule, threshold):
    return (n if rule == "brute_force" else users) >= threshold


def candidate_ranges(records, seconds, rule, threshold, mode, exclusive_end=False):
    """Yield inclusive index ranges. Input is sorted by time."""
    span = timedelta(seconds=seconds)
    n = len(records)
    # Sliding/reference windows include the upper endpoint by default; fixed buckets exclude it.
    # exclusive_end=True makes sliding windows [t, t+span) so the conventions match.
    within = (lambda a, b: a < b) if exclusive_end else (lambda a, b: a <= b)
    if mode == "fixed":
        buckets = defaultdict(list)
        for i, event in enumerate(records):
            buckets[int(event["time"].timestamp() // seconds)].append(i)
        for indices in buckets.values():
            if qualifies(len(indices), len({records[i]["username"] for i in indices}), rule, threshold):
                yield indices[0], indices[-1]
    elif mode == "reference":
        # Straightforward nested scan, used as an independent correctness oracle.
        for left, event in enumerate(records):
            matches = [i for i in range(left, n) if within(records[i]["time"], event["time"] + span)]
            if qualifies(len(matches), len({records[i]["username"] for i in matches}), rule, threshold):
                yield left, matches[-1]
    else:
        # Both indices only move forward; each event enters/leaves the counter once.
        right = 0
        users = Counter()
        for left, event in enumerate(records):
            while right < n and within(records[right]["time"], event["time"] + span):
                users[records[right]["username"]] += 1
                right += 1
            if qualifies(right - left, len(users), rule, threshold):
                yield left, right - 1
            username = event["username"]
            users[username] -= 1
            if not users[username]:
                del users[username]


def merge_ranges(ranges):
    """Merge windows sharing at least one evidence record, not merely nearby windows."""
    merged = []
    for left, right in ranges:
        if merged and left <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(right, merged[-1][1]))
        else:
            merged.append((left, right))
    return merged


def detect(events, seconds=60, brute_threshold=5, spray_threshold=3,
           mode="sliding", consolidate=True, exclusive_end=False):
    if seconds <= 0 or min(brute_threshold, spray_threshold) < 1 or mode not in {"fixed", "sliding", "reference"}:
        raise ValueError("Invalid detection configuration")
    groups, successes = defaultdict(list), defaultdict(list)
    for e in sorted(events, key=lambda e: e["time"]):
        ip = e.get("normalized_ip", e["source_ip"])
        key = (ip, e["username"])
        if e["status"] == "FAILURE":
            groups[("brute_force", *key)].append(e)
            groups[("possible_spray", ip)].append(e)
        else:
            successes[key].append(e)
    alerts = []
    span = timedelta(seconds=seconds)
    config = {"window_seconds": seconds, "brute_threshold": brute_threshold,
              "spray_threshold": spray_threshold, "mode": mode, "consolidate": consolidate, "exclusive_end": exclusive_end}
    for key, records in groups.items():
        threshold = brute_threshold if key[0] == "brute_force" else spray_threshold
        ranges = list(candidate_ranges(records, seconds, key[0], threshold, mode, exclusive_end))
        for left, right in (merge_ranges(ranges) if consolidate else ranges):
            alerts.append(make_alert(key, records[left:right+1], config))
        if key[0] == "brute_force":
            # Check original windows BEFORE merging so later failures cannot hide an earlier success.
            times = [r["time"] for r in records]
            for success in successes[key[1:]]:
                # A forward window can contain future failures. Clip those out
                # before checking the threshold and the time since the last failure.
                cutoff = bisect_left(times, success["time"]) - 1
                matching = []
                for l, r in ranges:
                    r = min(r, cutoff)
                    if r - l + 1 >= threshold and success["time"] <= times[r] + span:
                        matching.append((l, r))
                if matching:
                    evidence = [e for l, r in merge_ranges(matching) for e in records[l:r+1]]
                    alerts.append(make_alert(("success_after_failures", *key[1:]), evidence + [success], config))
    return sorted(alerts, key=lambda a: (a["first_seen"], a["rule"], a["source_ip"], a["alert_id"]))


def make_alert(key, evidence, config):
    ids = [e["event_id"] for e in evidence]
    signature = json.dumps([key, ids], separators=(",", ":"))
    reasons = {
        "brute_force": "Repeated failed logins from one source against one account.",
        "possible_spray": "One source failed authentication against multiple accounts; shared password use is not observed.",
        "success_after_failures": "A successful login followed a qualifying failure window for the same source and account."
    }
    return {"alert_id": hashlib.sha256(signature.encode()).hexdigest()[:20],
            "rule": key[0], "source_ip": key[1], "users": sorted({e["username"] for e in evidence}),
            "first_seen": evidence[0]["time"].isoformat(), "last_seen": evidence[-1]["time"].isoformat(),
            "failed_attempts": sum(e["status"] == "FAILURE" for e in evidence),
            "reason": reasons[key[0]], "assessment": "requires investigation; not confirmed compromise",
            "configuration": config, "event_ids": ids,
            "evidence": [e.get("raw", {k:v for k,v in e.items() if k not in {"time", "normalized_ip"}}) for e in evidence]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--output", type=Path, default=Path("alerts.json"))
    parser.add_argument("--window", type=int, default=60)
    parser.add_argument("--brute-threshold", type=int, default=5)
    parser.add_argument("--spray-threshold", type=int, default=3)
    parser.add_argument("--mode", choices=["fixed", "sliding", "reference"], default="sliding")
    parser.add_argument("--no-consolidation", action="store_true")
    args = parser.parse_args()
    try:
        if args.csv.resolve() == args.output.resolve():
            raise ValueError("Output cannot overwrite the source CSV")
        events = load_events(args.csv)
        alerts = detect(events, args.window, args.brute_threshold, args.spray_threshold,
                        args.mode, not args.no_consolidation)
        args.output.write_text(json.dumps(alerts, indent=2), encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Error: {exc}\n")
    print(f"{len(events)} events; {len(alerts)} alerts written to {args.output}")


if __name__ == "__main__":
    main()
