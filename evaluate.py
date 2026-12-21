"""Seeded scenario-level evaluation; synthetic truth is specified before detection."""
import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from analyzer import detect

SEED = 20271219
TRIALS_PER_TYPE = 60
KINDS = ["rapid_guessing", "slow_guessing", "legitimate_retries", "isolated_failures",
         "multi_account_attack", "shared_source_retries", "success_after_guessing", "legitimate_retry_success", "normal_success"]
RULES = ["brute_force", "possible_spray", "success_after_failures"]
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
ROOT = Path(__file__).parent


def scenario(kind, rng, trial):
    # Random phase relative to fixed-minute boundaries, not detector output.
    start = rng.randrange(60)
    n = rng.randrange(5, 12)
    rapid = [start + i*rng.randrange(4, 9) for i in range(n)]
    rapid.sort()
    truth = set()
    if kind == "rapid_guessing":
        times, users = rapid, ["admin"]*n
        truth.add("brute_force")
    elif kind == "slow_guessing":
        times, users = [start+i*90 for i in range(n)], ["admin"]*n
        truth.add("brute_force")
    elif kind == "legitimate_retries":
        times, users = rapid, ["admin"]*n
    elif kind == "isolated_failures":
        times, users = [start+i*100 for i in range(n)], ["admin"]*n
    elif kind in {"multi_account_attack","shared_source_retries"}:
        times, users = rapid, [f"user{i}" for i in range(n)]
        if kind == "multi_account_attack":
            truth.add("possible_spray")
    elif kind in {"success_after_guessing", "legitimate_retry_success"}:
        times, users = rapid+[rapid[-1]+10], ["admin"]*(n+1)
        if kind == "success_after_guessing":
            truth.update(["brute_force","success_after_failures"])
    else:
        times, users = rapid, ["admin"]*n
    events = []
    for i,(t,user) in enumerate(zip(times,users)):
        time = BASE+timedelta(seconds=t)
        status = "SUCCESS" if kind=="normal_success" or (kind in {"success_after_guessing", "legitimate_retry_success"} and i==len(times)-1) else "FAILURE"
        events.append(dict(event_id=f"{trial}-{i}",time=time,timestamp=time.isoformat(),username=user,
                           source_ip="192.0.2.1",status=status))
    return events,truth


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    rng = random.Random(SEED)
    cases = [(kind,*scenario(kind,rng,i*TRIALS_PER_TYPE+j))
             for i,kind in enumerate(KINDS) for j in range(TRIALS_PER_TYPE)]
    # Same missing records across all methods and thresholds.
    masks = [[rng.random() for _ in events] for _,events,_ in cases]
    settings = [("fixed","fixed",False),("sliding","sliding",False),("consolidated","sliding",True)]
    rows,details = [], []
    for loss in (0,0.1,0.3):
        for threshold in (3,5,7):
            for method,mode,merge in settings:
                stats = {rule:dict(tp=0,fp=0,tn=0,fn=0,alerts=0) for rule in RULES}
                for i,(kind,events,truth) in enumerate(cases):
                    observed = [e for e,p in zip(events,masks[i]) if p>=loss]
                    alerts = detect(observed, brute_threshold=threshold, spray_threshold=3, mode=mode, consolidate=merge)
                    for rule,s in stats.items():
                        n = sum(a["rule"]==rule for a in alerts)
                        target, predicted = rule in truth, n>0
                        s["tp" if target and predicted else "fn" if target else "fp" if predicted else "tn"]+=1
                        s["alerts"]+=n
                        details.append(dict(loss=loss,brute_threshold=threshold,method=method,scenario=i,kind=kind,
                                            rule=rule,truth=int(target),predicted=int(predicted),alert_count=n,
                                            original_events=len(events),observed_events=len(observed)))
                for rule,s in stats.items():
                    tp,fp,fn = s["tp"],s["fp"],s["fn"]
                    rows.append(dict(loss=loss,brute_threshold=threshold,method=method,rule=rule,**s,
                                     precision=round(tp/(tp+fp),4) if tp+fp else "",
                                     recall=round(tp/(tp+fn),4) if tp+fn else ""))
    out = ROOT/"results"
    out.mkdir(exist_ok=True)
    write_csv(out/"evaluation.csv",rows)
    write_csv(out/"scenario_results.csv",details)
    print(f"{len(cases)} synthetic scenarios; {len(rows)} aggregate comparisons; seed={SEED}")
    for row in rows:
        if row["loss"]==0 and row["brute_threshold"]==5 and row["rule"]=="brute_force":
            print(row)


if __name__=="__main__":
    main()
