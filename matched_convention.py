"""Follow-up: compare fixed vs sliding with matched endpoint conventions (brute force, threshold 5, no loss)."""
import csv
import random
from pathlib import Path
from analyzer import detect
import evaluate as ev

def main():
    rng = random.Random(ev.SEED)
    cases = [(k, *ev.scenario(k, rng, i * ev.TRIALS_PER_TYPE + j))
             for i, k in enumerate(ev.KINDS) for j in range(ev.TRIALS_PER_TYPE)]
    setups = [("fixed (exclusive end)", dict(mode="fixed")),
              ("sliding (inclusive end, original)", dict(mode="sliding", exclusive_end=False)),
              ("sliding (exclusive end, matched)", dict(mode="sliding", exclusive_end=True))]
    rows = []
    for name, kw in setups:
        tp = fp = fn = tn = alerts = 0
        for _, events, truth in cases:
            n = sum(a["rule"] == "brute_force" for a in detect(events, brute_threshold=5, consolidate=True, **kw))
            t, p = "brute_force" in truth, n > 0
            tp += t and p; fn += t and not p; fp += p and not t; tn += (not t) and (not p); alerts += n
        rows.append(dict(method=name, tp=tp, fp=fp, fn=fn, tn=tn, alerts=alerts,
                         precision=round(tp / (tp + fp), 4), recall=round(tp / (tp + fn), 4)))
        print(rows[-1])
    out = Path(__file__).parent / "results"
    with (out / "matched_convention.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)

if __name__ == "__main__":
    main()
