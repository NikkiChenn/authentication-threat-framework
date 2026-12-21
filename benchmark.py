"""Compare implementations of the candidate scan only (not total detector runtime)."""
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median
from time import perf_counter
from analyzer import candidate_ranges

def main():
    rows = []
    for n in (250, 500, 1000, 2000):
        base = datetime(2026,1,1,tzinfo=timezone.utc)
        events = [{"time":base+timedelta(seconds=i), "username":f"user{i%4}"} for i in range(n)]
        outputs = {}
        for mode in ("reference","sliding"):
            durations=[]
            for _ in range(3):
                start=perf_counter()
                outputs[mode]=list(candidate_ranges(events,60,"possible_spray",3,mode))
                durations.append(perf_counter()-start)
            rows.append({"events":n,"method":mode,"median_ms":round(median(durations)*1000,3),"candidate_windows":len(outputs[mode])})
        assert outputs["reference"]==outputs["sliding"]
    path=Path(__file__).parent/"results"/"benchmark.csv"
    path.parent.mkdir(exist_ok=True)
    with path.open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    for row in rows: print(row)

if __name__=="__main__":
    main()
