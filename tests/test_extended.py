import csv
import random
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from analyzer import candidate_ranges, detect, load_events
from test_analyzer import records


class ExtendedTests(unittest.TestCase):
    def test_reference_agreement(self):
        rng = random.Random(2027)
        for i in range(150):
            times = sorted(rng.randrange(300) for _ in range(rng.randrange(1, 70)))
            events = records(times, [rng.choice(["a","b","c","d"]) for _ in times])
            for rule in ("brute_force", "possible_spray"):
                threshold = rng.randrange(1, 7)
                window = rng.randrange(1, 90)
                self.assertEqual(list(candidate_ranges(events, window, rule, threshold, "sliding")),
                                 list(candidate_ranges(events, window, rule, threshold, "reference")))

    def test_success_inside_extended_burst(self):
        data = records([0,10,20,30,40,50,60,70,80])
        success = dict(data[0], event_id="success", status="SUCCESS", time=data[0]["time"]+timedelta(seconds=45))
        alerts = detect(data+[success])
        correlations = [a for a in alerts if a["rule"]=="success_after_failures"]
        self.assertEqual(len(correlations), 1)
        self.assertIn("success", correlations[0]["event_ids"])
        self.assertTrue(all(int(i)<5 for i in correlations[0]["event_ids"] if i!="success"))

    def test_success_before_failures(self):
        data = records([10,20,30,40,50])
        success = dict(data[0], event_id="success", status="SUCCESS", time=data[0]["time"]-timedelta(seconds=1))
        self.assertNotIn("success_after_failures", [a["rule"] for a in detect(data+[success])])

    def test_success_wrong_account(self):
        data = records([0,10,20,30,40])
        success = dict(data[-1], event_id="s", username="other", status="SUCCESS", time=data[-1]["time"]+timedelta(seconds=1))
        self.assertNotIn("success_after_failures", [a["rule"] for a in detect(data+[success])])

    def test_unsorted_and_duplicate_timestamps(self):
        data = records([0,0,0,10,20])
        self.assertEqual(len(detect(list(reversed(data)))[0]["event_ids"]), 5)

    def test_empty(self):
        self.assertEqual(detect([]), [])

    def test_invalid_configuration(self):
        with self.assertRaises(ValueError):
            detect([], seconds=0)

    def test_distinct_accounts_not_total(self):
        self.assertNotIn("possible_spray", [a["rule"] for a in detect(records([0,1,2,3,4], ["a","a","b","b","a"]))])

    def test_input_validation_and_raw_evidence(self):
        fields = ["event_id","timestamp","username","source_ip","status"]
        row = ["1","2026-01-01T01:00:00+01:00","a","2001:0db8::1","FAILURE"]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"data.csv"
            def save(rows):
                with path.open("w", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow(fields)
                    writer.writerows(rows)
            save([row])
            event = load_events(path)[0]
            self.assertEqual(event["time"].hour, 0)
            self.assertEqual(event["normalized_ip"], "2001:db8::1")
            self.assertEqual(detect([event], brute_threshold=1)[0]["evidence"][0]["source_ip"], row[3])
            for bad in [[row,row], [row[:3]+["invalid","FAILURE"]], [row[:-1]+["UNKNOWN"]], [["1","bad","a","192.0.2.1","FAILURE"]]]:
                save(bad)
                with self.assertRaises(ValueError):
                    load_events(path)

    def test_evidence_does_not_modify_input(self):
        data = records([0,10,20,30,40])
        snapshot = [e.copy() for e in data]
        detect(data)
        self.assertEqual(data, snapshot)
