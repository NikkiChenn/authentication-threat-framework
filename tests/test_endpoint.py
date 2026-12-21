import unittest
from datetime import datetime, timedelta, timezone
from analyzer import detect

def fails(offsets):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return [dict(event_id=str(i), time=base + timedelta(seconds=s), timestamp="", username="a",
                 source_ip="192.0.2.1", status="FAILURE") for i, s in enumerate(offsets)]

class EndpointTest(unittest.TestCase):
    def test_inclusive_vs_exclusive_upper_endpoint(self):
        events = fails([0, 15, 30, 45, 60])  # fifth failure exactly 60s after the first
        self.assertEqual(len(detect(events, mode="sliding")), 1)
        self.assertEqual(len(detect(events, mode="sliding", exclusive_end=True)), 0)

if __name__ == "__main__":
    unittest.main()
