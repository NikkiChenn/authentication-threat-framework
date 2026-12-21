import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from analyzer import detect, load_events


def records(times, users=None):
    return [{'event_id': str(i), 'time': datetime(2026, 1, 1, tzinfo=timezone.utc)+timedelta(seconds=t), 'timestamp': str(t), 'username': users[i] if users else 'admin', 'source_ip': '192.0.2.1', 'status': 'FAILURE'} for i,t in enumerate(times)]


class DetectionTests(unittest.TestCase):
    def test_sample(self):
        alerts = detect(load_events(Path(__file__).resolve().parents[1]/'auth_logs.csv'))
        self.assertEqual({a['rule'] for a in alerts}, {'brute_force','possible_spray','success_after_failures'})
        self.assertEqual(len(alerts), 3)
    def test_boundary(self):
        data = records([40,50,65,75,85])
        self.assertEqual(len(detect(data, mode='fixed')), 0)
        self.assertEqual(len(detect(data)), 1)
    def test_consolidation(self):
        data = records([0,10,20,30,40,50,60])
        self.assertEqual(len(detect(data, consolidate=False)), 3)
        a = detect(data)
        self.assertEqual(len(a), 1)
        self.assertEqual(len(a[0]['evidence']), 7)
    def test_inclusive_boundary(self):
        self.assertEqual(len(detect(records([0,10,20,30,60]))), 1)
    def test_outlier(self):
        self.assertEqual(len(detect(records([0,10,20,30,40,7200]))), 1)
    def test_spray(self):
        self.assertEqual(detect(records([0,10,20], ['a','b','c']))[0]['rule'], 'possible_spray')
    def test_no_alert(self):
        self.assertEqual(detect(records([0,100,200,300,400])), [])
    def test_separate_sources(self):
        data = records([0,10,20,30,40])
        data[-1]['source_ip'] = '192.0.2.2'
        self.assertEqual(detect(data), [])

if __name__ == '__main__':
    unittest.main()
