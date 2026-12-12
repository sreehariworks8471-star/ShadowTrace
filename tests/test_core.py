import json
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from shadowtrace.core import Store, LogReader, FAIL, COMMAND, TRANSFER
from shadowtrace.demo import events

class CoreTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(':memory:')
        self.start = datetime(2026,1,1,tzinfo=timezone.utc)
    def tearDown(self):
        self.store.close()
    def test_demo_and_replay(self):
        data = list(events(self.start))
        for e in data:
            self.assertTrue(self.store.ingest(e))
        for e in data:
            self.assertFalse(self.store.ingest(e))
        self.assertEqual(self.store.summary(),{'total':15,'sources':3,'sessions':3,'failed':7,'accepted':1,'high':1})
    def test_privacy(self):
        e = {'eventid':COMMAND,'timestamp':self.start.isoformat(),'src_ip':'192.0.2.5','session':'test','input':'private secret','password':'private password'}
        self.store.ingest(e)
        self.assertNotIn('private',str(self.store.recent()))
        self.assertNotIn('private',' '.join(self.store.db.iterdump()))
    def test_window(self):
        for i in range(5):
            self.store.ingest({'eventid':FAIL,'timestamp':(self.start+timedelta(seconds=i*61)).isoformat(),'src_ip':'192.0.2.5','session':'a'})
        self.assertEqual(self.store.summary()['high'],0)
    def test_transfer(self):
        self.store.ingest({'eventid':sorted(TRANSFER)[0],'timestamp':self.start.isoformat(),'src_ip':'192.0.2.5','session':'a'})
        self.assertEqual(self.store.summary()['high'],1)
    def test_partial_malformed_rotation(self):
        data = list(events(self.start))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'cowrie.json'
            line = json.dumps(data[0]); path.write_text('bad\n'+line[:20])
            reader = LogReader(path)
            try:
                reader.poll(self.store)
                self.assertEqual(reader.bad,1)
                self.assertEqual(reader.added,0)
                with path.open('a') as f:
                    f.write(line[20:]+'\n')
                reader.poll(self.store)
                self.assertEqual(reader.added,1)
                path.rename(path.with_suffix('.old'))
                path.write_text(json.dumps(data[1])+'\n')
                reader.poll(self.store)
                self.assertEqual(reader.added,2)
            finally:
                reader.close()
    def test_invalid_and_unknown_ip(self):
        with self.assertRaises(ValueError):
            self.store.ingest({'eventid':'not.cowrie','timestamp':self.start.isoformat()})
        self.store.ingest({'eventid':FAIL,'timestamp':self.start.isoformat(),'src_ip':'[red]bad'})
        self.assertEqual(self.store.summary()['sources'],0)

if __name__ == '__main__':
    unittest.main()
