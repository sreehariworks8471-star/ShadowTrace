import unittest
from pathlib import Path
from datetime import datetime,timezone
from rich.console import Console
from shadowtrace.core import Store,LogReader
from shadowtrace.demo import events
from shadowtrace.analyst import snapshot,narrative,local_ai
from shadowtrace.ui import dashboard

class UpgradeTests(unittest.TestCase):
    def test_aggregate_and_render(self):
        s=Store(':memory:')
        try:
            for e in events(datetime.now(timezone.utc)): s.ingest(e)
            d=snapshot(s)
            self.assertEqual(d['total'],15)
            self.assertEqual(d['high'],1)
            self.assertNotIn('192.0.2',str(d))
            self.assertNotIn('username',str(d))
            self.assertIn('not proof',narrative(d))
            for width,height in [(80,24),(140,42)]:
                c=Console(width=width,height=height,record=True,file=__import__('io').StringIO())
                c.print(dashboard(s,'DEMO','Synthetic',width,height))
                self.assertIn('SHADOWTRACE',c.export_text())
        finally: s.close()
    def test_local_only_guard(self):
        with self.assertRaises(ValueError): local_ai({},'example-cloud')
    def test_path_expansion(self):
        r=LogReader('~/cowrie-lab/var/log/cowrie/cowrie.json')
        self.assertEqual(r.path,Path.home()/'cowrie-lab/var/log/cowrie/cowrie.json')
