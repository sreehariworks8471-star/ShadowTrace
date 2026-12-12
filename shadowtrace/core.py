"""Read-only log ingestion, privacy-preserving normalization and detection."""
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

FAIL = 'cowrie.login.failed'
SUCCESS = 'cowrie.login.success'
CONNECT = 'cowrie.session.connect'
CLOSE = 'cowrie.session.closed'
COMMAND = 'cowrie.command.input'
TRANSFER = {'cowrie.session.file_download', 'cowrie.session.file_upload', 'cowrie.session.file_download.failed'}
MAX_LINE = 1024 * 1024


def safe(value, limit=80):
    return ''.join(c if c.isprintable() else '?' for c in str(value or ''))[:limit]


def parse_time(value):
    dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def normalize(obj):
    if not isinstance(obj, dict):
        raise ValueError('not an object')
    event = safe(obj.get('eventid'))
    if not re.fullmatch(r'cowrie\.[a-zA-Z0-9_.-]+', event):
        raise ValueError('not a Cowrie event')
    stamp = parse_time(obj['timestamp'])
    try:
        source = str(ipaddress.ip_address(obj.get('src_ip', '')))
    except ValueError:
        source = 'unknown'
    session = safe(obj.get('session'), 100)
    user = safe(obj.get('username'), 40) if event in {FAIL, SUCCESS} else ''
    # No password, command text, URL, raw message or downloaded file is saved.
    detail = {FAIL: 'Authentication rejected', SUCCESS: 'Decoy authentication accepted',
              CONNECT: 'Session opened', CLOSE: 'Session closed', COMMAND: 'Shell input recorded'}.get(event, 'Cowrie telemetry')
    if event in TRANSFER:
        detail = 'File transfer telemetry (metadata only)'
    # Exact replay deduplication; hash only the sanitized metadata, not secrets.
    fingerprint = hashlib.sha256(json.dumps([event, stamp, source, session, user, detail], separators=(',', ':')).encode()).hexdigest()
    return fingerprint, stamp, event, source, session, user, detail


class Store:
    def __init__(self, path):
        if str(path) != ':memory:':
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''
          CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL,
            ts REAL NOT NULL, event TEXT NOT NULL, source TEXT NOT NULL,
            session TEXT NOT NULL, username TEXT NOT NULL, detail TEXT NOT NULL,
            severity TEXT NOT NULL, rule TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS events_source_time ON events(source,event,ts);
          CREATE INDEX IF NOT EXISTS events_session ON events(session,id);
        ''')

    def close(self):
        self.db.close()

    def ingest(self, obj):
        fp, ts, event, source, session, user, detail = normalize(obj)
        with self.db:
            if self.db.execute('SELECT 1 FROM events WHERE fingerprint=?', (fp,)).fetchone():
                return False
            severity, rule = 'INFO', 'Telemetry'
            if event == FAIL:
                severity, rule = 'LOW', 'Authentication failure'
                if source != 'unknown':
                    count = self.db.execute('SELECT COUNT(*) FROM events WHERE source=? AND event=? AND ts BETWEEN ? AND ?', (source, FAIL, ts-60, ts)).fetchone()[0]
                    if count >= 4:
                        severity, rule = 'HIGH', 'Repeated login failures: 5+ in 60s'
            elif event == SUCCESS:
                severity, rule = 'MEDIUM', 'Decoy login accepted'
            elif event == COMMAND:
                severity, rule = 'MEDIUM', 'Decoy shell activity'
            elif event in TRANSFER:
                severity, rule = 'HIGH', 'File transfer observed or attempted'
            self.db.execute('INSERT INTO events(fingerprint,ts,event,source,session,username,detail,severity,rule) VALUES(?,?,?,?,?,?,?,?,?)', (fp,ts,event,source,session,user,detail,severity,rule))
        return True

    def rows(self, query, args=()):
        return [dict(x) for x in self.db.execute(query,args)]

    def summary(self):
        r = self.rows('''SELECT COUNT(*) AS total,
          COUNT(DISTINCT CASE WHEN source != 'unknown' THEN source END) AS sources,
          COUNT(DISTINCT CASE WHEN session != '' THEN session END) AS sessions,
          COUNT(CASE WHEN event=? THEN 1 END) AS failed,
          COUNT(CASE WHEN event=? THEN 1 END) AS accepted,
          COUNT(CASE WHEN severity='HIGH' THEN 1 END) AS high
          FROM events''', (FAIL,SUCCESS))[0]
        return r

    def top(self, column, limit=5):
        if column not in ('source','username','event'):
            raise ValueError('unsupported group')
        return self.rows(f"SELECT {column} AS name, COUNT(*) AS n FROM events WHERE {column} NOT IN ('','unknown') GROUP BY {column} ORDER BY n DESC,name LIMIT ?", (limit,))

    def recent(self, limit=10, alerts=False):
        where = "WHERE severity IN ('HIGH','MEDIUM')" if alerts else ''
        return self.rows(f'SELECT ts,event,source,session,username,detail,severity,rule FROM events {where} ORDER BY ts DESC,id DESC LIMIT ?', (limit,))

    def session(self, name):
        return self.rows('SELECT ts,event,source,session,username,detail,severity,rule FROM events WHERE session=? ORDER BY ts,id', (name,))

    def timeline(self, limit=12):
        return list(reversed(self.rows('SELECT CAST(ts/60 AS INTEGER)*60 AS minute,COUNT(*) AS n FROM events GROUP BY minute ORDER BY minute DESC LIMIT ?', (limit,))))


class LogReader:
    """Reads bounded JSONL batches; notices common rename/truncation rotations."""
    def __init__(self, path):
        self.path = Path(path).expanduser().resolve()
        self.handle = None
        self.identity = None
        self.bad = self.added = self.duplicates = 0
        self.discard = False
        self.status = 'Waiting for log'

    def close(self):
        if self.handle:
            self.handle.close()
            self.handle = None

    def poll(self, store, limit=1000, final=False):
        try:
            stat = self.path.stat()
            identity = (stat.st_dev, stat.st_ino)
            if self.handle is None or identity != self.identity or stat.st_size < self.handle.tell():
                self.close()
                self.handle = self.path.open('rb')
                s = os.fstat(self.handle.fileno())
                self.identity = (s.st_dev, s.st_ino)
                self.discard = False
            self.status = 'Reading local log'
        except OSError as exc:
            self.status = f'Log unavailable: {exc.strerror or type(exc).__name__}'
            return 0
        processed = 0
        for _ in range(limit):
            start = self.handle.tell()
            line = self.handle.readline(MAX_LINE + 1)
            if not line:
                break
            if self.discard:
                if line.endswith(b'\n'):
                    self.discard = False
                processed += 1
                continue
            if len(line) > MAX_LINE:
                self.bad += 1
                self.discard = not line.endswith(b'\n')
                processed += 1
                continue
            if not line.endswith(b'\n') and not final:
                self.handle.seek(start)
                break
            processed += 1
            if not line.strip():
                continue
            try:
                if store.ingest(json.loads(line)):
                    self.added += 1
                else:
                    self.duplicates += 1
            except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
                self.bad += 1
        return processed
