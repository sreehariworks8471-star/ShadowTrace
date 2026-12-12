"""CLI entry point: python -m shadowtrace."""
import argparse
import csv
import json
import os
import sqlite3
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from rich.console import Console
from rich.live import Live
from rich.text import Text
from .core import Store, LogReader, utc
from .demo import events
from .ui import dashboard, event_table
from .analyst import show
from .menu import menu, DEFAULT_LOG
from . import __version__


def main(argv=None):
    os.umask(0o077)
    p = argparse.ArgumentParser(prog='shadowtrace', description='ShadowTrace / local Cowrie defensive monitoring')
    p.add_argument('--version', action='version', version=__version__)
    p.add_argument('--db', default='data/shadowtrace.db', help='SQLite path (before subcommand)')
    sub = p.add_subparsers(dest='action', required=True)
    d = sub.add_parser('demo', help='Synthetic in-memory dashboard; no network')
    d.add_argument('--once', action='store_true', help='Render one populated dashboard and exit')
    d.add_argument('--interval', type=float, default=0.7)
    m = sub.add_parser('monitor', help='Follow an authorized local Cowrie JSONL file')
    m.add_argument('log', type=Path)
    m.add_argument('--interval', type=float, default=1.0)
    m.add_argument('--alerts', action='store_true', help='Show medium/high events only')
    i = sub.add_parser('import', help='Import a completed JSONL file')
    i.add_argument('log', type=Path)
    s = sub.add_parser('dashboard', help='Show stored events')
    s.add_argument('--alerts', action='store_true')
    q = sub.add_parser('session', help='Show sanitized events in one session')
    q.add_argument('id')
    r = sub.add_parser('report', help='Export sanitized summary and alert details')
    r.add_argument('--out', type=Path, default=Path('reports'))
    n = sub.add_parser('menu', help='Interactive SOC console')
    n.add_argument('--log', default=DEFAULT_LOG)
    a = sub.add_parser('analyze', help='Defensive summary; optional installed localhost AI')
    a.add_argument('--model')
    f = sub.add_parser('search', help='Search sanitized stored events')
    f.add_argument('query', nargs='?', default='')
    f.add_argument('--risk', choices=['ALL','INFO','LOW','MEDIUM','HIGH'], default='ALL')
    args = p.parse_args(argv)
    console = Console()
    if getattr(args,'interval',1) < 0.1:
        p.error('interval must be >= 0.1 seconds')
    store = None
    reader = None
    try:
        store = Store(':memory:' if args.action == 'demo' else args.db)
        def render(mode,status,alerts=False):
            return dashboard(store,mode,status,console.width,console.height,alerts)
        if args.action == 'menu':
            if not console.is_terminal:
                p.error('menu requires an interactive terminal')
            menu(store, console, args.log, lambda cmd: main(['--db',args.db]+cmd))
        elif args.action == 'analyze':
            show(store, console, args.model)
        elif args.action == 'search':
            term = args.query.lower()
            rows = store.rows('''SELECT ts,event,source,session,username,detail,severity,rule FROM events
              WHERE (?='ALL' OR severity=?) AND instr(lower(source || ' ' || session || ' ' || username || ' ' || event || ' ' || rule),?)>0
              ORDER BY ts DESC,id DESC LIMIT 100''', (args.risk,args.risk,term))
            console.print(Text(f'{len(rows)} matching events (max 100)'))
            console.print(event_table(rows, console.width))
        elif args.action == 'demo':
            start = datetime.now(timezone.utc)-timedelta(seconds=15)
            for event in events(start):
                store.ingest(event)
            if args.once or not console.is_terminal:
                console.print(render('DEMO','Synthetic events / not real attacks'))
                return 0
            with Live(render('DEMO','Synthetic events / not real attacks'),console=console,screen=True,auto_refresh=False) as live:
                cycle = 1
                while True:
                    for event in events(datetime.now(timezone.utc),cycle):
                        event['timestamp'] = datetime.now(timezone.utc).isoformat()
                        store.ingest(event)
                        live.update(render('DEMO','Synthetic events / not real attacks'),refresh=True)
                        time.sleep(args.interval)
                    cycle += 1
        elif args.action == 'monitor':
            if not console.is_terminal:
                p.error('monitor needs an interactive terminal; use import for scripts')
            reader = LogReader(args.log.expanduser().resolve())
            with Live(render('LIVE','Starting'),console=console,screen=True,auto_refresh=False) as live:
                while True:
                    reader.poll(store)
                    status = f'{reader.status} | +{reader.added} | skipped {reader.bad} | replay {reader.duplicates}'
                    live.update(render('LIVE',status,args.alerts),refresh=True)
                    time.sleep(args.interval)
        elif args.action == 'import':
            if not args.log.is_file():
                raise OSError('Input log must be a readable file')
            reader = LogReader(args.log.expanduser().resolve())
            while reader.poll(store,final=True):
                pass
            if reader.status != 'Reading local log':
                raise OSError(reader.status)
            console.print(f'[green]Imported {reader.added}[/green] | replay {reader.duplicates} | malformed {reader.bad}')
        elif args.action == 'dashboard':
            console.print(render('STORED','SQLite history',args.alerts))
        elif args.action == 'session':
            rows = store.session(args.id)
            console.print(Text(f'Session {args.id!r} | {len(rows)} events (UTC)'))
            console.print(event_table(rows,console.width))
        elif args.action == 'report':
            args.out.mkdir(parents=True,exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
            base = args.out / f'shadowtrace-{stamp}'
            summary = {'generated_utc':stamp,'counts':store.summary(),'top_sources':store.top('source',10),'top_usernames':store.top('username',10),'risk_note':'Heuristics, not confirmed attacks. No passwords or raw command text.'}
            rows = store.rows("SELECT ts,event,source,session,username,detail,severity,rule FROM events WHERE severity IN ('MEDIUM','HIGH') ORDER BY ts,id")
            base.with_suffix('.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
            with base.with_suffix('.csv').open('w',newline='',encoding='utf-8') as f:
                fields = ['timestamp_utc','event','source','session','username','detail','severity','rule']
                writer = csv.DictWriter(f,fieldnames=fields)
                writer.writeheader()
                for row in rows:
                    row['timestamp_utc'] = utc(row.pop('ts'))
                    # Protect spreadsheets from formula injection in untrusted fields.
                    row = {k:("'"+v if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@')) else v) for k,v in row.items()}
                    writer.writerow(row)
            console.print(Text(f'Exported {base}.json and {base}.csv',style='green'))
        return 0
    except KeyboardInterrupt:
        console.print('[cyan]ShadowTrace stopped. Stored events retained; demo data discarded.[/cyan]')
        return 0
    except (OSError,sqlite3.Error,ValueError) as exc:
        console.print(Text(f'Error: {exc}',style='red'))
        return 1
    finally:
        if reader:
            reader.close()
        if store:
            store.close()

if __name__ == '__main__':
    raise SystemExit(main())
