"""Responsive terminal dashboard. Untrusted event text stays literal."""
from rich import box
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from .core import utc

COLORS={'INFO':'cyan','LOW':'green','MEDIUM':'yellow','HIGH':'bold red'}

def metric(label,value,color='bright_cyan'):
    return Panel(Text(str(value),style='bold '+color,justify='center'),title=label,border_style=color,box=box.ROUNDED,padding=(0,1))

def equal_row(items):
    t=Table.grid(expand=True,padding=(0,0))
    for _ in items: t.add_column(ratio=1)
    t.add_row(*items); return t

def rankings(store,key,label):
    t=Table.grid(expand=True,padding=(0,1)); t.add_column(ratio=2,overflow='ellipsis'); t.add_column(justify='right',ratio=1)
    rows=store.top(key,3); maximum=max([r['n'] for r in rows],default=1)
    for r in rows:
        t.add_row(Text(r['name']),Text('━'*max(1,round(r['n']/maximum*8))+f" {r['n']}",style='cyan'))
    if not rows: t.add_row('No events','—')
    return Panel(t,title=label,border_style='blue')

def event_table(rows,width=100):
    t=Table(box=box.SIMPLE,expand=True,header_style='bold cyan',show_edge=False)
    t.add_column('UTC',width=8,no_wrap=True); t.add_column('Risk',width=7); t.add_column('Source',width=15,overflow='ellipsis')
    if width>=100: t.add_column('Session',width=14,overflow='ellipsis')
    if width>=132: t.add_column('Event',ratio=2,overflow='ellipsis')
    t.add_column('Detection',ratio=2,overflow='ellipsis')
    for r in rows:
        cells=[utc(r['ts'])[11:],Text(r['severity'],style=COLORS.get(r['severity'],'white')),Text(r['source'])]
        if width>=100: cells.append(Text(r['session'] or '—'))
        if width>=132: cells.append(Text(r['event'].removeprefix('cowrie.')))
        cells.append(Text(r['rule'])); t.add_row(*cells)
    if not rows: t.add_row(*(['—']*len(t.columns)))
    return t

def dashboard(store,mode,status,width=100,height=32,alerts=False):
    s=store.summary(); header=Text('  SHADOW',style='bold bright_cyan')+Text('TRACE  ',style='bold white')
    header.append(' / SOC EDITION v2.0',style='cyan'); header.append(f'\n  {mode}  |  {status}  |  UTC',style='yellow' if 'unavailable' in status else 'green')
    metrics=[metric('Events',s['total']),metric('Sources',s['sources']),metric('Sessions',s['sessions']),metric('Failed',s['failed'],'yellow'),metric('Accepted',s['accepted'],'green'),metric('High risk',s['high'],'red')]
    stats=[equal_row(metrics)] if width>=96 else [equal_row(metrics[:3]),equal_row(metrics[3:])]
    history=store.timeline(); maximum=max([r['n'] for r in history],default=1); levels='▁▂▃▄▅▆▇█'
    spark=' '.join(levels[min(7,round(r['n']/maximum*7))] for r in history) or '—'
    counts={r['severity']:r['n'] for r in store.rows('SELECT severity,COUNT(*) AS n FROM events GROUP BY severity')}
    risk=Text();
    for k in COLORS: risk.append(f'{k} {counts.get(k,0)}  ',style=COLORS[k])
    trend=Panel(Group(Text(spark,style='bright_cyan'),risk),title='ACTIVITY / RISK DISTRIBUTION',border_style='blue')
    ranks=equal_row([rankings(store,'source','TOP SOURCES'),rankings(store,'username','USERNAMES')])
    limit=max(1,min(16,height-26 if height>=30 else height-14))
    log=Panel(event_table(store.recent(limit,alerts),width),title='ALERT STREAM' if alerts else 'EVENT STREAM',border_style='cyan')
    footer=Text(' Ctrl+C  Back / exit    |    Local lab    |    Heuristic detections    |    Secrets omitted',style='dim')
    parts=[Panel(header,border_style='cyan'),*stats]
    if height>=30: parts.extend([trend,ranks])
    parts.extend([log,footer]); return Group(*parts)
