"""Interactive terminal launcher. Preserves v1 database and commands."""
from pathlib import Path
from rich.panel import Panel
from rich.prompt import Prompt
from rich.text import Text
from .ui import event_table

DEFAULT_LOG = '~/cowrie-lab/var/log/cowrie/cowrie.json'


def menu(store, console, log, invoke):
    log = str(Path(log).expanduser())
    while True:
        console.print(Panel(Text('SHADOWTRACE  /  SOC EDITION  v2.0\n\n'
            '[1] Live monitor       [2] Stored dashboard\n'
            '[3] Alerts only        [4] Search events\n'
            '[5] Session explorer   [6] Offline analyst\n'
            '[7] Local AI analyst   [8] Export reports\n'
            '[9] Import log        [D] Synthetic demo\n'
            '[L] Change log path   [0] Exit\n\n'
            'Log: '+log,style='bright_cyan'),border_style='cyan',title='OPERATIONS CONSOLE'))
        choice = Prompt.ask('Select',choices=['1','2','3','4','5','6','7','8','9','d','l','0'],default='1')
        if choice=='0': return
        if choice=='l':
            log = str(Path(Prompt.ask('Local log path',default=log)).expanduser()); continue
        if choice=='1': invoke(['monitor',log]); continue
        if choice=='2': invoke(['dashboard'])
        elif choice=='3': invoke(['dashboard','--alerts'])
        elif choice=='4':
            text = Prompt.ask('Search source, session, username, event or detection',default='')
            risk = Prompt.ask('Risk',choices=['ALL','INFO','LOW','MEDIUM','HIGH'],default='ALL')
            invoke(['search',text,'--risk',risk])
        elif choice=='5':
            rows = store.rows("SELECT session, COUNT(*) AS n FROM events WHERE session != '' GROUP BY session ORDER BY MAX(ts) DESC LIMIT 15")
            for row in rows: console.print(Text(f"{row['session']}   {row['n']} events"))
            if rows:
                name=Prompt.ask('Session ID',default=rows[0]['session']); invoke(['session',name])
            else: console.print('No sessions stored.')
        elif choice=='6': invoke(['analyze'])
        elif choice=='7':
            console.print('Optional: requires a previously installed local Ollama model. Only aggregate counts are shared with localhost.')
            model=Prompt.ask('Exact installed model name (empty cancels)',default='')
            if model: invoke(['analyze','--model',model])
        elif choice=='8': invoke(['report'])
        elif choice=='9': invoke(['import',log])
        elif choice=='d': invoke(['demo','--once'])
        Prompt.ask('Enter to return to menu',default='')
