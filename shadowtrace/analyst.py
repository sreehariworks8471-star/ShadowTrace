"""Defensive summaries; only aggregate counters are sent to optional local AI."""
import json
import urllib.request
from rich.panel import Panel
from rich.text import Text


def snapshot(store):
    result = store.summary()
    result['risk_counts'] = {r['severity']: r['n'] for r in store.rows('SELECT severity, COUNT(*) AS n FROM events GROUP BY severity') if r['severity'] in ('INFO','LOW','MEDIUM','HIGH')}
    result['shell_events'] = store.rows("SELECT COUNT(*) AS n FROM events WHERE event='cowrie.command.input'")[0]['n']
    return result


def narrative(data):
    if not data['total']:
        return 'No stored events. Import local lab logs or run the synthetic demo first.'
    lines = [f"Observed {data['total']} events across {data['sessions']} session(s) and {data['sources']} known source(s).",
             f"Authentication: {data['failed']} rejected; {data['accepted']} accepted by the decoy.",
             f"Shell input events: {data['shell_events']}. High-risk rule matches: {data['high']}."]
    if data['high']:
        lines.append('Review high-risk events and session timelines; verify the sensor remains isolated.')
    if data['accepted']:
        lines.append('A decoy login is not proof of compromise of a real host.')
    lines.append('Severity is heuristic. Preserve sanitized records and validate conclusions manually.')
    return '\n\n'.join(lines)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_ai(data, model):
    # No proxy, redirect, cloud model, raw logs, or automatic model installation.
    if not model or 'cloud' in model.lower():
        raise ValueError('Choose an already installed local model, not a cloud model.')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    base = 'http://127.0.0.1:11434'
    with opener.open(base+'/api/tags', timeout=5) as response:
        tags = json.load(response).get('models', [])
    if not any(m.get('name') == model and m.get('size', 0) > 0 and not m.get('remote_host') for m in tags):
        raise ValueError('Model is not listed as installed locally. No download attempted.')
    prompt = ('Summarize these aggregate counts from an isolated defensive honeypot lab in plain language. '
              'Distinguish observations from hypotheses, suggest only defensive review steps, and do not invent details. '
              'Return at most 150 words. Counts: '+json.dumps(data))
    body = json.dumps({'model':model,'prompt':prompt,'stream':False,'options':{'num_predict':250,'temperature':0.2}}).encode()
    req = urllib.request.Request(base+'/api/generate',data=body,headers={'Content-Type':'application/json'})
    with opener.open(req,timeout=120) as response:
        result = json.loads(response.read(1024*1024))['response']
    return ''.join(c if c.isprintable() or c=='\n' else '?' for c in str(result))[:8000]


def show(store, console, model=None):
    data = snapshot(store)
    console.print(Panel(Text(narrative(data)),title='OFFLINE ANALYST / RULE-BASED',border_style='cyan'))
    if model:
        console.print(Panel(Text(local_ai(data,model)),title='LOCAL AI / VERIFY OUTPUT',border_style='magenta'))
