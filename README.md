# ShadowTrace — SOC Edition (v2.0)

A Python terminal-based defensive security monitoring console for Cowrie honeypot telemetry. Built as an educational cybersecurity portfolio project for an isolated Linux lab.

## Features

- Live local JSON log monitoring and a Rich terminal dashboard.
- SQLite event storage, sanitized metadata and duplicate filtering.
- Heuristic authentication and session risk classification.
- Interactive menus, event search, severity filters and session investigation.
- Offline rule-based analyst and optional local Ollama-assisted summaries.
- CSV/JSON report exports and synthetic demo mode.

## Architecture

```mermaid
flowchart TD
    A[Isolated Cowrie lab] --> B[Local JSON logs]
    B --> C[ShadowTrace parser and detection rules]
    C --> D[(SQLite sanitized metadata)]
    D --> E[Terminal dashboard and investigations]
    D --> F[CSV and JSON reports]
    D --> G[Aggregate statistics]
    G --> H[Optional local Ollama analyst]
```

## Quick start (Linux)

From the repository directory, with Python 3 and venv support installed:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m shadowtrace --version
python -m shadowtrace demo --once
python -m shadowtrace menu
```

The synthetic demo requires neither Cowrie nor Ollama. It uses an in-memory database.

## Local lab integration

Use a separately installed Cowrie sensor in a disposable, isolated VM, bound only to localhost. Disable external network adapters while the sensor runs. Use dummy credentials and never expose the lab to the public internet. See the [Cowrie documentation](https://docs.cowrie.org/en/stable/) for background.

To read existing local logs, substitute the actual path if different:

```bash
python -m shadowtrace monitor "$HOME/cowrie-lab/var/log/cowrie/cowrie.json"
```

Press Ctrl+C to stop monitoring. Existing imported event metadata stays in SQLite. Stop the sensor before reconnecting the VM to external networks.

## Commands

| Command | Purpose |
| --- | --- |
| `python -m shadowtrace menu` | Interactive SOC console |
| `python -m shadowtrace demo` | Synthetic event demo |
| `python -m shadowtrace dashboard` | Stored event dashboard |
| `python -m shadowtrace dashboard --alerts` | Filter alerts |
| `python -m shadowtrace search labuser` | Search event metadata |
| `python -m shadowtrace session SESSION_ID` | Session timeline |
| `python -m shadowtrace analyze` | Offline deterministic summary |
| `python -m shadowtrace report` | Export CSV and JSON |

## Optional local AI

With Ollama installed, cloud features disabled, bound to localhost and a local model already installed, run:

```bash
python -m shadowtrace analyze --model llama3.2:1b
```

Only aggregate statistics are passed to the local model. The model is advisory, does not execute commands, and does not replace deterministic detection rules. No model or AI service is required for core functionality. See [Ollama](https://ollama.com/) for its documentation.

## Testing

```bash
python -m unittest discover -s tests -v
```

The automated suite tests synthetic telemetry, not real attacker activity or local model inference. For a portfolio demo, show the synthetic dashboard, a session timeline, and an offline analyst summary. Verify local integration separately before claiming it works.

## Source layout

- `shadowtrace/core.py`: parsing, normalization, SQLite and detection.
- `shadowtrace/ui.py`: Rich terminal dashboard.
- `shadowtrace/menu.py`: interactive menu.
- `shadowtrace/analyst.py`: rule-based and optional local AI summaries.
- `shadowtrace/__main__.py`: command-line interface and report exports.
- `shadowtrace/demo.py`, `samples/`: synthetic demonstrations.
- `tests/`: automated tests.

## Security, privacy and limitations

Designed for authorized local defensive education only. Severity scores are heuristics, not proof of compromise. This is not a production SIEM. ShadowTrace omits passwords and raw command text from its stored records, but usernames, IP addresses and session IDs may still be sensitive. Cowrie raw logs, keys, databases, reports, local configurations and virtual environments must not be published. Use only synthetic data in public demonstrations.

## Development history

- v1.0: local log monitoring, basic detection, database and exports.
- v2.0: interactive terminal console, search, improved dashboard and optional local AI analysis.

Developed with AI-assisted coding. Cowrie, Rich and Ollama are separate third-party projects; ShadowTrace is not affiliated with them.
