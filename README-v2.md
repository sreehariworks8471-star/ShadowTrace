# ShadowTrace v2.0 — SOC Edition

Upgrade for the original ShadowTrace v1.0 project. Keep Cowrie restricted to localhost in an isolated VM. This ZIP is an overlay: it contains source code and tests, but no database, virtual environment, raw logs or Cowrie config.

## Install over v1
Stop ShadowTrace with Ctrl+C. Stop Cowrie before reconnecting the VM for any file transfer. Copy this ZIP into Downloads using your existing safe transfer method. Then:

```bash
cd ~/Downloads/ShadowTrace
cp -a shadowtrace shadowtrace-v1-backup
if [ -d data ]; then cp -a data data-v1-backup; fi
unzip -o ~/Downloads/ShadowTrace-v2.0-upgrade.zip
source .venv/bin/activate
python -m shadowtrace --version
python -m unittest discover -s tests -v
python -m shadowtrace menu
```

No extra Python packages are required if the existing Rich dependency is installed. Existing SQLite schema is unchanged. Use menu option 1 for live monitoring; restart Cowrie in the isolated VM first if it is stopped. Option D is synthetic, in-memory and does not modify stored logs. Ctrl+C from live monitor returns to the menu. Menu exit is 0. The menu uses lowercase d and l for demo/change path. Direct CLI commands remain available.

## Analysis
`python -m shadowtrace analyze` gives a deterministic summary. `python -m shadowtrace search labuser --risk MEDIUM` searches metadata. `python -m shadowtrace session SESSION_ID` shows a timeline. `python -m shadowtrace report` exports sanitized CSV and JSON.

Optional AI: if Ollama is already installed with cloud features disabled, bound to 127.0.0.1 and a local model already available, use `python -m shadowtrace analyze --model EXACT_LOCAL_MODEL_NAME`. This sends only aggregate counts to the loopback endpoint. It checks installed models, does not download models or execute model output, and never sends raw passwords or commands. AI output is advisory and must be verified. The basic application does not require Ollama. Real local model execution is not part of automated testing.

Detection rules remain heuristic. v2 adds severity distribution and defensive analysis but does not claim advanced behavioral correlation or production SIEM capability. Raw Cowrie logs may contain sensitive credentials; do not publish them. Keep all testing local with dummy credentials and synthetic data. No public network exposure is needed.
