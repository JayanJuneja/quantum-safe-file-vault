#!/bin/bash
# Double-click on a Mac to start the vault. The first start installs what it needs.
cd "$(dirname "$0")" || exit 1
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt || { echo "Install failed. You need Python 3.12 or newer."; exit 1; }
(sleep 2; open http://127.0.0.1:8000) &
.venv/bin/python -m vault.app
