#!/bin/sh
# Cria/atualiza o ambiente Python dentro da pasta montada e inicia o servidor.
# As dependências só são reinstaladas quando o requirements.txt muda.
set -e
cd /app
if [ ! -x .venv/bin/python ]; then
  python -m venv .venv
fi
HASH=$(sha256sum requirements.txt | cut -d' ' -f1)
if [ "$(cat .venv/.req-hash 2>/dev/null)" != "$HASH" ]; then
  echo "Instalando dependências..."
  .venv/bin/pip install -q --disable-pip-version-check -r requirements.txt
  echo "$HASH" > .venv/.req-hash
fi
exec .venv/bin/python server.py
