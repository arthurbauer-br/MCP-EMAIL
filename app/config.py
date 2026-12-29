"""Carrega o config.env. Precisa ser o primeiro módulo do projeto importado, pois os outros leem o ambiente ao carregar."""

from __future__ import annotations

import os
from pathlib import Path


def _load_config_file(path: Path) -> None:
    """Lê KEY=VALOR de config.env (ao lado deste arquivo). Variáveis de ambiente têm prioridade."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        val = val.split(" #", 1)[0].strip().strip('"').strip("'")
        os.environ.setdefault(key.strip(), val)


_load_config_file(Path(os.environ.get("CONFIG_FILE", Path(__file__).with_name("config.env"))))
