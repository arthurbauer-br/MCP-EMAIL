"""
Limpeza automática de DATA_DIR. Só mexe no que o próprio conector cria:
  [<conta>/]AAAA-MM/<arquivo>        anexos salvos      LIMPAR_ARQUIVOS_DIAS (0 = nunca apaga)
  [<conta>/]enviar/<id>/<arquivo>    uploads p/ envio   UPLOAD_DIAS
A idade conta do dia em que o arquivo foi salvo no servidor, não da data do email.
Os emails não são tocados: um anexo apagado aqui pode ser salvo de novo.
"""

from __future__ import annotations

import logging
import re
import time
from pathlib import Path

log = logging.getLogger("mcp-email.limpeza")
INTERVALO = 6 * 3600
_MES = re.compile(r"\d{4}-\d{2}")
_ID = re.compile(r"[0-9a-f]{8}")


def _subpastas(p: Path) -> list[Path]:
    return [d for d in p.iterdir() if d.is_dir() and not d.is_symlink()] if p.is_dir() else []


def _apagar_antigos(pasta: Path, corte: float) -> tuple[int, int]:
    """Apaga os arquivos anteriores ao corte e a pasta, se ficar vazia. Devolve (quantidade, bytes)."""
    qtd = tamanho = 0
    for f in list(pasta.iterdir()):
        try:
            if f.is_symlink() or not f.is_file():
                continue
            st = f.stat()
            if st.st_mtime < corte:
                f.unlink()
                qtd, tamanho = qtd + 1, tamanho + st.st_size
        except OSError as e:
            log.warning("não consegui apagar %s: %s", f.name, e)
    if qtd:
        try:
            pasta.rmdir()  # só funciona se estiver vazia
        except OSError:
            pass
    return qtd, tamanho


def limpar(data_dir: Path, dias_arquivos: int, dias_upload: int) -> tuple[int, int]:
    agora = time.time()
    qtd = tamanho = 0
    # a conta importada da versão antiga usa a raiz; as demais (inclusive já excluídas), uma pasta com o email
    for base in [data_dir, *(d for d in _subpastas(data_dir) if "@" in d.name)]:
        alvos = [(d, dias_upload) for d in _subpastas(base / "enviar") if _ID.fullmatch(d.name)]
        if dias_arquivos > 0:
            alvos += [(d, dias_arquivos) for d in _subpastas(base) if _MES.fullmatch(d.name)]
        for pasta, dias in alvos:
            q, t = _apagar_antigos(pasta, agora - dias * 86400)
            qtd, tamanho = qtd + q, tamanho + t
    return qtd, tamanho
