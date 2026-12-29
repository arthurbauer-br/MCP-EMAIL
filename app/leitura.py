"""
Leitura de PDF, imagem, DOCX e XLSX num processo separado, com limite de memória e de tempo.

Os arquivos vêm de fora e podem ter sido feitos para travar o leitor ou esgotar a memória. Aqui isso derruba
só o processo auxiliar, que não recebe senhas nem configurações. Este arquivo é importado pelo servidor
(função ler) e também executado como o processo auxiliar (função _principal).
"""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

MEMORIA_MB = int(os.environ.get("LEITURA_MEMORIA_MB", "1024"))
TEMPO_S = int(os.environ.get("LEITURA_TEMPO_S", "60"))
_vagas = threading.BoundedSemaphore(2)  # leituras ao mesmo tempo


class ErroLeitura(Exception):
    """Erro com mensagem pronta para o Claude."""


def ler(tipo: str, dados: bytes, max_texto: int, max_lado: int, max_paginas_img: int) -> dict:
    """tipo: pdf, docx, xlsx ou imagem. Devolve {"textos": [...], "imagens": [bytes JPEG], "oculto": bool, "paginas": int}."""
    opcoes = {"tipo": tipo, "max_texto": max_texto, "max_lado": max_lado, "max_paginas_img": max_paginas_img,
              "memoria_mb": MEMORIA_MB, "tempo_s": TEMPO_S}
    with _vagas:
        try:
            p = subprocess.run(
                [sys.executable, "-I", str(Path(__file__).resolve()), json.dumps(opcoes)], input=dados, capture_output=True,
                timeout=TEMPO_S + 10, env={"PATH": "/usr/bin:/bin", "HOME": "/tmp", "LANG": "C.UTF-8"}, cwd="/",
            )
        except subprocess.TimeoutExpired as e:
            raise ErroLeitura("O arquivo demorou demais para ser lido e foi recusado. Ele pode estar corrompido ou ser malicioso.") from e
    try:
        r = json.loads(p.stdout)
    except ValueError:
        r = {"erro": "O arquivo não pôde ser lido dentro do limite de memória e tempo. Ele pode estar corrompido ou ser malicioso."}
    if "erro" in r:
        raise ErroLeitura(r["erro"])
    r["imagens"] = [base64.b64decode(i) for i in r["imagens"]]
    return r


# --------------------------------------------------------------------------- daqui para baixo, só no processo auxiliar


def _jpeg(img, max_lado: int) -> str:
    img.thumbnail((max_lado, max_lado))
    if img.mode not in ("RGB", "L"):
        img = img.convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85)
    return base64.b64encode(buf.getvalue()).decode()


def _imagem(dados: bytes, o: dict) -> dict:
    """Abre qualquer imagem, corrige a rotação do celular, reduz e devolve como JPEG."""
    from PIL import Image, ImageOps

    try:
        import pillow_heif

        pillow_heif.register_heif_opener()
    except ImportError:
        pass
    Image.MAX_IMAGE_PIXELS = 60_000_000  # o Pillow recusa acima do dobro disso
    img = Image.open(io.BytesIO(dados))
    img.draft("RGB", (o["max_lado"] * 2, o["max_lado"] * 2))  # JPEG grande: decodifica já reduzido
    return {"imagens": [_jpeg(ImageOps.exif_transpose(img), o["max_lado"])]}


def _pdf(dados: bytes, o: dict) -> dict:
    import ctypes

    import pypdfium2 as pdfium
    import pypdfium2.raw as raw

    try:
        doc = pdfium.PdfDocument(dados)
    except pdfium.PdfiumError as e:
        raise ErroLeitura("PDF protegido por senha." if "assword" in str(e) else "O PDF está corrompido ou não é um PDF.") from e

    def desenhar(pagina, escala: float):
        maior = max(pagina.get_size())
        return pagina.render(scale=min(escala, 3000 / max(maior, 1))).to_pil().convert("RGB")

    def texto_visivel(pagina) -> tuple[str, bool]:
        """Texto que aparece na página. Uma palavra conta como oculta se a área dela é de uma cor só na página
        desenhada (branco no branco, coberta, transparente, fora da página) ou se é minúscula."""
        tp = pagina.get_textpage()
        n = tp.count_chars()
        if n <= 0:
            return "", False
        img = desenhar(pagina, 2)
        larg, alt = img.size
        x, y = ctypes.c_int(), ctypes.c_int()

        def pixel(px: float, py: float) -> tuple[int, int]:
            raw.FPDF_PageToDevice(pagina, 0, 0, larg, alt, 0, px, py, x, y)
            return x.value, y.value

        saida, palavra, caixas, oculto = [], [], [], False

        def fechar() -> None:
            nonlocal oculto
            if not palavra:
                return
            t = "".join(palavra)
            visivel = True
            if caixas:
                e, b = min(c[0] for c in caixas), min(c[1] for c in caixas)
                d, c_ = max(c[2] for c in caixas), max(c[3] for c in caixas)
                (x1, y1), (x2, y2) = pixel(e, b), pixel(d, c_)
                x1, x2, y1, y2 = min(x1, x2), max(x1, x2) + 1, min(y1, y2), max(y1, y2) + 1
                x1, y1, x2, y2 = max(x1, 0), max(y1, 0), min(x2, larg), min(y2, alt)
                minuscula = max(c[3] - c[1] for c in caixas) < 1.5 and max(c[2] - c[0] for c in caixas) < 1.5
                if x1 >= x2 or y1 >= y2 or (minuscula and any(ch.isalnum() for ch in t)):
                    visivel = False
                else:
                    visivel = any(mx - mn >= 20 for mn, mx in img.crop((x1, y1, x2, y2)).getextrema())
            if visivel:
                saida.append(t)
            elif any(ch.isalnum() for ch in t):
                oculto = True
            palavra.clear()
            caixas.clear()

        for i in range(n):
            c = raw.FPDFText_GetUnicode(tp, i)
            ch = chr(c) if 0 < c < 0x110000 and not 0xD800 <= c < 0xE000 else ""
            if c == 0xFFFE or c == 2:  # hífen de quebra de linha
                ch = "-"
            if not ch or ch.isspace():
                fechar()
                saida.append(ch)
                continue
            palavra.append(ch)
            if raw.FPDFText_IsGenerated(tp, i) != 1:
                caixas.append(tp.get_charbox(i))
        fechar()
        return "".join(saida).replace("\r\n", "\n").replace("\r", "\n"), oculto

    partes, tamanho, oculto, limite = [], 0, False, time.monotonic() + o["tempo_s"] / 2
    for i in range(len(doc)):
        if tamanho > o["max_texto"] or time.monotonic() > limite:
            partes.append("[... restante do PDF não lido ...]")
            break
        t, oc = texto_visivel(doc[i])
        partes.append(t)
        tamanho, oculto = tamanho + len(t), oculto or oc
    texto = "\n\n--- página ---\n\n".join(partes).strip()
    r = {"paginas": len(doc), "oculto": oculto, "textos": [texto]}
    if sum(len(p.strip()) for p in partes) <= 50:  # escaneado: devolve as páginas como imagem
        r["imagens"] = [_jpeg(desenhar(doc[i], 2), o["max_lado"]) for i in range(min(len(doc), o["max_paginas_img"]))]
    return r


def _docx(dados: bytes, o: dict) -> dict:
    import docx
    from docx.oxml.ns import qn

    oculto = False
    desligado = ("0", "false", "off", "none")

    def escondido(run) -> bool:
        rpr = run.find(qn("w:rPr"))
        if rpr is None:
            return False
        for marca in ("w:vanish", "w:webHidden"):
            v = rpr.find(qn(marca))
            if v is not None and v.get(qn("w:val"), "1") not in desligado:
                return True
        tam = rpr.find(qn("w:sz"))
        if tam is not None and tam.get(qn("w:val"), "").isdecimal() and int(tam.get(qn("w:val"))) <= 3:  # meios-pontos
            return True
        cor = rpr.find(qn("w:color"))
        if cor is None or cor.get(qn("w:val"), "").upper() != "FFFFFF":
            return False
        if rpr.find(qn("w:highlight")) is not None or rpr.find(qn("w:shd")) is not None:
            return False
        for pai in run.iterancestors():  # texto branco é normal sobre fundo colorido
            if pai.tag == qn("w:p") and pai.find(f"{qn('w:pPr')}/{qn('w:shd')}") is not None:
                return False
            if pai.tag == qn("w:tbl") or pai.tag == qn("w:txbxContent"):
                return False
        return True

    def texto(p) -> str:
        nonlocal oculto
        out = []
        for run in p._p.iter(qn("w:r")):
            t = "".join("\t" if x.tag == qn("w:tab") else "\n" if x.tag in (qn("w:br"), qn("w:cr")) else x.text or ""
                        for x in run.iterchildren(qn("w:t"), qn("w:tab"), qn("w:br"), qn("w:cr")))
            if t.strip() and escondido(run):
                oculto = True
                continue
            out.append(t)
        return "".join(out)

    d = docx.Document(io.BytesIO(dados))
    partes = [texto(p) for p in d.paragraphs]
    for t in d.tables:
        for linha in t.rows:
            partes.append(" | ".join("\n".join(texto(p) for p in c.paragraphs) for c in linha.cells))
    return {"textos": ["\n".join(partes)], "oculto": oculto}


def _xlsx(dados: bytes, o: dict) -> dict:
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(dados), data_only=True, read_only=True)
    partes, tamanho = [], 0
    for ws in wb.worksheets:
        partes.append(f"### {ws.title}" + ("" if ws.sheet_state == "visible" else " (aba oculta)"))
        for linha in ws.iter_rows(values_only=True):
            if any(v is not None for v in linha):
                partes.append(";".join("" if v is None else str(v) for v in linha))
                tamanho += len(partes[-1])
                if tamanho > o["max_texto"]:
                    return {"textos": ["\n".join(partes)]}
    return {"textos": ["\n".join(partes)]}


def _principal() -> None:
    import resource

    o = json.loads(sys.argv[1])
    for limite, valor in ((resource.RLIMIT_AS, o["memoria_mb"] * 1024 * 1024), (resource.RLIMIT_CPU, o["tempo_s"]),
                          (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(limite, (valor, valor))
    # os.write direto: bibliotecas que escrevem em stdout não podem estragar a resposta
    saida = os.dup(1)
    os.dup2(2, 1)
    dados = sys.stdin.buffer.read()
    try:
        r = {"imagens": [], "textos": [], "oculto": False, "paginas": 0}
        r.update({"pdf": _pdf, "docx": _docx, "xlsx": _xlsx, "imagem": _imagem}[o["tipo"]](dados, o))
        r["textos"] = [t[: o["max_texto"] + 1] for t in r["textos"]]
    except ErroLeitura as e:
        r = {"erro": str(e)}
    except MemoryError:
        r = {"erro": "O arquivo precisa de memória demais para ser lido e foi recusado. Ele pode ser malicioso."}
    except Exception as e:
        r = {"erro": f"Não consegui ler o arquivo ({type(e).__name__}). Ele pode estar corrompido."}
    resposta = json.dumps(r).encode()
    while resposta:
        resposta = resposta[os.write(saida, resposta) :]
    os._exit(0)


if __name__ == "__main__":
    _principal()
