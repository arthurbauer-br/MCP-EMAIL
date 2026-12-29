"""
Anexos para emails enviados e rascunhos: de onde vêm, limites e a página de upload.

Uploads ficam em DATA_DIR/<conta>/enviar/<id>/<arquivo> e são apagados depois de UPLOAD_DIAS.
"""

from __future__ import annotations

import base64
import binascii
import mimetypes
import os
import re
import secrets
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs

import anyio
from pydantic import BaseModel, Field

from contas import Cadastro, Conta
from envio import ErroEnvio
from seguranca import verificar_malware

MAX_MB = int(os.environ.get("MAX_ANEXOS_MB", "18"))  # 18 MB viram ~25 MB no email, o limite do Gmail
MAX_BYTES = MAX_MB * 1024 * 1024
UPLOAD_DIAS = 7
UPLOAD_VALIDADE = 3600
COTA_UPLOAD = 300 * 1024 * 1024  # por conta
_HTML = Path(__file__).with_name("upload.html")
_ALVO = ":upload"  # nenhum arquivo tem este caminho, então a assinatura não serve para download


class Anexo(BaseModel):
    """Um anexo. Use UMA das origens: 'arquivo', 'uid' + 'indice_anexo', 'texto' ou 'conteudo_base64'."""

    arquivo: str | None = Field(None, description="Arquivo no servidor, como devolvido por listar_arquivos ou salvar_anexos.")
    uid: int | None = Field(None, description="UID do email que contém o anexo a reenviar.")
    indice_anexo: int | None = Field(None, description="Índice do anexo nesse email, conforme ler_email.")
    pasta: str = Field("INBOX", description="Pasta desse email.")
    texto: str | None = Field(None, description="Conteúdo de um arquivo de texto novo (CSV, TXT, HTML...). Exige 'nome'.")
    conteudo_base64: str | None = Field(None, description="Conteúdo binário pequeno em base64. Exige 'nome'.")
    nome: str | None = Field(None, description="Nome do arquivo para quem recebe. Opcional para 'arquivo' e 'uid'.")


@dataclass(frozen=True)
class Pronto:
    nome: str
    tipo: str
    dados: bytes


def _nome_limpo(nome: str) -> str:
    nome = re.sub(r"[\x00-\x1f\x7f]", "", nome).replace("\\", "/").rsplit("/", 1)[-1].strip()
    return nome[-150:] or "anexo"


def _tipo(nome: str) -> str:
    return mimetypes.guess_type(nome)[0] or "application/octet-stream"


def _e_da_conta(conta: Conta, rel: str) -> bool:
    """A conta importada da versão antiga guarda na raiz, onde também ficam as pastas das outras
    contas. Por isso, para ela só valem AAAA-MM/ e enviar/."""
    if conta.dir_arquivos:
        return rel.startswith(conta.dir_arquivos + "/")
    return re.match(r"(\d{4}-\d{2}|enviar)/", rel) is not None


def _caminho(data_dir: Path, conta: Conta, rel: str) -> Path:
    path = (data_dir / rel).resolve()
    if data_dir not in path.parents or not _e_da_conta(conta, path.relative_to(data_dir).as_posix()) or not path.is_file():
        raise ErroEnvio(f"Arquivo não encontrado: {rel!r}. Use listar_arquivos para ver os disponíveis.")
    return path


def resolver(data_dir: Path, conta: Conta, anexos: list[Anexo], do_email) -> list[Pronto]:
    """Carrega os anexos. do_email(pasta, uid, indice) devolve (nome, tipo, dados)."""
    out: list[Pronto] = []
    total = 0
    for a in anexos:
        if sum(x is not None for x in (a.arquivo, a.uid, a.texto, a.conteudo_base64)) != 1:
            raise ErroEnvio("Cada anexo precisa de exatamente uma origem: arquivo, uid, texto ou conteudo_base64.")
        if a.arquivo is not None:
            path = _caminho(data_dir, conta, a.arquivo)
            if path.stat().st_size > MAX_BYTES:
                raise ErroEnvio(f"'{path.name}' passa do limite de {MAX_MB} MB.")
            origem = path.name
            nome = _nome_limpo(a.nome or path.name)
            p = Pronto(nome, _tipo(nome), path.read_bytes())
        elif a.uid is not None:
            if a.indice_anexo is None:
                raise ErroEnvio("Informe 'indice_anexo' junto com 'uid'.")
            nome, tipo, dados = do_email(a.pasta, a.uid, a.indice_anexo)
            origem = nome
            p = Pronto(_nome_limpo(a.nome or nome), tipo, dados)
        else:
            if not a.nome:
                raise ErroEnvio("Informe 'nome' para um anexo criado a partir de texto ou base64.")
            origem = nome = _nome_limpo(a.nome)
            if a.texto is not None:
                # BOM só no CSV, para o Excel abrir os acentos certos
                dados = a.texto.encode("utf-8-sig" if nome.lower().endswith(".csv") else "utf-8")
            else:
                try:
                    dados = base64.b64decode("".join(a.conteudo_base64.split()), validate=True)
                except (binascii.Error, ValueError) as e:
                    raise ErroEnvio(f"O base64 de '{nome}' é inválido.") from e
            p = Pronto(nome, _tipo(nome), dados)
        if not p.dados:
            raise ErroEnvio(f"O anexo '{p.nome}' está vazio.")
        verificar_malware(origem, p.dados)
        if p.nome != origem:  # trocar o nome não pode criar nem esconder um tipo perigoso
            verificar_malware(p.nome, p.dados)
        total += len(p.dados)
        if total > MAX_BYTES:
            raise ErroEnvio(f"Os anexos somam mais de {MAX_MB} MB. Envie menos arquivos ou mande um link.")
        out.append(p)
    return out


def listar(data_dir: Path, conta: Conta, filtro: str | None, limite: int) -> list[dict]:
    base = data_dir / conta.dir_arquivos
    achados = []
    for p in base.rglob("*") if base.is_dir() else ():
        rel = p.relative_to(data_dir).as_posix()
        if p.is_symlink() or not p.is_file() or p.name.startswith(".") or not _e_da_conta(conta, rel):
            continue
        if filtro and filtro.lower() not in rel.lower():
            continue
        st = p.stat()
        achados.append((st.st_mtime, {"arquivo": rel, "tamanho_bytes": st.st_size,
                                      "salvo_em": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime))}))
    achados.sort(key=lambda x: x[0], reverse=True)
    return [d for _, d in achados[: max(1, min(limite, 200))]]


# --------------------------------------------------------------------------- upload


def link_upload(cad: Cadastro, public_url: str, conta: Conta) -> str:
    exp = int(time.time()) + UPLOAD_VALIDADE
    return f"{public_url}/upload/{conta.token_id}/{exp}/{cad.assinar_link(conta.token_id, _ALVO, exp)}"


def _limpar_e_medir(pasta: Path) -> int:
    """Apaga uploads vencidos e devolve o total ocupado."""
    total, corte = 0, time.time() - UPLOAD_DIAS * 86400
    for d in list(pasta.iterdir()) if pasta.is_dir() else ():
        if d.is_dir() and d.stat().st_mtime < corte:
            shutil.rmtree(d, ignore_errors=True)
        elif d.is_dir():
            total += sum(f.stat().st_size for f in d.iterdir() if f.is_file())
    return total


def conta_do_upload(cad: Cadastro, assinatura_ok, tid: str, exp_s: str, sig: str) -> Conta | None:
    if not exp_s.isdecimal() or not assinatura_ok(sig, cad.assinar_link(tid, _ALVO, int(exp_s))) or int(exp_s) < time.time():
        return None
    conta = cad.conta_do_token_ativo(tid)
    return conta if conta is not None and conta.pode("rascunho") else None


def pagina_upload(conta: Conta) -> tuple[bytes, list]:
    nonce = secrets.token_urlsafe(16)
    html = _HTML.read_text(encoding="utf-8").replace("__NONCE__", nonce).replace("__MAX_MB__", str(MAX_MB))
    csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
           "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    return html.encode(), [(b"content-security-policy", csp.encode()), (b"referrer-policy", b"no-referrer"),
                           (b"cache-control", b"no-store")]


async def receber(scope, receive, data_dir: Path, conta: Conta, slug) -> tuple[int, str]:
    """Grava o corpo da requisição (um arquivo por requisição). Devolve (status, texto):
    no sucesso, o texto é o caminho a usar em Anexo.arquivo."""
    nome = _nome_limpo(parse_qs(scope.get("query_string", b"").decode("latin-1")).get("nome", [""])[0])
    stem, ext = os.path.splitext(nome)
    nome = slug(stem, 100) + (re.sub(r"[^A-Za-z0-9.]", "", ext)[:12].lower())
    raiz = data_dir / conta.dir_arquivos / "enviar"
    usado = await anyio.to_thread.run_sync(_limpar_e_medir, raiz)
    destino = raiz / secrets.token_hex(4)
    destino.mkdir(parents=True)
    tmp, tamanho, status, erro = destino / ".parcial", 0, 0, ""
    try:
        async with await anyio.open_file(tmp, "wb") as f:
            while True:
                msg = await receive()
                if msg["type"] == "http.disconnect":
                    status, erro = 400, "envio interrompido"
                    break
                parte = msg.get("body", b"")
                tamanho += len(parte)
                if tamanho > MAX_BYTES:
                    status, erro = 413, f"passa do limite de {MAX_MB} MB"
                    break
                if usado + tamanho > COTA_UPLOAD:
                    status, erro = 507, f"espaço de envio cheio; os arquivos são apagados após {UPLOAD_DIAS} dias"
                    break
                await f.write(parte)
                if not msg.get("more_body"):
                    break
        if not erro and tamanho == 0:
            status, erro = 400, "arquivo vazio"
        if not erro:
            tmp.rename(destino / nome)
            return 201, (destino / nome).relative_to(data_dir).as_posix()
        return status, erro
    finally:
        if not (destino / nome).is_file():
            shutil.rmtree(destino, ignore_errors=True)
