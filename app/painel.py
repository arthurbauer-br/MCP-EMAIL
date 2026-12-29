"""
Painel web para cadastrar contas e gerar/revogar tokens. Roda numa porta separada do MCP (8001).

Não tem login próprio: quem autentica é o Cloudflare Access. O painel confere a assinatura que o
Access coloca em cada requisição (Cf-Access-Jwt-Assertion). Assim, se o hostname ficar exposto sem
Access por engano, ou outro contêiner da rede tentar entrar, a requisição é recusada.
"""

from __future__ import annotations

import logging
import os
import secrets
import smtplib
from dataclasses import replace
from pathlib import Path

import anyio
import jwt
from imapclient import IMAPClient
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.routing import Route

from contas import PERMISSOES, Cadastro, Conta, ErroCadastro, conectar_imap, separar_lista
from envio import conectar_smtp

log = logging.getLogger("mcp-email.painel")
_HTML = Path(__file__).with_name("painel.html")
_FALTA_CONFIG = (
    "Painel bloqueado: falta configurar o Cloudflare Access.\n\n"
    "Preencha CF_ACCESS_TEAM e CF_ACCESS_AUD em app/config.env e rode: docker compose restart mcp-email\n"
    "(o README mostra onde achar os dois valores)"
)


class _Access:
    """Valida o JWT do Cloudflare Access."""

    def __init__(self, team: str, aud: str):
        team = team.removeprefix("https://").rstrip("/")
        self.emissor = f"https://{team if '.' in team else team + '.cloudflareaccess.com'}"
        self.aud = aud
        self.chaves = jwt.PyJWKClient(f"{self.emissor}/cdn-cgi/access/certs", timeout=10)

    def validar(self, token: str) -> str:
        chave = self.chaves.get_signing_key_from_jwt(token).key
        dados = jwt.decode(token, chave, algorithms=["RS256"], audience=self.aud, issuer=self.emissor,
                           options={"require": ["exp", "iat"]})
        return dados.get("email") or dados.get("common_name") or "autenticado"


def _testar_login(conta: Conta) -> list[str]:
    try:
        c = conectar_imap(conta, timeout=15)
        try:
            return sorted(f[2] for f in c.list_folders())
        finally:
            try:
                c.logout()
            except Exception:
                pass
    except IMAPClient.Error as e:
        raise ErroCadastro(f"O servidor recusou o login: {e}") from e
    except OSError as e:
        raise ErroCadastro(f"Não consegui conectar em {conta.host}:{conta.porta}: {e}") from e


def _testar_smtp(conta: Conta) -> None:
    try:
        conectar_smtp(conta, timeout=15).close()
    except smtplib.SMTPAuthenticationError as e:
        raise ErroCadastro("O SMTP recusou o login. Confira se a senha de app tem SMTP liberado, além de IMAP.") from e
    except (OSError, smtplib.SMTPException) as e:
        raise ErroCadastro(f"Não consegui conectar no SMTP {conta.smtp_host}:{conta.smtp_porta}: {e}") from e


def _permissao(d: dict) -> str:
    p = d.get("permissao", "leitura")
    if p not in PERMISSOES:
        raise ErroCadastro("Permissão inválida.")
    return p


def _inteiro(v, minimo: int, maximo: int, erro: str) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = minimo - 1
    if not minimo <= n <= maximo:
        raise ErroCadastro(erro)
    return n


def _ler_form(d: dict, atual: Conta | None) -> Conta:
    def txt(k: str) -> str:
        return str(d.get(k) or "").strip()

    usuario, host, senha = txt("usuario"), txt("host"), str(d.get("senha") or "")
    if not usuario or not host:
        raise ErroCadastro("Preencha o email e o servidor IMAP.")
    porta = _inteiro(d.get("porta"), 1, 65535, "Porta IMAP inválida.")
    smtp_host, smtp_porta = txt("smtp_host"), _inteiro(d.get("smtp_porta"), 1, 65535, "Porta SMTP inválida.")
    limite = _inteiro(d.get("limite_dia"), 1, 5000, "O limite por dia deve ficar entre 1 e 5000.")
    for k in ("seguranca", "smtp_seguranca"):
        if d.get(k) not in ("ssl", "starttls", "nenhuma"):
            raise ErroCadastro("Tipo de segurança inválido.")
    permitidos = separar_lista(txt("destinatarios"))
    if ruins := [p for p in permitidos if "." not in p or " " in p or "@" in p[1:] and p.startswith("@")]:
        raise ErroCadastro(f"Destinatário permitido inválido: {', '.join(ruins)}. Use email@dominio.com ou dominio.com.")
    if not senha:
        if atual is None:
            raise ErroCadastro("Digite a senha de app.")
        antes = (atual.usuario, atual.host, atual.porta, atual.smtp_host or smtp_host, atual.smtp_porta)
        if (usuario, host, porta, smtp_host, smtp_porta) != antes:
            raise ErroCadastro("Ao mudar o email ou o servidor, digite a senha de novo.")
        senha = atual.senha
    nova = Conta(
        id=0, nome=txt("nome") or usuario, usuario=usuario, senha=senha, host=host, porta=porta,
        seguranca=d["seguranca"], verificar_tls=bool(d.get("verificar_tls")),
        pastas=separar_lista(txt("pastas")), dir_arquivos="",
        nome_remetente=" ".join(txt("nome_remetente").split()), smtp_host=smtp_host, smtp_porta=smtp_porta,
        smtp_seguranca=d["smtp_seguranca"], destinatarios=permitidos, limite_dia=limite,
    )
    return nova if atual is None else replace(nova, id=atual.id)


def _conferir_pastas(conta: Conta, existentes: list[str]) -> None:
    faltam = [p for p in conta.pastas if p not in existentes]
    if faltam:
        raise ErroCadastro(f"Pasta inexistente: {', '.join(faltam)}. Existem: {', '.join(existentes)}")


def criar_painel(cad: Cadastro, public_url: str, padroes: dict):
    team, aud = os.environ.get("CF_ACCESS_TEAM", "").strip(), os.environ.get("CF_ACCESS_AUD", "").strip()
    sem_verificacao = os.environ.get("PAINEL_SEM_VERIFICACAO", "").lower() in ("1", "true", "yes")
    access = _Access(team, aud) if team and aud else None
    if sem_verificacao:
        log.warning("PAINEL_SEM_VERIFICACAO ligado: quem alcançar a porta do painel tem acesso total.")
    elif access is None:
        log.warning("Painel bloqueado até CF_ACCESS_TEAM e CF_ACCESS_AUD serem preenchidos no config.env.")

    def url_mcp(token: str) -> str:
        return f"{public_url}/{token}/mcp"

    fio = anyio.to_thread.run_sync

    async def pagina(request: Request):
        nonce = secrets.token_urlsafe(16)
        return HTMLResponse(
            _HTML.read_text(encoding="utf-8").replace("__NONCE__", nonce),
            headers={"Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                     "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"},
        )

    async def estado(request: Request):
        return JSONResponse({"contas": await fio(cad.listar), "padroes": padroes, "quem": request.scope.get("quem", "")})

    async def conta_nova(request: Request):
        d = await request.json()
        conta, permissao = _ler_form(d, None), _permissao(d)

        def run():
            _conferir_pastas(conta, _testar_login(conta))
            if permissao == "envio":
                _testar_smtp(conta)
            return cad.criar(conta, permissao=permissao, spam=d.get("spam") is True)

        _, token = await fio(run)
        return JSONResponse({"url": url_mcp(token), "nome": conta.nome}, status_code=201)

    async def conta_editar(request: Request):
        d = await request.json()

        def run():
            conta = _ler_form(d, cad.obter(request.path_params["id"]))
            _conferir_pastas(conta, _testar_login(conta))
            if cad.tem_token_de_envio(conta.id):
                _testar_smtp(conta)
            cad.alterar(conta)

        await fio(run)
        return JSONResponse({})

    async def conta_excluir(request: Request):
        await fio(cad.excluir, request.path_params["id"])
        return JSONResponse({})

    async def conta_ativa(request: Request):
        d = await request.json()
        await fio(cad.definir_ativa, request.path_params["id"], d.get("ativa") is True)
        return JSONResponse({})

    async def conta_testar(request: Request):
        def run():
            conta = cad.obter(request.path_params["id"])
            pastas, envio = _testar_login(conta), cad.tem_token_de_envio(conta.id)
            if envio:
                _testar_smtp(conta)
            return {"pastas": pastas, "envio": envio}

        return JSONResponse(await fio(run))

    async def token_novo(request: Request):
        d = await request.json()
        rotulo = str(d.get("rotulo") or "").strip()[:60]
        conta_id, permissao = request.path_params["id"], _permissao(d)

        def run():
            if permissao == "envio":
                _testar_smtp(cad.obter(conta_id))
            return cad.gerar_token(conta_id, rotulo, permissao, d.get("spam") is True)

        token = await fio(run)
        return JSONResponse({"url": url_mcp(token)}, status_code=201)

    async def token_permissao(request: Request):
        tid, permissao = request.path_params["id"], _permissao(await request.json())

        def run():
            if permissao == "envio":
                _testar_smtp(cad.conta_do_token(tid))
            cad.definir_permissao(tid, permissao)

        await fio(run)
        return JSONResponse({})

    async def token_spam(request: Request):
        d = await request.json()
        await fio(cad.definir_spam, request.path_params["id"], d.get("spam") is True)
        return JSONResponse({})

    async def token_revogar(request: Request):
        await fio(cad.revogar_token, request.path_params["id"])
        return JSONResponse({})

    async def token_excluir(request: Request):
        await fio(cad.excluir_token, request.path_params["id"])
        return JSONResponse({})

    async def erro_cadastro(request: Request, exc: Exception):
        return JSONResponse({"erro": str(exc)}, status_code=400)

    async def erro_json(request: Request, exc: Exception):
        return JSONResponse({"erro": "Requisição inválida."}, status_code=400)

    interno = Starlette(
        routes=[
            Route("/", pagina),
            Route("/api/estado", estado),
            Route("/api/contas", conta_nova, methods=["POST"]),
            Route("/api/contas/{id:int}", conta_editar, methods=["PUT"]),
            Route("/api/contas/{id:int}", conta_excluir, methods=["DELETE"]),
            Route("/api/contas/{id:int}/ativa", conta_ativa, methods=["POST"]),
            Route("/api/contas/{id:int}/testar", conta_testar, methods=["POST"]),
            Route("/api/contas/{id:int}/tokens", token_novo, methods=["POST"]),
            Route("/api/tokens/{id:str}/permissao", token_permissao, methods=["POST"]),
            Route("/api/tokens/{id:str}/spam", token_spam, methods=["POST"]),
            Route("/api/tokens/{id:str}/revogar", token_revogar, methods=["POST"]),
            Route("/api/tokens/{id:str}", token_excluir, methods=["DELETE"]),
        ],
        exception_handlers={ErroCadastro: erro_cadastro, ValueError: erro_json},
    )

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return await interno(scope, receive, send)

        async def enviar(msg):
            if msg["type"] == "http.response.start":
                msg = dict(msg, headers=list(msg.get("headers", [])) + [
                    (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"), (b"referrer-policy", b"no-referrer"),
                ])
            await send(msg)

        async def negar(status: int, texto: str):
            return await PlainTextResponse(texto, status_code=status)(scope, receive, enviar)

        cab = dict(scope.get("headers") or [])
        if not sem_verificacao:
            if access is None:
                return await negar(503, _FALTA_CONFIG)
            try:
                quem = await fio(access.validar, cab.get(b"cf-access-jwt-assertion", b"").decode())
            except jwt.PyJWKClientConnectionError as e:
                log.error("não consegui baixar as chaves do Access: %s", e)
                return await negar(503, "Não consegui falar com o Cloudflare Access. Confira CF_ACCESS_TEAM.")
            except (jwt.PyJWTError, ValueError) as e:
                log.warning("acesso ao painel recusado: %s", e)
                return await negar(403, "Acesso negado: entre pelo endereço protegido pelo Cloudflare Access.")
            scope = dict(scope, quem=quem)
        # Outro site não consegue mandar este cabeçalho sem CORS, que não oferecemos (proteção CSRF).
        if scope["method"] not in ("GET", "HEAD") and cab.get(b"x-painel") != b"1":
            return await negar(403, "Requisição recusada.")
        return await interno(scope, receive, enviar)

    return app
