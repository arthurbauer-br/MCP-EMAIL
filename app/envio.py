"""
Montagem, rascunho e envio de emails.

Cada token tem uma permissão: 'leitura', 'rascunho' (salva em Rascunhos, a pessoa revisa e envia)
ou 'envio' (também envia por SMTP). As travas de envio (destinatários permitidos e limite por
dia) são conferidas aqui, no servidor, e não dependem do comportamento do Claude.
"""

from __future__ import annotations

import email.policy
import email.utils
import imaplib
import logging
import re
import smtplib
import ssl
from email.message import EmailMessage

import imapclient

from contas import Cadastro, Conta, ErroCadastro, conectar_imap

log = logging.getLogger("mcp-email.envio")
MAX_DESTINATARIOS = 20
_ENDERECO = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")


class ErroEnvio(Exception):
    """Erro com mensagem pronta para o Claude."""


def conectar_smtp(conta: Conta, timeout: int = 30) -> smtplib.SMTP:
    """Conecta e faz login. Só envia a senha por conexão cifrada, salvo se 'nenhuma' foi escolhida."""
    if not conta.smtp_host:
        raise ErroCadastro("Preencha o servidor SMTP da conta para poder enviar.")
    ctx = ssl.create_default_context()
    if not conta.verificar_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if conta.smtp_seguranca == "ssl":
        s = smtplib.SMTP_SSL(conta.smtp_host, conta.smtp_porta, timeout=timeout, context=ctx)
    else:
        s = smtplib.SMTP(conta.smtp_host, conta.smtp_porta, timeout=timeout)
    try:
        if conta.smtp_seguranca == "starttls":
            s.starttls(context=ctx)
        s.login(conta.usuario, conta.senha)
    except BaseException:
        s.close()
        raise
    return s


def _enderecos(valores: list[str] | None, campo: str) -> list[str]:
    out: list[str] = []
    for v in valores or []:
        nome, end = email.utils.parseaddr(v)
        if not _ENDERECO.fullmatch(end) or "\n" in v or "\r" in v:
            raise ErroEnvio(f"Endereço inválido em '{campo}': {v!r}. Use um endereço por item da lista.")
        out.append(email.utils.formataddr((nome, end)))
    return out


def _so_endereco(v: str) -> str:
    return email.utils.parseaddr(v)[1].lower()


def montar(conta: Conta, para: list[str], assunto: str, corpo: str, cc: list[str] | None, cco: list[str] | None,
           original: EmailMessage | None = None, texto_original: str = "", anexos=()) -> EmailMessage:
    if not _ENDERECO.fullmatch(conta.usuario):
        raise ErroEnvio("O usuário desta conta não é um endereço de email; não dá para usá-lo como remetente.")
    para = list(para or [])
    if original is not None and not para:
        # usa só o endereço: o nome vem de quem escreveu o email e pode ter qualquer caractere
        origem = str(original.get("Reply-To") or original.get("From") or "")
        para = [end for _, end in email.utils.getaddresses([origem]) if end]
    para, cc, cco = _enderecos(para, "para"), _enderecos(cc, "cc"), _enderecos(cco, "cco")
    if not para:
        raise ErroEnvio("Informe ao menos um destinatário em 'para'.")
    if len(para) + len(cc) + len(cco) > MAX_DESTINATARIOS:
        raise ErroEnvio(f"Máximo de {MAX_DESTINATARIOS} destinatários por email.")

    assunto = " ".join((assunto or "").split())
    if original is not None:
        if not assunto:
            base = " ".join(str(original.get("Subject", "")).split())
            assunto = base if base.lower().startswith("re:") else f"Re: {base}"
        quando, quem = str(original.get("Date", "")), str(original.get("From", ""))
        citado = "\n".join(f"> {linha}" for linha in texto_original[:20000].splitlines())
        corpo = f"{corpo.rstrip()}\n\nEm {quando}, {quem} escreveu:\n{citado}\n"
    if not assunto:
        raise ErroEnvio("Informe o assunto.")

    msg = EmailMessage()
    msg["From"] = email.utils.formataddr((conta.nome_remetente, conta.usuario))
    msg["To"] = ", ".join(para)
    if cc:
        msg["Cc"] = ", ".join(cc)
    if cco:
        msg["Bcc"] = ", ".join(cco)
    msg["Subject"] = assunto
    msg["Date"] = email.utils.localtime()
    msg["Message-ID"] = email.utils.make_msgid(domain=conta.usuario.split("@")[1])
    if original is not None and (mid := "".join(str(original.get("Message-ID", "")).split())):
        refs = str(original.get("References", "")).split()
        msg["In-Reply-To"] = mid
        msg["References"] = " ".join([*refs[-20:], mid])
    msg.set_content(corpo)
    for a in anexos:
        tipo, _, subtipo = a.tipo.partition("/")
        if tipo in ("multipart", "message") or not subtipo:
            tipo, subtipo = "application", "octet-stream"
        msg.add_attachment(a.dados, maintype=tipo, subtype=subtipo, filename=a.nome)
    return msg


def destinatarios(msg: EmailMessage) -> list[str]:
    campos = [str(msg[k]) for k in ("To", "Cc", "Bcc") if msg[k]]
    return list(dict.fromkeys(e.lower() for _, e in email.utils.getaddresses(campos) if e))


def _resumo(msg: EmailMessage) -> list[dict]:
    return [{"nome": p.get_filename(), "tamanho_bytes": len(p.get_payload(decode=True) or b"")} for p in msg.iter_attachments()]


def _conferir_permitidos(conta: Conta, dests: list[str]) -> None:
    if not conta.destinatarios:
        return
    regras = [r.lower().lstrip("@") for r in conta.destinatarios]
    fora = [d for d in dests if d not in regras and d.split("@")[1] not in regras]
    if fora:
        raise ErroEnvio(f"Destinatário não permitido para esta conta: {', '.join(fora)}. "
                        f"Permitidos: {', '.join(conta.destinatarios)}. Só o dono pode mudar isso, no painel.")


def _guardar(conta: Conta, msg: EmailMessage, marca: bytes, nomes: tuple[str, ...], flags: tuple) -> str:
    """Grava a mensagem na pasta especial (Rascunhos/Enviados) e devolve o nome dela."""
    c = conectar_imap(conta)
    try:
        existentes = c.list_folders()
        pasta = next((n for f, _, n in existentes if marca.lower() in (x.lower() for x in f)), None)
        pasta = pasta or next((n for _, _, n in existentes if n.rsplit("/")[-1].rsplit(".")[-1].lower() in nomes), None)
        if pasta is None:
            raise ErroEnvio(f"Não achei a pasta {nomes[0]} nesta conta.")
        c.append(pasta, msg.as_bytes(policy=email.policy.SMTP), flags=flags)
        return pasta
    finally:
        try:
            c.logout()
        except Exception:
            pass


def salvar_rascunho(conta: Conta, msg: EmailMessage) -> dict:
    pasta = _guardar(conta, msg, b"\\Drafts", ("drafts", "rascunhos"), (imapclient.DRAFT, imapclient.SEEN))
    return {"situacao": "rascunho salvo, não enviado", "pasta": pasta, "de": conta.usuario,
            "destinatarios": destinatarios(msg), "assunto": str(msg["Subject"]), "anexos": _resumo(msg)}


def enviar(cad: Cadastro, conta: Conta, msg: EmailMessage) -> dict:
    dests = destinatarios(msg)
    _conferir_permitidos(conta, dests)
    try:
        s = conectar_smtp(conta)
    except ErroCadastro as e:
        raise ErroEnvio(str(e)) from e
    except smtplib.SMTPAuthenticationError as e:
        raise ErroEnvio("Não enviado: o servidor SMTP recusou o login. A senha de app precisa ter SMTP liberado.") from e
    except (OSError, smtplib.SMTPException) as e:
        raise ErroEnvio(f"Não enviado: falha ao conectar no SMTP: {e}") from e
    try:
        # reserva antes de enviar, para chamadas simultâneas não furarem o limite
        reserva = cad.reservar_envio(conta, dests, str(msg["Subject"]))
        if reserva is None:
            raise ErroEnvio(f"Não enviado: limite de {conta.limite_dia} emails em 24 horas atingido. O dono pode mudar no painel.")
        s.sock.settimeout(180)  # anexos grandes demoram
        try:
            recusados = s.send_message(msg, from_addr=conta.usuario, to_addrs=dests)
        except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError) as e:
            cad.cancelar_envio(reserva)
            raise ErroEnvio(f"Não enviado: o servidor recusou a mensagem: {e}") from e
        except (OSError, smtplib.SMTPException) as e:
            raise ErroEnvio(f"A conexão caiu durante o envio ({e}). O email PODE ter saído: confira antes de repetir.") from e
    finally:
        s.close()

    log.info("email enviado: conta=%s destinatarios=%d", conta.usuario, len(dests))
    r = {"situacao": "enviado", "de": conta.usuario, "destinatarios": [d for d in dests if d not in recusados],
         "assunto": str(msg["Subject"]), "anexos": _resumo(msg)}
    if recusados:
        r["recusados"] = sorted(recusados)
    if not conta.smtp_host.lower().endswith(("gmail.com", "office365.com", "outlook.com")):  # estes já guardam sozinhos
        try:
            r["copia_em"] = _guardar(conta, msg, b"\\Sent", ("sent", "enviados", "sent items", "sent messages"), (imapclient.SEEN,))
        except (ErroEnvio, OSError, imaplib.IMAP4.error) as e:
            r["aviso"] = f"O email foi enviado, mas a cópia em Enviados falhou: {e}. Não envie de novo."
    return r
