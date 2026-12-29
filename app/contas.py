"""
Cadastro de contas de email e tokens de acesso (SQLite em DADOS_DIR).

- As senhas IMAP ficam cifradas (Fernet) com a chave de DADOS_DIR/chave.key, criada na 1ª vez,
  ou com a variável MASTER_KEY.
- Dos tokens guardamos só o SHA-256: o valor completo aparece uma única vez, na criação.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import ssl
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from imapclient import IMAPClient, SocketTimeout

_ESQUEMA = """
CREATE TABLE IF NOT EXISTS contas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    usuario TEXT NOT NULL,
    senha BLOB NOT NULL,
    host TEXT NOT NULL,
    porta INTEGER NOT NULL,
    seguranca TEXT NOT NULL CHECK (seguranca IN ('ssl','starttls','nenhuma')),
    verificar_tls INTEGER NOT NULL,
    pastas TEXT NOT NULL DEFAULT '',
    dir_arquivos TEXT NOT NULL,
    ativa INTEGER NOT NULL DEFAULT 1,
    criada_em INTEGER NOT NULL,
    nome_remetente TEXT NOT NULL DEFAULT '',
    smtp_host TEXT NOT NULL DEFAULT '',
    smtp_porta INTEGER NOT NULL DEFAULT 465,
    smtp_seguranca TEXT NOT NULL DEFAULT 'ssl',
    destinatarios TEXT NOT NULL DEFAULT '',
    limite_dia INTEGER NOT NULL DEFAULT 50,
    UNIQUE (usuario, host, porta)
);
CREATE TABLE IF NOT EXISTS tokens (
    id TEXT PRIMARY KEY,
    conta_id INTEGER NOT NULL REFERENCES contas(id) ON DELETE CASCADE,
    rotulo TEXT NOT NULL,
    hash TEXT NOT NULL UNIQUE,
    final TEXT NOT NULL,
    criado_em INTEGER NOT NULL,
    ultimo_uso INTEGER,
    revogado_em INTEGER,
    permissao TEXT NOT NULL DEFAULT 'leitura',
    spam INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS envios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conta_id INTEGER NOT NULL REFERENCES contas(id) ON DELETE CASCADE,
    token_id TEXT NOT NULL,
    quando INTEGER NOT NULL,
    destinatarios TEXT NOT NULL,
    assunto TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS envios_conta ON envios (conta_id, quando);
CREATE TABLE IF NOT EXISTS meta (chave TEXT PRIMARY KEY, valor TEXT NOT NULL);
"""


# Colunas acrescentadas depois da 1ª versão do banco
_COLUNAS_NOVAS = {
    "contas": {
        "nome_remetente": "TEXT NOT NULL DEFAULT ''", "smtp_host": "TEXT NOT NULL DEFAULT ''",
        "smtp_porta": "INTEGER NOT NULL DEFAULT 465", "smtp_seguranca": "TEXT NOT NULL DEFAULT 'ssl'",
        "destinatarios": "TEXT NOT NULL DEFAULT ''", "limite_dia": "INTEGER NOT NULL DEFAULT 50",
    },
    "tokens": {"permissao": "TEXT NOT NULL DEFAULT 'leitura'", "spam": "INTEGER NOT NULL DEFAULT 0"},
}
PERMISSOES = ("leitura", "rascunho", "envio")  # cada uma inclui as anteriores


class ErroCadastro(Exception):
    """Erro com mensagem pronta para mostrar no painel."""


@dataclass(frozen=True)
class Conta:
    id: int
    nome: str
    usuario: str
    senha: str
    host: str
    porta: int
    seguranca: str
    verificar_tls: bool
    pastas: tuple[str, ...]
    dir_arquivos: str
    token_id: str = ""
    permissao: str = "leitura"
    spam: bool = False  # pode mover emails para a pasta de spam; independe de 'permissao'
    nome_remetente: str = ""
    smtp_host: str = ""
    smtp_porta: int = 465
    smtp_seguranca: str = "ssl"
    destinatarios: tuple[str, ...] = ()
    limite_dia: int = 50

    def pode(self, permissao: str) -> bool:
        if permissao == "spam":
            return self.spam
        return PERMISSOES.index(self.permissao) >= PERMISSOES.index(permissao)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def separar_lista(texto: str) -> tuple[str, ...]:
    return tuple(p.strip() for p in texto.split(",") if p.strip())


def conectar_imap(conta: Conta, timeout: int = 60) -> IMAPClient:
    """Conecta e faz login. Quem chama é responsável pelo logout().

    A conexão desiste em 10 s: o Claude só espera 60 s, e assim o erro chega até ele.
    """
    ctx = ssl.create_default_context()
    if not conta.verificar_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    usa_ssl = conta.seguranca == "ssl"
    c = IMAPClient(conta.host, port=conta.porta, ssl=usa_ssl, ssl_context=ctx if usa_ssl else None,
                   timeout=SocketTimeout(connect=min(10, timeout), read=timeout))
    try:
        if conta.seguranca == "starttls":
            c.starttls(ctx)
        c.login(conta.usuario, conta.senha)
    except BaseException:
        try:
            c.shutdown()
        except Exception:
            pass
        raise
    return c


def achar_pasta(c: IMAPClient, marca: bytes, nomes: tuple[str, ...]) -> str | None:
    """Pasta especial da conta (Rascunhos, Enviados, Spam): pela marca do servidor ou, na falta dela, pelo nome."""
    existentes = c.list_folders()
    pasta = next((n for f, _, n in existentes if marca.lower() in (x.lower() for x in f)), None)
    return pasta or next((n for _, _, n in existentes if n.rsplit("/")[-1].rsplit(".")[-1].lower() in nomes), None)


class Cadastro:
    def __init__(self, dados_dir: Path, master_key: str | None = None):
        try:
            dados_dir.mkdir(parents=True, exist_ok=True)
            self.db = dados_dir / "contas.db"
            with self._con() as con:
                con.execute("PRAGMA journal_mode=WAL")
                con.executescript(_ESQUEMA)
                for tabela, colunas in _COLUNAS_NOVAS.items():
                    atuais = {c["name"] for c in con.execute(f"PRAGMA table_info({tabela})")}
                    for nome, tipo in colunas.items():
                        if nome not in atuais:
                            con.execute(f"ALTER TABLE {tabela} ADD COLUMN {nome} {tipo}")
                tem_contas = con.execute("SELECT 1 FROM contas LIMIT 1").fetchone() is not None
            os.chmod(self.db, 0o600)
            chave = master_key.encode() if master_key else self._chave_em_arquivo(dados_dir / "chave.key", tem_contas)
        except (PermissionError, sqlite3.OperationalError) as e:
            raise SystemExit(
                f"Sem permissão de escrita em {dados_dir} ({e}). "
                "No servidor, rode: sudo chown -R 1001:1001 dados (o mesmo usuário do 'user:' no override do Mailcow)"
            ) from e
        try:
            self._fernet = Fernet(chave)
        except ValueError as e:
            raise SystemExit("Chave de criptografia inválida (MASTER_KEY ou dados/chave.key).") from e
        self._segredo_links = hmac.new(base64.urlsafe_b64decode(chave), b"links-de-download", hashlib.sha256).digest()

    @staticmethod
    def _chave_em_arquivo(arq: Path, tem_contas: bool) -> bytes:
        if arq.is_file():
            return arq.read_bytes().strip()
        if tem_contas:
            raise SystemExit(f"{arq} sumiu, mas há contas cifradas com ela. Restaure o arquivo do backup.")
        chave = Fernet.generate_key()
        with os.fdopen(os.open(arq, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(chave)
        return chave

    @contextmanager
    def _con(self):
        con = sqlite3.connect(self.db, timeout=10)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        try:
            with con:  # commit ou rollback
                yield con
        finally:
            con.close()

    def _para_conta(self, r: sqlite3.Row, token_id: str = "", permissao: str = "leitura", spam: bool = False) -> Conta:
        try:
            senha = self._fernet.decrypt(r["senha"]).decode()
        except InvalidToken as e:
            raise ErroCadastro("A senha desta conta não pôde ser decifrada (a chave mudou). Digite-a de novo no painel.") from e
        return Conta(
            id=r["id"], nome=r["nome"], usuario=r["usuario"], senha=senha, host=r["host"], porta=r["porta"],
            seguranca=r["seguranca"], verificar_tls=bool(r["verificar_tls"]), pastas=separar_lista(r["pastas"]),
            dir_arquivos=r["dir_arquivos"], token_id=token_id,
            permissao=permissao, spam=spam, nome_remetente=r["nome_remetente"], smtp_host=r["smtp_host"], smtp_porta=r["smtp_porta"],
            smtp_seguranca=r["smtp_seguranca"], destinatarios=separar_lista(r["destinatarios"]), limite_dia=r["limite_dia"],
        )

    # ----------------------------------------------------------------- acesso do Claude

    def autenticar(self, token: str) -> Conta | None:
        """Conta ligada ao token, ou None se ele não existe, foi revogado ou a conta está pausada."""
        with self._con() as con:
            r = con.execute(
                "SELECT c.*, t.id AS token_id, t.ultimo_uso, t.permissao, t.spam FROM tokens t JOIN contas c ON c.id = t.conta_id "
                "WHERE t.hash = ? AND t.revogado_em IS NULL AND c.ativa = 1",
                (_hash(token),),
            ).fetchone()
            if r is None:
                return None
            agora = int(time.time())
            if agora - (r["ultimo_uso"] or 0) >= 60:
                con.execute("UPDATE tokens SET ultimo_uso = ? WHERE id = ?", (agora, r["token_id"]))
        return self._para_conta(r, r["token_id"], r["permissao"], bool(r["spam"]))

    def conta_do_token_ativo(self, token_id: str) -> Conta | None:
        with self._con() as con:
            r = con.execute(
                "SELECT c.*, t.permissao, t.spam FROM tokens t JOIN contas c ON c.id = t.conta_id "
                "WHERE t.id = ? AND t.revogado_em IS NULL AND c.ativa = 1",
                (token_id,),
            ).fetchone()
        return self._para_conta(r, token_id, r["permissao"], bool(r["spam"])) if r else None

    def assinar_link(self, token_id: str, rel: str, exp: int) -> str:
        return hmac.new(self._segredo_links, f"{token_id}|{exp}|{rel}".encode(), hashlib.sha256).hexdigest()[:32]

    def reservar_envio(self, conta: Conta, destinatarios: list[str], assunto: str) -> int | None:
        """Registra o envio se ainda couber no limite de 24 h. Devolve o id, ou None se estourou."""
        agora = int(time.time())
        with self._con() as con:
            # contagem e inclusão num só comando: atômico entre chamadas simultâneas
            cur = con.execute(
                "INSERT INTO envios (conta_id, token_id, quando, destinatarios, assunto) SELECT ?,?,?,?,? "
                "WHERE (SELECT COUNT(*) FROM envios WHERE conta_id = ? AND quando > ?) < ?",
                (conta.id, conta.token_id, agora, ", ".join(destinatarios), assunto[:200],
                 conta.id, agora - 86400, conta.limite_dia),
            )
            return cur.lastrowid if cur.rowcount == 1 else None

    def cancelar_envio(self, envio_id: int) -> None:
        with self._con() as con:
            con.execute("DELETE FROM envios WHERE id = ?", (envio_id,))

    # ----------------------------------------------------------------- painel

    def listar(self) -> list[dict]:
        with self._con() as con:
            contas = con.execute("SELECT * FROM contas ORDER BY nome COLLATE NOCASE, id").fetchall()
            tokens = con.execute("SELECT * FROM tokens ORDER BY revogado_em IS NOT NULL, criado_em DESC").fetchall()
            hoje = dict(con.execute("SELECT conta_id, COUNT(*) FROM envios WHERE quando > ? GROUP BY conta_id",
                                    (int(time.time()) - 86400,)).fetchall())
        return [
            {
                "id": c["id"], "nome": c["nome"], "usuario": c["usuario"], "host": c["host"], "porta": c["porta"],
                "seguranca": c["seguranca"], "verificar_tls": bool(c["verificar_tls"]), "pastas": c["pastas"],
                "ativa": bool(c["ativa"]), "criada_em": c["criada_em"], "enviados_24h": hoje.get(c["id"], 0),
                **{k: c[k] for k in ("nome_remetente", "smtp_host", "smtp_porta", "smtp_seguranca", "destinatarios", "limite_dia")},
                "tokens": [
                    {k: t[k] for k in ("id", "rotulo", "final", "criado_em", "ultimo_uso", "revogado_em", "permissao", "spam")}
                    for t in tokens if t["conta_id"] == c["id"]
                ],
            }
            for c in contas
        ]

    def obter(self, conta_id: int) -> Conta:
        with self._con() as con:
            r = con.execute("SELECT * FROM contas WHERE id = ?", (conta_id,)).fetchone()
        if r is None:
            raise ErroCadastro("Conta não encontrada.")
        return self._para_conta(r)

    def _campos(self, c: Conta) -> dict:
        return {
            "nome": c.nome, "usuario": c.usuario, "senha": self._fernet.encrypt(c.senha.encode()), "host": c.host,
            "porta": c.porta, "seguranca": c.seguranca, "verificar_tls": c.verificar_tls, "pastas": ",".join(c.pastas),
            "nome_remetente": c.nome_remetente, "smtp_host": c.smtp_host, "smtp_porta": c.smtp_porta,
            "smtp_seguranca": c.smtp_seguranca, "destinatarios": ",".join(c.destinatarios), "limite_dia": c.limite_dia,
        }

    def _novo_token(self, con: sqlite3.Connection, conta_id: int, rotulo: str, permissao: str, token: str | None = None,
                    spam: bool = False) -> str:
        token = token or secrets.token_hex(32)
        con.execute(
            "INSERT INTO tokens (id, conta_id, rotulo, hash, final, criado_em, permissao, spam) VALUES (?,?,?,?,?,?,?,?)",
            (secrets.token_hex(6), conta_id, rotulo or "Claude", _hash(token), token[-4:], int(time.time()), permissao, spam),
        )
        return token

    def criar(self, conta: Conta, rotulo: str = "Claude", token: str | None = None, na_raiz: bool = False,
              permissao: str = "leitura", spam: bool = False) -> tuple[int, str]:
        """Cria a conta já com um token. Devolve (id da conta, token em texto puro)."""
        with self._con() as con:
            pasta = "" if na_raiz else re.sub(r"[^a-z0-9._@+-]+", "_", conta.usuario.lower()).strip("._") or "conta"
            if con.execute("SELECT 1 FROM contas WHERE dir_arquivos = ?", (pasta,)).fetchone():
                pasta = f"{pasta or 'conta'}-{secrets.token_hex(3)}"
            try:
                campos = {**self._campos(conta), "dir_arquivos": pasta, "criada_em": int(time.time())}
                cur = con.execute(
                    f"INSERT INTO contas ({', '.join(campos)}) VALUES ({', '.join('?' * len(campos))})", tuple(campos.values())
                )
            except sqlite3.IntegrityError as e:
                raise ErroCadastro("Esta conta já está cadastrada neste servidor.") from e
            return cur.lastrowid, self._novo_token(con, cur.lastrowid, rotulo, permissao, token, spam)

    def alterar(self, conta: Conta) -> None:
        with self._con() as con:
            try:
                campos = self._campos(conta)
                con.execute(f"UPDATE contas SET {', '.join(k + '=?' for k in campos)} WHERE id=?", (*campos.values(), conta.id))
            except sqlite3.IntegrityError as e:
                raise ErroCadastro("Já existe outra conta com este usuário e servidor.") from e

    def _uma(self, sql: str, args: tuple, erro: str) -> None:
        with self._con() as con:
            if con.execute(sql, args).rowcount == 0:
                raise ErroCadastro(erro)

    def definir_ativa(self, conta_id: int, ativa: bool) -> None:
        self._uma("UPDATE contas SET ativa=? WHERE id=?", (ativa, conta_id), "Conta não encontrada.")

    def excluir(self, conta_id: int) -> None:
        self._uma("DELETE FROM contas WHERE id=?", (conta_id,), "Conta não encontrada.")

    def gerar_token(self, conta_id: int, rotulo: str, permissao: str = "leitura", spam: bool = False) -> str:
        with self._con() as con:
            if con.execute("SELECT 1 FROM contas WHERE id=?", (conta_id,)).fetchone() is None:
                raise ErroCadastro("Conta não encontrada.")
            return self._novo_token(con, conta_id, rotulo, permissao, spam=spam)

    def tem_token_de_envio(self, conta_id: int) -> bool:
        with self._con() as con:
            return con.execute("SELECT 1 FROM tokens WHERE conta_id=? AND permissao='envio' AND revogado_em IS NULL",
                               (conta_id,)).fetchone() is not None

    def conta_do_token(self, token_id: str) -> Conta:
        with self._con() as con:
            r = con.execute("SELECT conta_id FROM tokens WHERE id=?", (token_id,)).fetchone()
        if r is None:
            raise ErroCadastro("Token não encontrado.")
        return self.obter(r["conta_id"])

    def definir_permissao(self, token_id: str, permissao: str) -> None:
        self._uma("UPDATE tokens SET permissao=? WHERE id=? AND revogado_em IS NULL", (permissao, token_id),
                  "Token não encontrado ou já revogado.")

    def definir_spam(self, token_id: str, spam: bool) -> None:
        self._uma("UPDATE tokens SET spam=? WHERE id=? AND revogado_em IS NULL", (spam, token_id),
                  "Token não encontrado ou já revogado.")

    def revogar_token(self, token_id: str) -> None:
        self._uma("UPDATE tokens SET revogado_em=? WHERE id=? AND revogado_em IS NULL",
                  (int(time.time()), token_id), "Token não encontrado ou já revogado.")

    def excluir_token(self, token_id: str) -> None:
        self._uma("DELETE FROM tokens WHERE id=? AND revogado_em IS NOT NULL", (token_id,),
                  "Só é possível apagar um token já revogado.")

    # ----------------------------------------------------------------- migração da versão de conta única

    def importar_uma_vez(self, conta: Conta, token: str) -> bool:
        """Traz a conta e o token do config.env antigo. Roda só uma vez: se você revogar o token
        ou excluir a conta depois, um reinício não os traz de volta."""
        with self._con() as con:
            if con.execute("SELECT 1 FROM meta WHERE chave='importado'").fetchone():
                return False
        self.criar(conta, "importado do config.env", token, na_raiz=True)
        with self._con() as con:
            con.execute("INSERT INTO meta VALUES ('importado', ?)", (str(int(time.time())),))
        return True
