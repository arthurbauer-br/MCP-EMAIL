# Conector MCP: Email (IMAP) → Claude

Servidor que dá ao Claude acesso a caixas de email. Um painel web cadastra as contas e gera ou revoga os tokens. Cada token dá acesso a uma única conta, com uma destas permissões:

| Permissão | O que o Claude faz |
|---|---|
| **Só ler** (padrão) | Busca e lê emails e anexos |
| **Ler e rascunhos** | Também salva emails em Rascunhos, para você revisar e enviar |
| **Ler e enviar** | Também envia na hora, por SMTP |

À parte, cada token pode ou não **marcar como spam** (desligado por padrão).

| Porta | O que é | Hostname | Cloudflare Access |
|---|---|---|---|
| 8000 | MCP e links de download e upload | `mcp.arfenergy.com.br` | **Não** (o Claude não passa pelo login; a proteção é o token) |
| 8001 | Painel | `painel-mcp.arfenergy.com.br` | **Sim, obrigatório** |

```
mcp-email/
├── mailcow-override.exemplo.yml ← bloco para o override do Mailcow (o Docker não lê este arquivo)
├── app/                 ← código e config.env
│   ├── server.py        ← MCP
│   ├── painel.py/.html  ← painel
│   ├── config.py        ← leitura do config.env
│   ├── limpeza.py       ← limpeza automática
│   ├── seguranca.py     ← antivírus, texto escondido e ordens à IA
│   ├── leitura.py       ← leitura isolada de PDF, imagem, DOCX e XLSX
│   ├── contas.py        ← cadastro de contas e tokens
│   ├── envio.py         ← rascunhos e envio
│   └── anexos.py, upload.html ← anexos e página de upload
├── tests/               ← testes: app/.venv/bin/python -m unittest discover tests
├── dados/               ← contas.db e chave.key
└── arquivos/            ← anexos salvos
```

## Instalação

O conector roda dentro da stack do Mailcow, numa pasta `mcp-email` ao lado do `docker-compose.yml` dele. Os comandos abaixo são rodados na pasta do Mailcow.

1. **Criar o Access antes do hostname do painel.** No Cloudflare Zero Trust, em Access → Applications, crie uma aplicação *Self-hosted* para `painel-mcp.arfenergy.com.br`, com uma política que permita só o seu email. Anote:
   - o **Application Audience (AUD) Tag** da aplicação;
   - o **team name**: a parte antes de `.cloudflareaccess.com`.
2. **Configurar:**
   ```bash
   git clone https://github.com/arthurbauer-br/MCP-EMAIL mcp-email
   echo '/mcp-email/' >> .git/info/exclude         # o git do Mailcow passa a ignorar a pasta
   cd mcp-email
   cp app/config.env.example app/config.env
   nano app/config.env                             # CF_ACCESS_TEAM e CF_ACCESS_AUD
   chmod 600 app/config.env
   sudo chown -R 1001:1001 app dados arquivos      # mesmo UID do "user:" no override
   cd ..
   ```
3. **Declarar o serviço:** copie o bloco de `mcp-email/mailcow-override.exemplo.yml` para o `docker-compose.override.yml` do Mailcow. Depois confira e suba só o conector:
   ```bash
   docker compose config -q && docker compose up -d --no-deps mcp-email
   docker compose logs -f mcp-email
   ```
4. **Túnel cloudflared**, dois *Public Hostnames*:
   - `mcp.arfenergy.com.br` → `http://mcp-email:8000`
   - `painel-mcp.arfenergy.com.br` → `http://mcp-email:8001`
5. **Usar:** abra o painel, adicione a conta e cole a URL gerada no Claude, como conector personalizado.

No Mailcow, use uma *App password* marcada com **IMAP** (e **SMTP**, se for liberar envio), nunca a senha principal.

## Atualizar da versão de conta única

Mantenha o `config.env` atual e acrescente `CF_ACCESS_TEAM` e `CF_ACCESS_AUD`. Na primeira subida, a conta e o token do arquivo são importados, e o conector que já está no Claude continua funcionando. Isso acontece uma vez só.

Depois de conferir a conta no painel, apague `IMAP_USER`, `IMAP_PASSWORD` e `ACCESS_TOKEN` do `config.env`. Links de download gerados pela versão antiga param de funcionar; basta pedir de novo ao Claude.

## Envio de emails

- A permissão é escolhida ao gerar o token e pode ser trocada depois, na lista de tokens. Se o Claude não mostrar as ferramentas novas, desconecte e conecte o conector.
- Em *Editar → Opções de envio* você define o nome do remetente, os **destinatários permitidos** (emails ou domínios) e o **limite em 24 horas** (padrão: 50). O servidor aplica essas travas ao envio; rascunhos não passam por elas.
- O email sai em texto simples, e uma cópia fica em Enviados.
- **Anexos**, até 18 MB por email (`MAX_ANEXOS_MB` no `config.env`):
  - de um email da caixa ("encaminhe a nota do fornecedor X ao contador");
  - já salvos em `arquivos/`;
  - criados pelo Claude, como CSV ou texto;
  - **da conversa:** coloque o arquivo no chat e peça para enviar. Exige liberar `mcp.arfenergy.com.br` nos domínios permitidos do Claude (Configurações → Capabilities, na web; precisa de plano pago; em planos Team ou Enterprise, quem libera é o administrador). Vale para conversas novas;
  - sem essa liberação, o Claude dá um link de upload, válido por 1 hora, para você soltar o arquivo.

  Os arquivos da conversa ou do link ficam em `enviar/` e são apagados depois de 7 dias.
- **Risco:** um email recebido pode conter instruções escondidas para o Claude enviar dados a alguém. Deixe o conector pedindo aprovação para `enviar_email` e, se puder, preencha os destinatários permitidos. Na dúvida, use rascunhos.

## Não lidos e spam

- **Resumo dos não lidos:** peça, por exemplo, "resuma meus emails não lidos". Ler pelo Claude não marca nada como lido.
- **Marcar como spam:** ligue *Marcar spam* no token, no painel. O Claude move os emails para a pasta de spam da conta, até 50 por vez, e deve fazer isso só quando você pedir. Para desfazer, mova de volta pelo webmail.
- Se a ferramenta não aparecer, desconecte e conecte o conector.

## Malware e prompt injection

**Malware**, em tudo que o Claude lê, salva ou anexa:
- programas, scripts, atalhos e imagens de disco são recusados sempre, também dentro de ZIP ou com o nome trocado;
- arquivos com macros ou ZIP com senha passam com um aviso;
- com o **antivírus do Mailcow** ligado, cada anexo é verificado pelo ClamAV. Se ele não responder, o anexo é recusado.

O antivírus já vem ligado no bloco de exemplo (`CLAMAV_HOST: clamd`) e exige `SKIP_CLAMD=n` no `mailcow.conf`. O antivírus recusa arquivos acima de 25 MB.

**Prompt injection:** o servidor entrega ao Claude o que você veria no email. Ele remove texto escondido (HTML, PDF, DOCX e caracteres invisíveis) e trechos que parecem ordens à IA, com um alerta no lugar.

**O que isso não garante:** nenhum filtro pega tudo. Uma ordem escrita de outro jeito, em outro idioma ou dentro de uma imagem pode passar, e um texto legítimo pode ser removido por engano (o original continua no email). Por isso, mantenha a aprovação manual de `enviar_email` e `marcar_spam` no Claude e dê a cada token só a permissão necessária.

PDF, imagem, DOCX e XLSX são lidos num processo à parte, com limite de memória e de tempo, sem acesso às variáveis de configuração.

## Limpeza automática

Roda ao iniciar e a cada 6 horas, dentro de `arquivos/`:

- **uploads para envio** (`enviar/`): apagados após 7 dias;
- **anexos salvos** (`AAAA-MM/`): apagados após `LIMPAR_ARQUIVOS_DIAS`, definido no `config.env`. Sem a variável, ou com `0`, ficam para sempre. O prazo conta do dia em que o arquivo foi salvo no servidor e nunca é menor que a validade dos links (`LINK_DAYS`).

Os emails não são tocados: enquanto o email existir na caixa, o Claude pode salvar o anexo de novo.

## Segurança

- Quem tiver a URL com o token usa aquela conta, com as permissões do token. Se vazar, revogue no painel: o efeito é imediato e derruba também os links de download.
- As senhas IMAP ficam cifradas em `dados/contas.db`. A chave fica ao lado, em `dados/chave.key`, então **quem copiar a pasta `dados/` inteira consegue abrir as senhas**. Para separar, gere uma chave e defina `MASTER_KEY` no `config.env` antes de cadastrar contas:
  `app/.venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
- Dos tokens só o hash é guardado. A URL aparece uma única vez.
- O painel recusa qualquer requisição sem a assinatura do Cloudflare Access. Para testar na sua máquina, sem túnel, use `PAINEL_SEM_VERIFICACAO=true`; nunca no servidor.
- Backup: `dados/` (e `MASTER_KEY`, se usar).

## Problemas comuns

- **O Claude não conecta:** veja Security → Events no Cloudflare. Bot Fight Mode ou WAF podem bloquear a Anthropic; crie uma exceção para o hostname do MCP.
- **"Sem permissão de escrita em /dados":** rode o `chown` do passo 2.
- **Alterou o código ou o `config.env`:** `docker compose restart mcp-email`, na pasta do Mailcow. As dependências são reinstaladas sozinhas se o `requirements.txt` mudar.
- **Alterou o override do Mailcow:** `docker compose up -d --no-deps mcp-email`. Só o `restart` não aplica a mudança.
- **As chamadas travam por 60 segundos:** confira no override o `gw_priority: 1` e o `host.docker.internal` com o endereço IPv4, como no arquivo de exemplo.

## Atualizar

Na pasta do Mailcow: `git -C mcp-email pull && docker compose restart mcp-email`. Se o `mailcow-override.exemplo.yml` mudou, copie a mudança para o override.
