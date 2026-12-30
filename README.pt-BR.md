# WinboxMCP

**Servidor MCP WinBox M2 + GUI nativa de desktop em um único binário — escrito do zero em Rust (MIT).**

[English README](README.md) · [Licença MIT](LICENSE)

![Demonstração da GUI WinboxMCP, dados do roteador, login e tema Pixel Art](docs/assets/demo.gif)

O WinboxMCP fala o protocolo **WinBox M2** da MikroTik em TCP **8291** (handshake EC-SRP5 Curve25519, registros AES-128-CBC + HMAC-SHA1, serialização M2 TLV, download gzip de arquivos e parser em runtime dos schemas `.jg` para nomes de campos), descobre vizinhos por **MNDP** (UDP **5678**) e executa comandos de diagnóstico por **SSH** — sem precisar do WinBox da MikroTik e sem redistribuir código, logos ou bitmaps da MikroTik.

O mesmo núcleo `RouterManager` atende duas interfaces:
- um **servidor MCP stdio** para agentes de IA (Kimi Code, Antigravity / `agy`, Claude Code, Codex, Cursor ou qualquer cliente MCP stdio);
- uma **GUI nativa** (`egui`/`eframe`) inspirada no visual dark do WinBox 4, com tela de login, descoberta MNDP, temas ao vivo e modo Pixel Art.

**Um binário baixável por sistema. Sem Rust, Node, Python, runtime, DLL redistribuível ou instalador.**

---

## 1. Baixar e verificar integridade (Releases)

Baixe a última versão em **<https://github.com/arthursyss/winbox-mcp/releases/latest>**.

| Arquivo | Plataforma | Linkagem / runtime |
| --- | --- | --- |
| `winbox-mcp.exe` | Windows x86_64 | CRT estático (`+crt-static`); importa apenas DLLs do próprio Windows |
| `winbox-mcp` | Linux x86_64 | `x86_64-unknown-linux-musl` — ELF 100% estático (sem `PT_INTERP` e sem `DT_NEEDED`) |
| `SHA256SUMS.txt` | Integridade | Hash SHA-256 dos dois binários |

### Windows x64

Baixe `winbox-mcp.exe` e `SHA256SUMS.txt` para a mesma pasta (ex.: `C:\Tools\winbox-mcp\`) e confira no PowerShell:

```powershell
cd C:\Tools\winbox-mcp
(Get-FileHash .\winbox-mcp.exe -Algorithm SHA256).Hash.ToLower()
Get-Content .\SHA256SUMS.txt   # compare o hash da linha de winbox-mcp.exe
```

### Linux x64

```bash
mkdir -p ~/.local/winbox-mcp && cd ~/.local/winbox-mcp
curl -fLO https://github.com/arthursyss/winbox-mcp/releases/latest/download/winbox-mcp
curl -fLO https://github.com/arthursyss/winbox-mcp/releases/latest/download/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
chmod +x winbox-mcp
./winbox-mcp --version
```

> **Observação importante sobre musl estático no Linux:** o binário musl roda MCP stdio e todas as ferramentas de CLI em qualquer distro x86_64 sem libc dinâmica nem bibliotecas compartilhadas. Um binário musl 100% estático, porém, em geral **não consegue fazer `dlopen` das bibliotecas X11/OpenGL da máquina**; por isso, para usar a GUI em um desktop Linux, recomenda-se compilar localmente com glibc (`cargo build --release --bin winbox-mcp`) ou testar `--gui` na sessão gráfica. Em ambiente sem display (`headless`), o caminho automático de GUI nunca quebra a execução: cria o config de exemplo, explica no terminal e sai com código 0. No Windows, o duplo clique abre a GUI completa normalmente.

---

## 2. Duplo clique vs. MCP stdio (nunca abre janela em modo stdio)

| Como o programa foi chamado | Modo escolhido | Comportamento de janela/console |
| --- | --- | --- |
| Duplo clique no Explorer (ou `--gui`) | GUI nativa | No Windows o console privado é ocultado de imediato se pertencer só a este processo (`GetConsoleProcessList <= 1`); um terminal compartilhado com o usuário nunca é escondido. Na primeira execução oferece registrar nos agents. |
| `--stdio` **ou** stdin sendo pipe/socket | Servidor MCP stdio | JSON-RPC 2.0 delimitado por `\n` no stdout; logs apenas no stderr; o loop gráfico nunca inicia. Console privado ocultado. |
| `--help` ou `--version` | CLI | Imprime e sai **sem criar arquivo algum**. |
| `--detect-agents`, `--setup`, `--install` | Plug-and-play CLI | Detecta/registra e encerra (nunca abre a GUI). |

Compatibilidade: configs antigas de agent que chamam `winbox-mcp` **sem** `--stdio` continuam funcionando, pois hosts MCP conectam stdin via pipe — o binário detecta o pipe e entra em stdio. Mesmo assim, o registro gerado por nós sempre grava `--stdio` explicitamente.

---

## 3. Plug-and-play na primeira execução

Na primeira execução (GUI, stdio, `--setup` ou `--install`), se `~/.winbox-mcp/config.toml` ainda não existir, o WinboxMCP cria a pasta e grava um profile de exemplo editável (`[profiles.example]`, host `192.168.88.1`, `password = "CHANGE_ME"`). Config existente **nunca** é sobrescrito por essa etapa.

### Agents detectados

| Agent | Arquivo alterado | Formato / chave |
| --- | --- | --- |
| **Kimi Code** | `~/.kimi-code/mcp.json` (ou `$KIMI_CODE_HOME/mcp.json`) | JSON `mcpServers.winbox` |
| **Antigravity (`agy`)** | `~/.gemini/config/mcp_config.json` | JSON `mcpServers.winbox` |
| **Claude Code** | `~/.claude.json` | JSON `mcpServers.winbox` |
| **Codex** | `~/.codex/config.toml` | TOML `[mcp_servers.winbox]` |
| **Cursor** | `~/.cursor/mcp.json` | JSON `mcpServers.winbox` |

A detecção procura as pastas/arquivos padrão na home e binários do agent no `PATH`.

### Segurança ao mexer na config do agent

1. **Backup antes de alterar**: se o arquivo existir, uma cópia exata é salva em `<arquivo>.winbox-mcp.bak-<timestamp>` (sufixo `-1`, `-2` se houver mais de um backup no mesmo segundo). Arquivo recém-criado informa `new config file (nothing to back up)`.
2. **Merge cirúrgico**: outros servidores MCP (ex.: `rea`, `node_repl`) e campos alheios são preservados. No Codex usamos `toml_edit`, que **preserva comentários e formatação**.
3. **Entrada registrada**: chave `winbox`, com `command` (caminho absoluto do binário atual, barras `/`), `args = ["--stdio", "--config", "<caminho do config.toml>"]` e `env.WINBOX_MCP_CONFIG`.
4. Escrita atômica por arquivo temporário + rename (com fallback), mantendo permissões no Unix. Se o JSON/TOML original estiver corrompido, retorna erro — o backup fica salvo e nada é sobrescrito às cegas.

### Por CLI ou pela GUI

```bash
# Só consulta o que foi detectado (JSON, somente leitura, não cria nada):
./winbox-mcp --detect-agents

# Setup interativo: pergunta s/n (ou y/N) por agent detectado (EOF/Enter pula, nunca trava):
./winbox-mcp --setup

# Não interativo: registra em TODOS os agents detectados:
./winbox-mcp --setup --yes

# Apenas agentes específicos (aceita aliases kimi, agy / antigravity, claude, codex, cursor):
./winbox-mcp --install kimi-code,agy,cursor
```

Na **GUI**, na primeira execução abre-se a janela **MCP agent plug-and-play** com os agents detectados (já registrados vêm desmarcados por padrão):

![Diálogo de registro plug-and-play dos agents na primeira execução](docs/screenshots/gui-first-run-agent-offer.png)

Evidências completas de aceite (incluindo o escopo e as limitações dos ambientes usados): [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md). Ao clicar em **Register selected (with backup)**, a interface mostra o arquivo alterado e o caminho do backup. Dá para abrir esse modal de novo a qualquer momento no botão **Agents** da barra superior. Reinicie o agent depois do registro para ele reler a lista de servidores.

---

## 4. Instalação manual em cada agent

Use `--stdio` para garantir que nunca abrirá janela. Substitua `<EXE>` pelo caminho completo do binário. Pode omitir `"--config"` para usar `~/.winbox-mcp/config.toml` (ou usar `WINBOX_MCP_CONFIG` em `env`).

### Kimi Code — `~/.kimi-code/mcp.json` (usuário) ou `.kimi-code/mcp.json` (projeto)

```json
{
  "mcpServers": {
    "winbox": {
      "command": "C:/Tools/winbox-mcp/winbox-mcp.exe",
      "args": ["--stdio"]
    }
  }
}
```

No Linux, `"command": "/home/voce/.local/winbox-mcp/winbox-mcp"`.

### Antigravity (`agy`) — `~/.gemini/config/mcp_config.json`

Mesmo formato JSON do Kimi (`{"mcpServers": {"winbox": {"command": "...", "args": ["--stdio"]}}}`), ou execute `winbox-mcp --install agy` (alias `antigravity`). Reinicie/recarregue o Antigravity após alterar o arquivo.

### Claude Code

```bash
claude mcp add-json winbox '{"command":"/caminho/winbox-mcp","args":["--stdio"]}' -s user
```

Ou edite `~/.claude.json` (`mcpServers`) com o mesmo objeto JSON do Kimi.

### Codex — `~/.codex/config.toml`

```toml
[mcp_servers.winbox]
command = "C:/Tools/winbox-mcp/winbox-mcp.exe"
args = ["--stdio"]

[mcp_servers.winbox.env]
WINBOX_MCP_CONFIG = "C:/Users/voce/.winbox-mcp/config.toml"
```

Ou: `codex mcp add winbox -- <caminho-do-binario> --stdio`.

### Cursor — `~/.cursor/mcp.json`

Mesmo formato JSON do Kimi (`{"mcpServers": {"winbox": {"command": "...", "args": ["--stdio"]}}}`). Reinicie/recarregue os servidores MCP do Cursor.

No cliente, as tools aparecem como `mcp__winbox__<nome_da_tool>`.

---

## 5. Profiles de roteador (`~/.winbox-mcp/config.toml`)

Edite o `[profiles.example]` criado na primeira vez, ou crie vários profiles:

```toml
default_profile = "core-casa"

[profiles.core-casa]
host = "192.168.88.1"
port = 8291               # opcional (padrão WinBox M2 = 8291)
username = "admin"
password = "troque-aqui"  # ou password_env = "ROUTER_PASSWORD" (recomendado)
timeout_secs = 12
ssh_port = 22             # usado por router_run_command e tabelas GUI via SSH
ssh_host = "192.168.88.1" # opcional (padrão = host)
ssh_username = "admin"    # opcional (padrão = username)
mndp_bind_ip = "192.168.88.1"     # opcional: IP local para probe MNDP L2
mndp_broadcast = "192.168.88.255"
allow_shell = true        # coloque false para proibir router_run_command
allow_dangerous_commands = false
```

- Ordem de senha: `password` → variável de `password_env` → variável `WINBOX_PASSWORD`.
- `router_list_profiles` **nunca** devolve senha — apenas o booleano `password_configured` e metadados.
- Todas as tools de roteador aceitam `"profile": "<nome>"` opcional para escolher o roteador por chamada.

---

## 6. As 30 tools MCP

### Profiles & descoberta (2)

| Tool | Função | Argumentos extras principais |
| --- | --- | --- |
| `router_list_profiles` | Lista profiles sem segredos e caminho/erro do config | nenhum |
| `router_list_neighbors` | Vizinhos via M2/MNDP | `discover_l2` (probe ativo UDP 5678, ~4s) |

### Consultas de domínio M2 (11)

| Tool | Função | Argumentos extras principais |
| --- | --- | --- |
| `router_get_interfaces` | Interfaces via M2 `CMD_GETALL` com labels do `.jg` | `limit`, `contains` |
| `router_get_routes` | Tabela de rotas | `limit`, `contains` |
| `router_get_firewall_rules` | Regras filter IPv4 | `chain`, `limit`, `contains` |
| `router_get_pppoe_active` | Sessões PPP/PPPoE ativas | `limit`, `contains` |
| `router_get_dhcp_leases` | Leases do DHCP server | `limit`, `contains` |
| `router_get_arp` | Tabela ARP | `limit`, `contains` |
| `router_get_users` | Usuários do RouterOS (sem expor senhas) | `limit`, `contains` |
| `router_get_files` | Arquivos gravados no roteador | `limit`, `contains` |
| `router_get_packages` | Pacotes RouterOS instalados | `limit`, `contains` |
| `router_get_system_info` | Resumo de recursos, identity, clock e RouterBOARD | nenhum |
| `router_get_interface_traffic` | Contadores ao vivo de Tx/Rx bps e pps de uma interface | `interface` |

### CRUD genérico de mapas M2 & singletons (6)

| Tool | Função | Argumentos extras principais |
| --- | --- | --- |
| `router_query_map` | Consulta qualquer mapa M2 do RouterOS por `handler_title` ou `path` | `path` ou `handler_title`, `limit`, `contains` |
| `router_add_item` | Cria item de configuração via M2 `CMD_ADDOBJ` | `fields` (obrigatório), `path` ou `handler_title` (ex.: `"Bridge"`) |
| `router_update_item` | Atualiza itens via M2 `CMD_SETOBJ` | `item_ids` e `fields` (obrigatórios), `path` ou `handler_title` |
| `router_remove_item` | Remove itens via M2 `CMD_REMOVEOBJ` — **recusa sem confirmação explícita** | `item_ids` e `confirm: true` (obrigatórios), `path` ou `handler_title` |
| `router_get_singleton` | Lê um objeto singleton do RouterOS (ex.: Identity, DNS, NTP, Clock) | `path` ou `handler_title` |
| `router_set_singleton` | Atualiza um objeto singleton via M2 `CMD_SETOBJ` | `fields` (obrigatório), `path` ou `handler_title` |

### Diagnósticos M2 puros com fallback SSH (6)

| Tool | Função | Argumentos extras principais |
| --- | --- | --- |
| `router_ping` | Teste ICMP ping (M2 puro com fallback SSH) | `target` (obrigatório), `count`, `src_address`, `interface`, `size` |
| `router_traceroute` | Diagnóstico traceroute (M2 puro com fallback SSH) | `target` (obrigatório), `count`, `src_address` |
| `router_torch` | Captura de tráfego em tempo real Torch (M2 puro com fallback SSH) | `interface` (obrigatório), `duration_secs` |
| `router_cpu_profile` | Profiler de CPU por subsistema (M2 puro com fallback SSH) | `duration` |
| `router_ip_scan` | Varredura ARP/IP na sub-rede (M2 puro com fallback SSH) | `interface` (obrigatório), `address_range` |
| `router_wol` | Pacote mágico Wake-on-LAN (M2 puro com fallback SSH) | `mac` (obrigatório), `interface` |

### Operação, exportação & CLI (5)

| Tool | Função | Argumentos extras principais |
| --- | --- | --- |
| `router_export_config` | Exporta configuração `.rsc` do RouterOS via `/export` | `compact`, `show_sensitive` |
| `router_create_backup` | Gera arquivo `.backup` no roteador | `name`, `dont_encrypt` |
| `router_reset_counters` | Zera contadores de um mapa/item M2 (ex.: interface ou firewall) | `path` ou `handler_title`, `item_ids` |
| `router_doit` | Executa verbo/ação M2 (`CMD_DOIT`) em um caminho | `path` ou `handler_title`, `fields` |
| `router_run_command` | CLI RouterOS protegido por SSH exec (`stdout`/`stderr`/`exit_status` estruturados) | `command` (obrigatório), `timeout_secs` |

### Code Mode — scripts Rhai em sandbox (2)

O modo MCP padrão é **`--mcp-mode hybrid`** (**32 tools**: as 30 tools clássicas + as 2 tools de Code Mode abaixo). **O Code Mode está sempre disponível em qualquer modo** (`--mcp-mode full` também inclui todas as 32 tools; `--code-mode` / `--mcp-mode code` roda em modo compacto com **apenas as 2 tools de Code Mode**, ~90% menos tokens de schema). Erros recuperáveis (exceto `config`, `authentication`, `permission`, `invalid_params` e bloqueio `mode_restricted`) incluem `code_mode_recovery` orientando o agente a descobrir schemas `.jg` e métodos `wb.*` com `router_search_api` e se recuperar via `router_execute_code`.

| Tool | Função | Argumentos extras principais |
| --- | --- | --- |
| `router_search_api` | Busca no catálogo tipado `wb.*` (Rhai) e nos schemas `.jg.gz` ao vivo do RouterOS (funciona mesmo offline) | `query`, `category`, `profile`, `include_router_schemas` |
| `router_execute_code` | Executa script **Rhai** sandboxed em Rust puro contra o roteador (`wb.interfaces()`, `wb.routes()`, `wb.ping(...)`, `wb.get_singleton(...)`, etc.) em um único turno, com limites de ops/chamadas/timeout | `code` (obrigatório), `profile`, `allow_writes` (padrão `false`), `dry_run` (padrão `false`), `safe_mode`, `timeout_secs` |

O Code Mode roda em sandbox Rust puro (sem acesso a arquivos, SO, processos ou rede do host; `eval` desabilitado). Mutações são bloqueadas salvo `allow_writes: true` ou `dry_run: true` (simula e devolve as alterações planejadas sem tocar na RB). No plug-and-play você também pode usar `winbox-mcp --install agy --code-mode`, o checkbox no modal **Agents**, ou o botão de 1 clique direto no painel **Agent Chat** (que também oferece **Reiniciar agy server**).

Toda tool de lista aceita `profile`, `limit` (padrão 50, máximo 1000) e `contains` (filtro de substring case-insensitive). Retornos vêm em `structuredContent` + texto JSON. Erros vêm com `isError: true` e objeto estruturado `{kind, message, hint}`.

**Segurança por padrão:** as tools de leitura M2 são somente leitura (`CMD_GETALL` / `CMD_GETOBJ`); as tools de CRUD, escrita de singleton, backup, reset de contadores e `router_doit` modificam/agem no roteador de forma explícita (`router_remove_item` nunca toca o roteador sem `confirm` literal `true`); `router_run_command` bloqueia `reset-configuration`, `reboot`, `shutdown`, `halt` e `system package uninstall` a menos que `allow_dangerous_commands = true`; `allow_shell = false` desliga o shell no perfil.

---

## 7. GUI nativa (Fase 6 + tela de login)

![Terminal persistente, Live Log e Chat integrado](docs/screenshots/gui-kimi-cli-chat.jpg)

- **Tela de login:** emblema geométrico próprio, `Connect to` (aceita `host:porta`), `Login`, `Password` mascarado, `remember password`, `Workspace`, `Connect` e `open in new`. Abas `Saved` (profiles do config + logins salvos) e `Neighbors` (MNDP real). Clique preenche o form; duplo clique conecta. Erro de senha mostra faixa coral sem expor segredo. `remember password`/`with password` salvam opcionalmente em `~/.winbox-mcp/gui-saved-logins.toml` (arquivo local separado, com senha em texto aberto quando marcado).
- **Sessões:** abas na barra superior com ponto verde/vermelho/âmbar, `+` abre a tela de login para nova sessão sem fechar as atuais, badge verde com versão do RouterOS.
- **Menus, layout em abas de tela fixa e paridade WinBox 4:** árvore lateral colapsável com busca (`Interface`, `Bridge`, `IP`, `IPv6`, `PPP`, `Routing`, `System`, `Queues`, `Tools`, `Terminal`, `Log`, `Neighbors`); layout em abas de tela fixa (cada seção abre em área de trabalho em abas, com sub-abas como `Filter Rules`, `NAT`, `Traffic`); carregamento multi-`.jg.gz` em runtime para rótulos e enums; colunas proporcionais, linhas alternadas, hover, seleção, ordenação ao clicar no cabeçalho, filtro textual e popover **Columns**; badges `running`/`disabled`; painel `Actions`; atalhos (`F5` atualizar, `Delete` remover selecionados, `Esc` fechar diálogo/limpar seleção); e barra de status ao vivo com telemetria e sparklines duplos de CPU/RAM.
- **Telas, singletons editáveis e operações (paridade WinBox 4):**
  - **Singletons editáveis:** `System → Identity`, `System → Clock`, `IP → DNS Settings`, `System → Note`, `System → Watchdog`, `System → NTP Client`, `IP / Bridge Settings`, `IP → Cloud`, `Tools → Email`, `Tools → MAC Server`, `Tools → RoMON`, `System → License` e `System → Check For Updates`.
  - **Tráfego ao vivo & ferramentas em streaming:** gráfico ao vivo `Interfaces → Traffic` com séries duplas Tx/Rx em bps e pps; `Tools` em M2 puro com streaming (`Ping`, `Traceroute`, `Torch`, `IP Scan`, `Profile`, `Wake on LAN`); e aba fixa `Tools → Code Mode` para rodar scripts Rhai com snippets prontos, toggles `Dry-run` / `Allow writes`, saída em abas (JSON/Logs/Mutations) e busca da API `wb.*`.
  - **Arquivos, exportação, ações & segurança de sessão:** `Files` com Backup/Restore/Download; `System → Export Config` (`.rsc`) e `Password`; `Reset Counters`, `DHCP Make Static`, `Renew` e `Release`; além dos controles `Undo` / `Redo` / `Safe Mode`.
- **Uma única camada de lógica:** a GUI chama o mesmo `RouterManager` das tools MCP (`query_domain`, `run_command_tool`, `with_client`) num runtime Tokio em background. Credenciais digitadas no login viram profiles **em memória** (`register_runtime_profile`), sem gravar em `config.toml`.
- **CRUD real nas tabelas (escrita WinBox M2, mesmo core do MCP)**: nas telas com mapa M2 — `Interfaces`, `Bridge`, `IP → Addresses`, `IP → Firewall` (sub-abas `Filter Rules` e `NAT`), `IP → Routes` e `IP → DHCP Leases` — a toolbar funciona como no WinBox 4: `+ New` abre formulário montado a partir do schema `.jg` (`schema_fields_for_map`) com botões `Cancel`, `Apply` (aplica e mantém aberto; fica cinza até você editar algo; label do campo alterado fica azul) e `OK`; **duplo clique** na linha (ou `Properties` no painel Actions / menu de botão direito) abre `Properties` preenchido; clique simples seleciona (azul, rodapé `[x] n selected`), **Ctrl+clique** seleciona várias; botão direito abre menu contextual (`Properties`, `Comment`, `Enable`, `Disable`, `Remove`, `Table settings`); `Enable` e `Disable` habilitam juntos com seleção; `Comment` altera vários de uma vez; `Remove` abre `Confirmation needed` (`Do you want to delete ...?` com opção `Do not ask again`) antes de chamar `remove_map_items`. Sucesso e erro do roteador aparecem em toast no canto inferior direito e dentro do diálogo (erro não fecha a janela), e a tabela recarrega sozinha após gravar. Telas KV/somente leitura (`Resources`, `Clock`, `Log`, `Connections`, outras sub-abas) mantêm `New` desabilitado com tooltip explicando. Limites honestos do form por schema: enums (`chain`, `action`) têm presets comuns, e referências numéricas (como o `interface` por ID interno em IP Addresses) são campos de texto. O fluxo completo de CRUD em Bridge (criar, editar comment, desabilitar, habilitar, remover e conferir 0 sobras) foi testado ao vivo no RouterOS 7.24.
- **Chat integrado com IA (painel lateral `Chat`)**: suporta provedores CLI com login local (**`Kimi CLI`** como padrão e **`Antigravity CLI (agy)`**) **sem precisar de API key**:
  - **`Kimi CLI (login do PC)`**: usa o Kimi Code CLI instalado na sua máquina (`node .../@moonshot-ai/kimi-code/dist/main.mjs -p --stdin --output-format stream-json`, docs oficiais: [instalação](https://www.kimi.com/code/docs/en/kimi-code-cli/guides/getting-started.html) e [flags do comando kimi](https://www.kimi.com/code/docs/en/kimi-code-cli/reference/kimi-command.html)), reaproveitando o login OAuth de `~/.kimi-code` e os servidores do `mcp.json`, com sessão dedicada (`-S <session_id>` capturado de `session.resume_hint`) e seletor de modelos de `~/.kimi-code/config.toml` (`-m`).
  - **`Antigravity CLI (agy)`**: executa `agy -p --output-format stream-json`, reaproveita seu login local do Antigravity e os servidores MCP de `~/.gemini/config/mcp_config.json`, carrega em cache a lista de modelos via `agy models` no seletor e mantém memória multi-turno via `--conversation`.
  - **Cancelar** aborta o processo filho na hora (`kill_on_drop`), e `Limpar` reinicia a sessão da conversa. No dropdown continuam disponíveis os loops HTTP nativos em Rust com todas as 30 tools do MCP via `tools::dispatch`: **Kimi (Moonshot API)**, **OpenAI**, **OpenRouter**, **Ollama local (sem chave)** e **Anthropic Claude** (URL/modelo salvos em `~/.winbox-mcp/chat-settings.toml`, chave só em memória). Abra pelo botão **Chat** ou por `winbox-mcp --chat --chat-prompt "Quais interfaces estao ativas?"`.
- **Terminal persistente com streaming + Live Log contínuo**: substitui o modelo antigo que abria uma conexão SSH nova por comando e esperava terminar. A aba `New Terminal` reutiliza **uma única conexão SSH persistente** e abre canais **`exec` concorrentes sem PTY** por comando: `/ping` continua fluindo na tela e você pode digitar/enviar outros comandos sem travar. **Ctrl+C** interrompe somente os processos abertos (aborta os canais `exec`) **sem derrubar a conexão SSH** — o próximo comando responde na mesma sessão. Sem PTY evitamos a sondagem de cursor ANSI interativa do RouterOS e a saída vem limpa, sem escapes. Tem histórico com setas Up/Down, Reconectar, Limpar tela e toggle de Auto-scroll. O item **Log** da lateral (ou `Live Log ao vivo` dentro do Terminal) abre um stream contínuo **`/log print follow`** (verificado no RouterOS 7.24: devolve histórico inicial e entrega entradas novas em tempo real), com filtro local e botões `Parar live`/`Iniciar live` que fecham/reabrem o canal de follow. Flags úteis: `winbox-mcp --profile lab_chr --open-screen terminal --term-cmd "/ping 192.168.23.2"` e `--open-screen logs`.
- **Segurança de escrita e shell:** `New`/`Properties`/`Enable`/`Disable`/`Remove` gravam via `add_map_item`/`update_map_items`/`remove_map_items` do mesmo `RouterManager` (uma camada de lógica, GUI e MCP). O Terminal persistente e o Live Log usam sessões SSH do `TermSessionManager` (respeitam `allow_shell = false`), e as tools MCP mantêm seus bloqueios de segurança.

### Temas e Pixel Art

Ficam em `~/.winbox-mcp/themes/*.toml` (copiados uma vez, nunca sobrescritos em upgrade; presets versionados na pasta `themes/`):

1. **Winbox 4 Dark** (padrão) — paleta medida do WinBox 4.5 (`#1d252d`, `#293139`, `#193b55`, `#1192f0`).
2. **Winbox 4 Light**.
3. **High Contrast**.
4. **Pixel Art** — fonte Press Start 2P embutida (licença SIL OFL), `subpixel_binning` desligado, MSAA `0`, `radius = 0`, bordas retas de 1px e sprites pixel art 8x8, com contraste forte.

A troca no dropdown é **instantânea e sem reconectar**, e editar o `.toml` ativo no disco aplica **hot-reload em ~1,5s**. Para criar o seu, copie um `.toml`, mude o `name` e edite só as `[colors]`/tamanhos desejados.

---

## 8. Release automatizada (GitHub Actions)

Arquivo: [`.github/workflows/release.yml`](.github/workflows/release.yml).

- **Gatilhos:** tag `v*` publica uma Release no GitHub; `workflow_dispatch` só gera artefatos para download (sem criar release).
- **Linux:** testes unitários → build `x86_64-unknown-linux-musl` (`+crt-static`) → `verify_artifacts.py` confirma ausência de `PT_INTERP` e `DT_NEEDED` → smoke MCP com HOME limpo e PATH mínimo → **teste em container `debian:12-slim` sem rede** (`--network none`), provando ausência de `rustc`/`node`/`python` na imagem, `ldd` estático, handshake MCP, criação do config de exemplo e execução headless de `./winbox-mcp` saindo com código 0.
- **Windows:** testes → `winbox-mcp.exe` com CRT estático → verificação da tabela de imports PE (sem `msvcr*`, `vcruntime*`, `msvcp*`, Python ou Node) → smoke MCP com `PATH` do filho reduzido a `System32` e `USERPROFILE`/`HOME` vazios.
- **Publicação:** baixa os dois artefatos, gera `SHA256SUMS.txt`, monta notas com snippets por agent e anexa **binários crus** (`winbox-mcp.exe`, `winbox-mcp`) e checksums — sem zip obrigatório e sem instalador.

Para publicar depois de autenticar o `gh` como `arthursyss`:

```powershell
.\scripts\publish.ps1 -Repo arthursyss/winbox-mcp -Tag v0.1.0 -Watch
```

O script se recusa a publicar se a conta ativa do `gh` for diferente do dono do repositório (evita subir por engano na conta errada).

---

## 9. Compilar e testar do código-fonte

Rust **1.85+** estável (desenvolvido e testado com Rust 1.101 MSVC no Windows 10 Pro). O `ring` precisa de compilador C do alvo (Build Tools MSVC no Windows; `musl-tools` no Debian/Ubuntu para musl).

```bash
# Binário único nativo (MCP stdio + GUI)
cargo build --release --bin winbox-mcp

# Suíte de testes
cargo test --workspace

# Linux musl estático compilando num host Linux:
sudo apt-get install -y musl-tools
rustup target add x86_64-unknown-linux-musl
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target x86_64-unknown-linux-musl --bin winbox-mcp

# Verificações locais de estática e smoke MCP:
python scripts/verify_artifacts.py verify-linux target/x86_64-unknown-linux-musl/release/winbox-mcp
python scripts/verify_artifacts.py verify-windows target/release/winbox-mcp.exe
python scripts/smoke_mcp.py target/release/winbox-mcp --no-stdio-flag
```

Estrutura:
- `crates/winbox-protocol` — crate de protocolo limpo (`#![forbid(unsafe_code)]`): EC-SRP5, AES/HMAC, framing, TLV M2, parser `.jg`, MNDP.
- `crates/winbox-mcp` — `RouterManager`, servidor MCP stdio, 30 tools, SSH, temas TOML, GUI `egui` e registro `plugplay`.
- `scripts/` — verificador estático de ELF/PE, cliente de smoke MCP e helper de publicação com trava de conta.
- `docs/` — [`PROTOCOL.md`](docs/PROTOCOL.md), vetores de teste JSON, notas visuais medidas e capturas/GIF da nossa GUI.

## Fluxo em equipe: `main` protegida e releases automatizadas

- **CI obrigatório em todo PR para `main` e push na `main`**: `.github/workflows/ci.yml` roda `cargo test --workspace` e compila o binário release estático tanto no Windows (MSVC static CRT) quanto no Linux (`x86_64-unknown-linux-musl`), além de checar linkagem e rodar smoke test MCP com HOME limpo (30 tools).
- **Proteção da `main`** (vale para todos, inclusive admins via `enforce_admins`): só faz merge quando os dois checks passam (`CI - Linux static musl + tests` e `CI - Windows CRT-static + tests`) e a branch está atualizada (`strict: true` — use o botão *Update branch* do GitHub quando outro PR entrar antes). **Zero aprovação humana obrigatória**, então cada colaborador mergeia seu próprio PR assim que o CI fica verde. Force-push e apagar a `main` ficam bloqueados.
- **Permissão de colaborador em repo pessoal:** o GitHub limita colaborador de conta pessoal ao papel `write` (a API responde `422 Cannot assign ... permission of admin` para `admin`). Com `write`, o colaborador envia branches, abre e mergeia PRs e cria tags/Releases — mas não altera Settings, proteção de branch ou secrets (para dar papel Admin/Owner precisa transferir o repositório para uma Organization gratuita do GitHub).
- **Bump automático de versão + PR de release (funciona com `main` protegida)**:
  1. `python scripts/prepare_release.py patch` (ou `minor` / `major`) — confere que a tag ainda não existe no origin, cria a branch `release/vX.Y.Z` a partir da `origin/main` atualizada, atualiza `Cargo.toml` e `Cargo.lock`, roda os testes, sobe a branch, abre o PR e ativa o **auto-merge (squash)**. Use `--dry-run` para só ver o plano.
  2. Assim que o CI ficar verde, o PR de release mergeia sozinho na `main`. Então rode localmente `python scripts/prepare_release.py --tag-only` — ele dá pull `--ff-only` na `main`, cria a tag anotada `vX.Y.Z` e faz push com suas credenciais (disparando o `release.yml` normalmente, sem bloqueio de token de bot).
  - Alternativa manual quando a versão já está na `main`: `git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`.

---

## Licença, atribuições e clean-room

Licença MIT — veja [`LICENSE`](LICENSE).

A fonte Press Start 2P pertence aos seus autores e é embutida sob licença SIL OFL 1.1 (`crates/winbox-mcp/assets/fonts/OFL-PressStart2P.txt`). Não redistribuímos binários, arquivos `.jg`, logos, ícones nem capturas da UI da MikroTik nos pacotes do aplicativo/release (schemas `.jg` são baixados em runtime do seu próprio roteador quando necessário para rotular campos). RouterOS, MikroTik e WinBox são marcas de SIA "Mikrotīkls". Projeto independente de interoperabilidade clean-room, sem vínculo com a MikroTik.
