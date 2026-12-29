# WinboxMCP {{TAG}}

Binário único por plataforma, sem runtime, sem Rust, sem Node e sem instalador.
Single static/runtime-free binary per platform — no Rust, Node, runtime or installer required.

## Assets

| Arquivo / File | Plataforma | Uso |
| --- | --- | --- |
| `winbox-mcp.exe` | Windows x64 (CRT estático) | Duplo clique abre a GUI; `--stdio` (ou stdin pipe) roda o servidor MCP sem janela |
| `winbox-mcp` | Linux x86_64 (`x86_64-unknown-linux-musl`, totalmente estático, sem `PT_INTERP`) | MCP stdio e CLI/ferramentas em qualquer distro x86_64 sem dependências |
| `SHA256SUMS.txt` | Checksums SHA-256 de ambos os binários | Verificação de integridade |

> GUI no Linux: o alvo musl estático concentra o zero-dependency no modo MCP stdio e CLI. Sessões gráficas Linux com OpenGL/X11 devem preferir compilar localmente para glibc ou testar a inicialização da GUI no ambiente de desktop. No Windows o binário único inclui a GUI completa (`egui`/`eframe`).

## Instalação rápida (Linux x64)

```bash
curl -fLO https://github.com/arthursyss/winbox-mcp/releases/download/{{TAG}}/winbox-mcp
curl -fLO https://github.com/arthursyss/winbox-mcp/releases/download/{{TAG}}/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
chmod +x winbox-mcp
./winbox-mcp --version
./winbox-mcp --setup            # detecta agentes e oferece registro (faz backup)
./winbox-mcp --detect-agents    # JSON dos agentes detectados
```

## Instalação rápida (Windows x64)

Baixe `winbox-mcp.exe` e `SHA256SUMS.txt` para a mesma pasta (ex.: `C:\Tools\winbox-mcp\`) e execute no PowerShell:

```powershell
Get-FileHash .\winbox-mcp.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

Duplo clique em `winbox-mcp.exe`: cria `~/.winbox-mcp/config.toml` com o profile `example` na primeira vez e abre a GUI (tela de login estilo WinBox 4) oferecendo registrar o servidor nos agents detectados, com backup automático. Via linha de comando: `./winbox-mcp.exe --setup`, `--detect-agents` ou `--install kimi-code,claude-code,codex,cursor`.

## Snippets MCP (o binário usa `--stdio` e nunca abre janela em modo stdio)

Substitua `<CAMINHO_BINARIO>` pelo caminho completo do executável baixado.

- **Kimi Code** (`~/.kimi-code/mcp.json`) e **Cursor** (`~/.cursor/mcp.json`):
  ```json
  { "mcpServers": { "winbox": { "command": "<CAMINHO_BINARIO>", "args": ["--stdio"] } } }
  ```
- **Claude Code** (`~/.claude.json` ou `claude mcp add-json winbox ... -s user`):
  ```json
  { "mcpServers": { "winbox": { "command": "<CAMINHO_BINARIO>", "args": ["--stdio"] } } }
  ```
- **Codex** (`~/.codex/config.toml`):
  ```toml
  [mcp_servers.winbox]
  command = "<CAMINHO_BINARIO>"
  args = ["--stdio"]
  ```

README completo (EN e PT-BR): https://github.com/arthursyss/winbox-mcp#readme

## SHA-256

```text
{{CHECKSUMS}}
```
