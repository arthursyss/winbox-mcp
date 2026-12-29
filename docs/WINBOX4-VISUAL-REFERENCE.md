# Referência visual WinBox 4.5 (medida antes de codar)

Capturas feitas com Computer Use (`kimi-cu`) no Windows, contra o `WinBox.exe` 4.5 real conectado ao CHR de laboratório (`192.168.23.129`, RouterOS 7.24.8). As capturas de referência do WinBox da MikroTik foram mantidas apenas localmente (excluídas por `.gitignore`, não redistribuídas no repositório); as comparações e capturas da nossa própria GUI estão em `docs/screenshots/`.

Nenhum bitmap, logo ou asset da MikroTik foi copiado para a aplicação. As capturas servem somente como referência de estudo/comparação; a GUI desenha seus próprios ícones geométricos e sprites pixel.

## Paleta medida (pixels reais das capturas PNG)

As capturas têm 1568x882 px (janela nativa 1920x1080, escala ~0,8167 sobre 1,0 px de screenshot).

| Elemento | Hex medido | Onde foi observado |
| --- | --- | --- |
| Fundo de painéis, sidebar, topbar e tabela | `#1d252d` | Maior ocorrência nas áreas de lista/sidebar |
| Workspace (fundo MDI), toolbar e header de colunas | `#293139` | Área central ao redor das janelas e barras de ferramentas |
| Barra de título da janela filha | `#193b55` | Barra superior do card (`Interfaces`, `Firewall`, `Resources`) |
| Acento / sublinhado da aba ativa | `#1192f0` | Sublinhado `Filter Rules`, `Interface` e bordas de foco |
| Badge verde (atualização/status) | `#0a8754` | Pill `RouterOS ... available` no topo direito |
| Texto primário | `#ffffff` / `#d7dee5` | Títulos e células principais (contraste suavizado na lista) |
| Texto secundário / desabilitado | `#8d9aa6` / `#6f7c88` | Labels laterais, botões `Enable/Disable/Remove` inativos |
| Bordas sutis | `#323d47` / `#343d45` | Contorno de janelas, inputs e divisores de 1 px |
| Seleção ativa de item de menu | `#293139` | Linha `Interfaces` selecionada na sidebar |
| Banner de erro de login | vermelho/coral (~`#d94754`) | Faixa `username or password wrong` na tela inicial |

Preset `Winbox 4 Dark` da nossa GUI usa exatamente esses hex para os principais papéis, com `success = #14b87a` para badges `running` mais legíveis.

## Tipografia

- Família do WinBox 4 no Windows: sans-serif de sistema com métricas de Segoe UI (interface Qt6 `Qt688QWindowIcon`).
- Tamanho aparente nas capturas reduzidas: 10,5–11 px (equivale a ~13 px em 1920x1080 nativo). Na nossa GUI, `font_size = 12.5` e `small_font_size = 11.0` em pixels de UI (Segoe UI carregada do Windows, com fallback para a fonte padrão do egui).
- Cabeçalhos de tabela: peso medium/semibold, texto sentinela e caret de ordenação (`^`) imediatamente após o rótulo (`^ Network`, `Name ^`).
- Preset `Pixel Art`: Press Start 2P (arquivo OFL embutido, licença em `crates/winbox-mcp/assets/fonts/OFL-PressStart2P.txt`), `font_size = 11`, `subpixel_binning = false` no `FontData` e `multisampling = 0` no viewport para minimizar suavização.

## Geometria, espaçamentos e bordas (coordenadas de screenshot 1568x882)

- **Topbar**: y=20..42 (altura ~22 px, arredondando para 27 px nativo), fundo `#1d252d`. À esquerda `Workspace: <own>` em dropdown escuro (~150 px de largura) e busca. À direita pill verde, ícones de undo/redo e `Safe Mode`.
- **Sidebar do WinBox 4**: largura ~120 px (`x=0..120`), cor `#1d252d`. Itens em passos de ~19 px, ícone de ~14 px à esquerda com gap de ~6 px até o texto, chevron `>` à direita nos grupos. Item ativo usa fundo `#293139`.
- **Menu filho (flyout) do WinBox 4**: abre por **clique** (um `hover` de 700 ms não abriu o submenu), posicionado ao lado da sidebar (`x≈118`), largura ~103–110 px, borda de 1 px e sombra projetada. Linhas de submenu com passo vertical ~18 px (ex.: IP abre `ARP`, `Addresses`, `Cloud`, ..., `Firewall`, ..., `Routes`, ...).
- **Janelas filhas (MDI)**: abrem flutuantes sobre o workspace (`Addresses` ~425x375 px; `Firewall` ~1134x378 px). Barra de título `#193b55` com ~25 px de altura, título à esquerda e ícones de ação (`abrir em nova janela`, refresh, fechar `x`) à direita. Cantos com raio ~2–3 px, contorno 1 px e sombra.
- **Sub-abas internas**: linha logo sob o título (`Filter Rules`, `NAT`, `Mangle`, `Raw`, `Service Ports`, `Connections`, `Address Lists`, `Layer7 Protocols`). Aba ativa com fundo levemente mais claro e **barra inferior azul `#1192f0` de ~2 px**.
- **Toolbar**: fundo `#293139`, altura ~22 px. Botões com texto e micro-ícone (`New`, `Enable`, `Disable`, `Remove`, `Comment`), estados desabilitados esmaecidos, à direita `Find`, `Filter`, dropdown `all` e botão de painel lateral.
- **Tabela**: header `#293139` (~22 px), linhas sobre `#1d252d` com alternância muito sutil (`~#21252e`), células compactas (~18 px de passo vertical nas capturas), primeira coluna de flags (`R`, `D`, `P`), colunas largas truncam com `...` (`Src. Ad...`, `FP Tx Packet (p/s)`).
- **Painel lateral direito (`Actions`)**: ~115 px de largura (na `Firewall` e `Interfaces`), separado por borda vertical de 1 px, título `Actions` em negrito com ícone e ações textuais abaixo (`Reset All Counters`, `Configuration`, `Detect Internet`).
- **Rodapé interno da janela**: altura ~20 px, caixa com contagem (`0`, `1`, `2`) à esquerda e indicador `▶ Live` ao lado. Na tela principal, rodapé global com identidade, board, CPU (`0 %`), memória (`800.9 MiB / 223.1 MiB / 1024.0 MiB`), uptime e relógio.
- **Formulário Resources**: labels alinhados à direita (~11 px, medium), caixas de valor com largura uniforme, altura ~18 px, fundo escuro de input, borda 1 px e raio pequeno; coluna de atalhos à direita (`Configuration`, `Hardware`, `CPU`, `IRQ`, `RPS`).

## Seleção, foco e rolagem

- Campos de login/filtro focados usam contorno azul `#1192f0` de 1 px (`Connect to` na tela inicial).
- Seleção de linha/item é escura e discreta (azul-petróleo/azul escuro), sem bordas grossas; barras de rolagem finas e escuras, visíveis dentro da região rolável.
- Flyouts de menu sobrepõem o conteúdo (não empurram o layout).

## O que adaptamos intencionalmente na nossa GUI (conforme o spec da Fase 6)

1. O WinBox 4 usa sidebar estreita + submenus *flyout* ao clicar. O pedido especificou **árvore lateral com grupos colapsáveis e busca de menu no topo** — nossa sidebar tem ~212 px, busca no topo e chevrons `v`/`>`, mantendo cores, alturas compactas e indicador lateral azul.
2. O WinBox 4 usa janelas MDI flutuantes. O pedido especificou **abas horizontais por seção aberta** — usamos abas horizontais no topo da área central e mantivemos a barra azul-petróleo `#193b55` com sub-abas e sublinhado `#1192f0` logo abaixo dela.
3. Botões primários do WinBox 4 são discretos; nossa GUI destaca `+ New` com preenchimento `#1192f0`, conforme pedido de "botões primários em destaque".
