# SP-24 — Painel Cyber-Telemetry Desktop: Controle 1-Clique do Modo 4G Físico (`Cabo OFF + Wi-Fi S24+`), Telemetria em Tempo Real e Launcher Elevado

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP24` |
| Versão | 1.0 |
| Fase | 7 — Comutação Física Automática 4G (`ALT-005`) |
| Agentes | `cyber-telemetry-ui-specialist`, `sec-chaos-stress-auditor` |
| Skill | `win32-4g-hotspot-isolation` |
| Depende de | `SP-23` (Gate 2 100% validado) |
| Bloqueia | `SP-25` |
| Requisitos | `R-4G-01` a `R-4G-08` |

---

## 1. Objetivo

Expor na interface Cyber-Telemetry (`apps/desktop`) e no script de inicialização (`Iniciar-Painel.bat`) uma experiência visual cristalina, de 1 clique e à prova de erro humano para a comutação física 4G:
1. Permitir ligar o 4G diretamente pelo botão rápido no topo do painel ou automaticamente ao clicar em **`🚀 Iniciar Ciclo 4G Agora`**, desligando o cabo Ethernet e conectando especificamente ao Wi-Fi salvo (`S24+ de Brenda` / `s24 plus`).
2. Exibir telemetria física em tempo real: estado do cabo `Ethernet` (`DESLIGADO ✓` vs `ATIVO`), rede Wi-Fi conectada (`S24+ de Brenda` + `%` de sinal), quantidade de redes Wi-Fi residenciais com auto-connect bloqueado (`brisa-4745389`, etc.) e botão imediato **`🔌 Desligar 4G & Religar Cabo Ethernet`**.
3. Permitir selecionar/confirmar o perfil Wi-Fi salvo em um seletor alimentado pelos perfis reais do Windows (com `"s24 plus"` / `"S24+ de Brenda"` pré-configurado por padrão) e ajustar as preferências no Modal de Configurações.
4. Atualizar `Iniciar-Painel.bat` para solicitar elevação de Administrador (UAC) uma única vez na abertura do painel, garantindo que o corte e a restauração do cabo `Ethernet` ocorram de forma instantânea e silenciosa, e recompilar `apps/desktop/dist` + `target/release/painel.exe`.

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `apps/desktop/src/lib/api.ts` | Contratos TypeScript `Net4GSwitchStatusDto`, campos `preferred4gWifiProfile`, `autoSwitchNetworkOn4g`, `restoreEthernetOnStop4g` em `LauncherSettingsDto`, `net4g` em `FullLauncherStateDto` e funções `getNet4GStatus`, `enableNet4GMode`, `disableNet4GMode` |
| `apps/desktop/src/components/Cycle4GDrawer.tsx` | Seção **Isolamento Físico Automático (Cabo OFF -> Wi-Fi S24+)** com botão 1-clique Ligar/Desligar 4G, pílulas de status físico do Cabo Ethernet e Wi-Fi `S24+`, seletor de perfil salvo do Windows, checkboxes de automação e orientação contextual de Modo Avião para Samsung S24+ |
| `apps/desktop/src/components/TopologyCanvas.tsx` | Indicador rápido no topo das linhas mostrando quando o Isolamento Físico 4G (`Cabo OFF • S24+`) está ativo |
| `apps/desktop/src/routes/index.tsx` | Handlers `handleEnableNet4G`, `handleDisableNet4G`, sincronização de estado `net4g` e campos de Wi-Fi 4G nas Configurações Globais |
| `Iniciar-Painel.bat` | Auto-elevação UAC limpa na abertura do painel (para controle instantâneo da placa `Ethernet` sem múltiplos prompts) |

---

## 3. Passo a Passo de Implementação

### Passo 1 — Cliente HTTP e Tipagem Estrita (`apps/desktop/src/lib/api.ts`)
1. Declarar `Net4GSwitchStatusDto` espelhando 1:1 o JSON `camelCase` de `services/launcher/src/net4g_switch.rs`.
2. Adicionar `enableNet4GMode(preferredWifiProfile?: string)` (`POST /api/net4g/enable`), `disableNet4GMode()` (`POST /api/net4g/disable`) e `getNet4GStatus()` (`GET /api/net4g/status`).
3. Estender `saveLauncherSettings` para enviar `preferred4gWifiProfile`, `autoSwitchNetworkOn4g` e `restoreEthernetOnStop4g`.

### Passo 2 — Painel de Comutação Física em `Cycle4GDrawer.tsx` e `TopologyCanvas.tsx`
1. No `Cycle4GDrawer`:
   - Exibir barra de **Comutação Física de Rede 4G** tanto no estágio `idle` quanto durante o ciclo ativo:
     - Badge 1: **Cabo Ethernet** (`🔌 CORTADO ✓` verde quando todas as placas físicas estão `Disabled`; `⚠ CABO LIGADO` âmbar quando em modo normal ou vermelho se religado durante ciclo).
     - Badge 2: **Wi-Fi Hotspot** (`📶 S24+ de Brenda (XX%) ✓` verde quando associado ao alvo; `⏳ Aguardando sinal S24+...` âmbar quando o celular está em Modo Avião ou hotspot desligado).
     - Badge 3: **Trava Anti-Wi-Fi Casa** (`🛡 X Wi-Fi(s) auto-connect bloqueados` quando ativo).
   - Seletor do perfil Wi-Fi 4G salvo no PC (mostrando `resolvedTargetProfile`, ex.: `S24+ de Brenda`, e permitindo escolher entre `savedWifiProfiles` caso o usuário troque de aparelho no futuro).
   - Botão direto:
     - Se `net4g.active === false`: **`📡 Ligar 4G no PC Agora (Cortar Cabo + Conectar S24+)`**
     - Se `net4g.active === true` (ou `recoveryPending === true`): **`🔌 Desligar 4G & Religar Cabo Ethernet`** (desabilitado se houver navegador aberto, exibindo dica de fechar a janela antes).
   - No estágio de Modo Avião (`awaiting_airplane_rotation`), incluir lembrete específico para hotspot Wi-Fi Samsung S24+: ao desligar o Modo Avião após os 15s, garantir que o **Roteador Wi-Fi** do S24+ esteja ligado para reconexão automática imediata.

### Passo 3 — Elevação Única em `Iniciar-Painel.bat` e Compilação de Produção
1. Atualizar `Iniciar-Painel.bat` com verificação `net session >nul 2>&1`: caso não esteja elevado, relançar-se via PowerShell `Start-Process -FilePath '%~f0' -Verb RunAs` preservando o diretório de trabalho `%~dp0`.
2. Executar `pnpm --filter desktop build` gerando os estáticos atualizados em `apps/desktop/dist`.
3. Executar `cargo build --release -p launcher --bin painel` atualizando `target/release/painel.exe`.

---

## 4. Plano de Testes (Build Estrito, Segurança de UI, Estresse de Estado e Caos de Desconexão)

1. **Validação Estática TypeScript (`strict: true`) e Bundle Vite:**
   - `pnpm --filter desktop build` com zero erros de tipo e zero imports órfãos.
2. **Teste de Segurança de UI:**
   - Garantir que o botão `Desligar 4G & Religar Cabo` fique travado quando `hasActiveSessions === true` (impedindo troca de IP com janela Chrome aberta) e que nenhum dado de rede seja renderizado via `dangerouslySetInnerHTML` (proteção XSS contra nomes de SSID arbitrários).
3. **Teste de Caos / Recuperação na UI:**
   - Quando `net4g.recoveryPending === true` (ex.: painel reaberto após queda de energia com o cabo ainda desligado), exibir destaque imediato permitindo restaurar o cabo Ethernet com 1 clique mesmo com `cycle.stage === "idle"`.

---

## 5. Critério de Aceitação (Gate 3)

- [x] `pnpm --filter desktop build` compila 100% limpo gerando `apps/desktop/dist`
- [x] `cargo build --release -p launcher --bin painel` gera `target/release/painel.exe` atualizado sem erros
- [x] `cargo clippy -p launcher --tests -- -D warnings` permanece com zero warnings

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP24` v1.0*
