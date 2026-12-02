# ALT-005 — Comutação Física Automática e Fail-Closed para 4G: Desligamento do Cabo Ethernet + Conexão Exclusiva ao Wi-Fi Salvo `S24+` (`s24 plus`)

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-ALT-005` |
| Versão | 1.0 |
| Data | 11/11/2026 |
| Tipo | Plano Geral de Engenharia, Isolamento Físico 4G e Governança de Sub-planos |
| Depende de | `ARQUITETURA-ANTIDETECT-YOUTUBE.md`, `ALT-002`, `ALT-003`, `ALT-004` (`SP-00` a `SP-21`) |
| Cria | [`SP-22`](subplanos/SP-22-WIN32-NETSH-ETHERNET-WIFI-S24PLUS-ENGINE.md), [`SP-23`](subplanos/SP-23-ORQUESTRADOR-4G-ROLLBACK-ATOMICO-E-API.md), [`SP-24`](subplanos/SP-24-PAINEL-DESKTOP-CONTROLE-FISICO-4G-S24PLUS.md), [`SP-25`](subplanos/SP-25-INTEGRACAO-E2E-STRESS-SEGURANCA-CAOS-ALT005.md) |
| Skill Ativada | [`.agents/skills/win32-4g-hotspot-isolation/SKILL.md`](../.agents/skills/win32-4g-hotspot-isolation/SKILL.md) (`agy-customizations`) |
| Status | Vigente |

---

## 1. Orquestração: Seleção do Orquestrador, Agentes Especialistas e Skills

O **Orquestrador Principal (`antidetect-orchestrator`)** instanciou 4 agentes especialistas dedicados e a skill de domínio `win32-4g-hotspot-isolation` para projetar, implementar e auditar com precisão cirúrgica a comutação física automática de rede ao ligar o 4G na ferramenta:

| Agente / Papel | Identificador | Escopo de Atuação | Sub-planos |
|---|---|---|---|
| **Orquestrador Principal** | `antidetect-orchestrator` | Arquitetura geral `ALT-005`, encadeamento estrito de gates fail-closed (`SP-22 -> SP-23 -> SP-24 -> SP-25`) e rastreabilidade normativa | `SP-22` a `SP-25` |
| **Especialista em Rede Windows `netsh` / WLAN / UAC** | `win32-netsh-wlan-specialist` | Decodificação OEM CP850/UTF-8 pt-BR e en-US, identificação cirúrgica de placas Ethernet físicas (`Ethernet`, preservando `vEthernet (WSL)`), resolução determinística `"s24 plus"` <-> `"S24+ de Brenda"`, neutralização de `connectionmode=auto` em redes Wi-Fi concorrentes, `TokenElevation` e elevação controlada via `ShellExecuteExW("runas")` sem injeção de shell | `SP-22`, `SP-25` |
| **Especialista em Máquina de Estados 4G & Rollback Atômico** | `cycle4g-isolation-specialist` | Orquestração transacional `Net4GSwitchController`, snapshot atômico em disco (`net4g_state.json`), integração automática com `start_4g_cycle` / `stop_4g_cycle` / `probe_4g_cycle`, guarda contra SSID intruso e cabo Ethernet religado antes de abrir o Chrome, reconexão pós-Modo Avião e endpoints HTTP `/api/net4g/*` | `SP-23`, `SP-25` |
| **Especialista em UI Cyber-Telemetry Desktop** | `cyber-telemetry-ui-specialist` | Controles 1-clique `📡 Ligar 4G (Cortar Cabo + Wi-Fi S24+)` / `🔌 Desligar 4G & Religar Cabo`, seletor de perfis Wi-Fi salvos no Windows, telemetria física em tempo real (`Ethernet`, `SSID`, `Auto-Connect Bloqueado`) e elevação limpa em `Iniciar-Painel.bat` | `SP-24`, `SP-25` |
| **Auditor de Segurança, Estresse e Engenharia de Caos** | `sec-chaos-stress-auditor` | Auditoria independente contra command injection, race conditions, bypass UAC, vazamento para Wi-Fi residencial durante Modo Avião, corrupção de estado em crash e conformidade de SLO | `SP-22` a `SP-25` |

### Skills Selecionadas
1. **`win32-4g-hotspot-isolation`** (`.agents/skills/win32-4g-hotspot-isolation/SKILL.md`): Runbook mandatório de engenharia segura para manipulação de placas físicas `Ethernet` e perfis `WLAN` no Windows 11.
2. **`agy-customizations`**: Estruturação canônica de subagentes especializados e skills do workspace.

---

## 2. Diagnóstico Físico Real do Host e Riscos Críticos Mitigados

A inspeção não-destrutiva do host Windows 11 identificou a topologia exata que torna soluções ingênuas inseguras:

1. **Adaptadores de Rede Reais Presentes no Host:**
   - `Ethernet` (`Realtek(R) PCI(e) Ethernet Controller`, `Dedicado`, `802.3`) -> **Cabo residencial físico que DEVE ser desativado (`admin=disabled`) ao ligar o 4G.**
   - `Wi-Fi` (`Realtek RTL8192EU Wireless LAN 802.11n USB 2.0 Network Adapter`, `Dedicado`) -> **Interface sem fio que DEVE conectar exclusivamente ao hotspot 4G salvo.**
   - `vEthernet (WSL (Hyper-V firewall))` (`Hyper-V Virtual Ethernet Adapter`) -> **Adaptador virtual que JAMAIS pode ser desativado** (preserva Docker/WSL/subsistemas locais).
2. **Perfis Wi-Fi Salvos Reais no Host (`netsh wlan show profiles`):**
   - `S24+ de Brenda` (`SSID: "S24+ de Brenda"`, WPA2/WPA3-Personal, chave já salva no Windows, atualmente em `Conectar manualmente`) -> **Corresponde exatamente ao "wifi s24 plus" solicitado pelo operador** (`+` = `plus`).
   - `brisa-4745389` (Fibra residencial fixa — configurada em **`Conectar automaticamente`**!).
   - `iPhone de Brenda` (Configurado em **`Conectar automaticamente`**!).
   - `SOBRALFIT` e `cbk` (`Conectar manualmente`).
3. **Armadilha Crítica de Caos Descoberta (Auto-Connect durante Modo Avião):**
   - No Samsung Galaxy S24+ (One UI), ativar o **Modo Avião** para girar o IP 4G derruba temporariamente o sinal do Roteador Wi-Fi.
   - Sem blindagem adicional, em `< 2 segundos` após o desaparecimento de `S24+ de Brenda`, o serviço `wlansvc` do Windows vê `brisa-4745389` com `Conectar automaticamente` e **conecta o PC silenciosamente no Wi-Fi residencial fixo**, permanecendo nele mesmo quando o S24+ sai do Modo Avião!
   - **Mitigação Cirúrgica `ALT-005`:** Ao ligar o Modo 4G:
     1. Grava-se atomicamente em `dados-perfis/catalog/net4g_state.json` o estado original das placas Ethernet e o `connectionmode` original de todos os perfis Wi-Fi salvos;
     2. Rebaixam-se temporariamente todos os perfis Wi-Fi concorrentes que estavam em `auto` (`brisa-4745389`, `iPhone de Brenda`) para `connectionmode=manual`;
     3. Promove-se exclusivamente o perfil resolvido (`S24+ de Brenda`) para `connectionmode=auto` enquanto o Modo 4G estiver ativo;
     4. Desativa-se a placa física `Ethernet` (`admin=disabled`) com verificação pós-comando obrigatória;
     5. Conecta-se explicitamente ao perfil `"S24+ de Brenda"` na interface `"Wi-Fi"` e valida-se em cada sonda e no pré-voo de abertura do Chrome que `Ethernet == Disabled` e `Connected SSID == "S24+ de Brenda"`;
     6. Ao desligar o Modo 4G (ou em recuperação pós-crash), restaura-se 100% do estado original (`connectionmode` dos perfis Wi-Fi + religamento `admin=enabled` da placa `Ethernet` + `ipconfig /flushdns`).

---

## 3. Arquitetura e Fluxo Transacional (`ALT-005`)

```mermaid
flowchart TD
    OP["Operador clica 'Ligar 4G' ou 'Iniciar Ciclo 4G'"] --> PRE["1. Pré-Voo Fail-Closed\nZero janelas Chrome abertas + Resolver 's24 plus' -> 'S24+ de Brenda'"]
    PRE -->|Falhou| ABORT0["Aborta sem tocar nas placas\nExibe erro claro"]
    PRE -->|OK| SNAP["2. Snapshot Atômico\nPersiste net4g_state.json (Ethernet + modos auto/manual Wi-Fi)"]
    SNAP --> LOCK_WIFI["3. Blindagem Anti-Queda Wi-Fi\nPerfis concorrentes ('brisa-*', etc.) -> manual\n'S24+ de Brenda' -> auto"]
    LOCK_WIFI --> CUT_ETH["4. Corte Físico do Cabo\nnetsh interface set interface 'Ethernet' admin=disabled\n(Direto se Admin ou via UAC ShellExecuteExW)"]
    CUT_ETH --> VERIFY_ETH{"Ethernet provada\nDesabilitada?"}
    VERIFY_ETH -->|Não / UAC negado| ROLLBACK["Rollback Transacional Imediato\nRestaura perfis Wi-Fi + Limpa estado"]
    VERIFY_ETH -->|Sim| CONN_S24["5. Conexão Exclusiva S24+\nnetsh wlan connect name='S24+ de Brenda' interface='Wi-Fi'\n+ ipconfig /flushdns"]
    CONN_S24 --> RADAR["6. Vigilância Contínua (Radar 2.5s + Pré-Abertura Chrome)\nBloqueia se Ethernet religar ou se SSID != 'S24+ de Brenda'\nReconecta sozinho em 'S24+ de Brenda' após Modo Avião"]
    RADAR --> OFF["7. Operador clica 'Desligar 4G / Encerrar Ciclo'\nDesconecta S24+ + Restaura auto/manual Wi-Fi + Religa Cabo Ethernet"]
```

---

## 4. Divisão em Subetapas e Sequenciamento Estrito

Nenhuma subetapa pode iniciar até que a anterior esteja **100% implementada, compilada sem warnings (`-D warnings`) e aprovada em todos os testes funcionais, de estresse, de segurança e de caos**.

| Ordem | Sub-plano | Documento Passo a Passo | Escopo Principal | Gate Obrigatório 100% |
|---|---|---|---|---|
| **1** | **SP-22** | [`docs/subplanos/SP-22-WIN32-NETSH-ETHERNET-WIFI-S24PLUS-ENGINE.md`](subplanos/SP-22-WIN32-NETSH-ETHERNET-WIFI-S24PLUS-ENGINE.md) | Motor `net4g_switch.rs`: decodificador CP850/UTF-8, sanitizador anti-injeção, parsers `netsh` pt-BR/en-US, resolvedor `"s24 plus"` -> `"S24+ de Brenda"`, proteção `vEthernet` e backend UAC `TokenElevation`/`ShellExecuteExW` | `cargo test -p launcher` + `cargo clippy -p launcher --tests -- -D warnings` |
| **2** | **SP-23** | [`docs/subplanos/SP-23-ORQUESTRADOR-4G-ROLLBACK-ATOMICO-E-API.md`](subplanos/SP-23-ORQUESTRADOR-4G-ROLLBACK-ATOMICO-E-API.md) | `Net4GSwitchController`, persistência atômica `net4g_state.json`, blindagem de `PostingCycleManager` e `LauncherRuntime`, reconexão pós-Modo Avião, recuperação de crash e rotas HTTP `/api/net4g/*` | `cargo test -p launcher` + `cargo clippy -p launcher --tests -- -D warnings` |
| **3** | **SP-24** | [`docs/subplanos/SP-24-PAINEL-DESKTOP-CONTROLE-FISICO-4G-S24PLUS.md`](subplanos/SP-24-PAINEL-DESKTOP-CONTROLE-FISICO-4G-S24PLUS.md) | UI Cyber-Telemetry em `Cycle4GDrawer.tsx`, `TopologyCanvas.tsx`, `routes/index.tsx`, `api.ts`, elevação única em `Iniciar-Painel.bat` e build release `painel.exe` | `pnpm --filter desktop build` + `cargo build --release -p launcher --bin painel` |
| **4** | **SP-25** | [`docs/subplanos/SP-25-INTEGRACAO-E2E-STRESS-SEGURANCA-CAOS-ALT005.md`](subplanos/SP-25-INTEGRACAO-E2E-STRESS-SEGURANCA-CAOS-ALT005.md) | Suíte E2E HTTP + Caos Global (`tests/chaos/chaos_suite.rs`), auditoria pelo subagente `sec-chaos-stress-auditor` e atualização normativa (`PROGRESSO.md`, `DECISOES-AUTONOMAS.md`, `hipoteses.md`, `RELATORIO-FINAL.md`) | `cargo test --workspace` + `ANTIDETECT_CHAOS_ENABLED=1 cargo test -p core --test chaos` + `cargo clippy --workspace --tests -- -D warnings` + `pnpm --filter console build` + `pnpm --filter desktop build` |

---

## 5. Invariantes de Segurança (`R-4G-01` a `R-4G-08`)

- **`R-4G-01` (Proibição de Troca com Sessão Ativa):** Jamais desativar/reativar placas de rede ou trocar Wi-Fi com navegador de perfil aberto.
- **`R-4G-02` (Corte Verificado de Cabo Físico):** O Modo 4G só é considerado fisicamente isolado após releitura do sistema confirmar que todas as interfaces Ethernet físicas dedicadas estão `Disabled`/`Desabilitado`.
- **`R-4G-03` (Intocabilidade de Interfaces Virtuais):** Interfaces `vEthernet`, `WSL`, `Hyper-V`, `Loopback`, `WireGuard`, `Wintun`, `VMware` e `VirtualBox` jamais são desabilitadas pelo comutador 4G.
- **`R-4G-04` (Pinning Determinístico no Wi-Fi Salvo S24+):** A consulta `"s24 plus"` deve resolver de forma determinística e inequívoca exclusivamente para um perfil já salvo no Windows (`"S24+ de Brenda"`), falhando fechado em caso de ausência ou ambiguidade.
- **`R-4G-05` (Bloqueio de Auto-Connect Concorrente):** Enquanto o Modo 4G estiver ativo, nenhum outro perfil Wi-Fi salvo pode permanecer em `connectionmode=auto`, impedindo fuga para o Wi-Fi residencial durante o Modo Avião.
- **`R-4G-06` (Vigilância de SSID na Abertura e no Radar):** Se o Wi-Fi estiver conectado a qualquer SSID diferente do perfil S24+ autorizado ou se o cabo Ethernet estiver ativo, a abertura de perfis no Ciclo 4G é bloqueada imediatamente (Fail-Closed) e a conexão intrusa é desconectada.
- **`R-4G-07` (Zero Command Injection):** Nenhum comando utiliza `cmd /c` ou concatenação livre de shell; todo identificador passa por validação estrita de whitelist/blacklist antes de chegar ao `netsh.exe`.
- **`R-4G-08` (Rollback Atômico Persistente):** Todo estado pré-4G é persistido em disco com escrita atômica (`tmp` + `rename`) antes da mutação, garantindo restauração integral do cabo Ethernet e dos perfis Wi-Fi mesmo após falha de energia ou encerramento abrupto do processo.

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-ALT-005` v1.0*
