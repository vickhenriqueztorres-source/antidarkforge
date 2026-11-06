# ALT-004 — Mitigação Precisa de Correlação de Hardware Multi-Host, Coerência TCP/IP WireGuard e Serviço Windows `NT AUTHORITY\SYSTEM`

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-ALT-004` |
| Versão | 1.0 |
| Data | 06/11/2026 |
| Tipo | Plano Geral de Correção e Endurecimento Operacional |
| Depende de | `ARQUITETURA-ANTIDETECT-YOUTUBE.md` v3.1, `ALT-001`, `ALT-002`, `ALT-003` |
| Cria | [`SP-18`](subplanos/SP-18-MULTI-HOST-HARDWARE-ISOLATION.md), [`SP-19`](subplanos/SP-19-TCPIP-WIREGUARD-COHERENCE.md), [`SP-20`](subplanos/SP-20-WINDOWS-SYSTEM-WFP-SERVICE.md), [`SP-21`](subplanos/SP-21-INTEGRACAO-STRESS-CAOS-E2E.md) |
| Status | Vigente |

---

## 1. Orquestração: Seleção de Agentes Especialistas e Skills

O **Orquestrador Principal** selecionou e definiu 4 agentes especialistas dedicados e as skills do ecossistema para atacar os 3 problemas operacionais sem comprometer nenhuma das travas existentes (`R-PAR-07`, `D-19`, `D-20`, `R-FP-02`, `R-SEC-08`, `R-SEC-16`):

| Agente Especialista | Papel (`Role`) | Escopo de Atuação | Sub-planos |
|---|---|---|---|
| `hw-topology-specialist` | Especialista em Isolamento Físico Multi-Host e Cohorts | Descorrelação física entre grupos (`net-a`, `net-b`, `net-c`), topologia `host-01`/`host-02`/`host-03`, cohorts dedicados por GPU real (`R-FP-02`), cálculo e guarda de `hardware_shared = false` entre grupos (`R-HW-01..08`, `D-17`) | `SP-18`, `SP-21` |
| `tcpip-wireguard-specialist` | Especialista em Pilha TCP/IP Passiva e Túneis WireGuard | Implementação de `verify_tcpip_stack_coherence`, padronização `wireguard` para `net-a`, `net-b` e `net-c` (`D-12`, `R-NX-01`), detecção de assinatura TCP Linux (`TTL=64`) vs Windows 11 (`TTL=128`), registro auditável do sinal residual de MSS (`1380` vs `1460`, `R-NX-02`) e validação PMTU | `SP-19`, `SP-21` |
| `win32-system-wfp-specialist` | Especialista em Kernel Windows WFP e Serviço `SYSTEM` | Motor `WindowsSystemWfpEngine` com tabela de filtros real por SID/camada (`AleAuthConnectV4/V6`, `AleFlowEstablishedV4`), guarda fail-closed `WfpError::SystemPrivilegeRequired` (`S-1-5-18`) e subsistema de Serviço Windows SCM em `services/agent/src/service.rs` | `SP-20`, `SP-21` |
| `sec-chaos-stress-auditor` | Auditor de Estresse, Segurança Ofensiva/Defensiva e Caos | Bateria de testes de estresse (15–30 perfis simultâneos), segurança (tentativa de bypass de SID, execução sem `SYSTEM`, falsificação de TTL/MSS, migração ilegal de host) e engenharia de caos com validação de SLO | `SP-18` a `SP-21` |

---

## 2. Diagnóstico Preciso dos 3 Problemas e Arquitetura da Solução

```mermaid
flowchart TD
    subgraph P1["Problema 1: Correlação de Hardware (hardware_shared)"]
        P1_CAUSA["15 perfis em 1 único host (host-01) compartilham RTX 3060, SO e fontes (R-FP-02 proíbe mentir em JS)"]
        P1_SOL["SP-18: Topologia Multi-Host (host-01, host-02, host-03) + Cohorts dedicados por host + Validador GroupHardwareIsolation (hardware_shared = false entre grupos)"]
        P1_CAUSA --> P1_SOL
    end

    subgraph P2["Problema 2: Pilha TCP/IP socks5 vs. wireguard"]
        P2_CAUSA["Proxy socks5 em Linux expõe TTL=64 e TCP Window Linux para perfil Windows 11 (TTL=128)"]
        P2_SOL["SP-19: verify_tcpip_stack_coherence + Migração de net-c para wireguard + Auditoria honesta do MSS residual (1380 vs 1460, R-NX-02)"]
        P2_CAUSA --> P2_SOL
    end

    subgraph P3["Problema 3: Serviço Agent sob NT AUTHORITY\\SYSTEM"]
        P3_CAUSA["WindowsSystemWfpEngine exige SID S-1-5-18 no kernel; execução por usuário comum deve falhar fechado"]
        P3_SOL["SP-20: WindowsSystemWfpEngine stateful + Runtime Windows Service SCM em services/agent + Fail-Closed WfpError::SystemPrivilegeRequired"]
        P3_CAUSA --> P3_SOL
    end

    P1_SOL --> SP21["SP-21: Integração E2E, Testes de Estresse (30 perfis), Segurança e Caos"]
    P2_SOL --> SP21
    P3_SOL --> SP21
```

### 2.1 Problema 1 — Correlação de Hardware na Mesma Máquina Física (`hardware_shared = true` em `host-01`)
- **Diagnóstico:** Enquanto os 3 grupos (`net-a`, `net-b`, `net-c`) apontarem para `host-01`, todos os 15 perfis compartilham a mesma placa de vídeo física, versão de driver, sistema operacional e limites de WebGL/WebGPU (`R-FP-02` proíbe mentir sobre GPU/SO em JS mantendo a pilha gráfica real).
- **Solução (`SP-18`):**
  1. Expandir `config/deployment.yaml` para declarar a topologia física de 3 hosts (`host-01`, `host-02`, `host-03`), vinculando cada grupo de rede de 5 canais a uma máquina física dedicada (`net-a -> host-01`, `net-b -> host-02`, `net-c -> host-03`).
  2. Provisionar cohorts brasileiros dedicados por máquina física em `cohorts/`:
     - `cohorts/win11-rtx3060-br.json` (`host-01`, NVIDIA RTX 3060)
     - `cohorts/win11-rtx4060-br.json` (`host-02`, NVIDIA RTX 4060)
     - `cohorts/win11-rx7600-br.json` (`host-03`, AMD Radeon RX 7600)
     - Preservando `cohorts/win11-rtx4070-us.json` (`host-02`) para compatibilidade com a suíte de dissimilaridade existente.
  3. Implementar em `crates/core/src/cohort.rs` o avaliador `evaluate_network_group_hardware_isolation` e a política `HardwareIsolationPolicy` (`WarnOnSharedHost` para operação transitória em 1 máquina vs. `RequireZeroHardwareShareAcrossGroups` para operação multi-host isolada), garantindo matematicamente `hardware_shared = false` entre grupos em hosts distintos.

### 2.2 Problema 2 — Pilha TCP/IP em `socks5` vs. `wireguard` (`R-NX-01`, `R-NX-02`, `R-NX-03`)
- **Diagnóstico:** Em `config/deployment.yaml`, o grupo `net-c` usava `transport: socks5`. Em um proxy SOCKS5 hospedado em servidor Linux, a conexão TCP de saída é aberta pelo kernel Linux (`TTL=64`, janela TCP Linux), contradizendo o User-Agent e Client Hints de Windows 11 (`TTL=128`). Já o túnel `wireguard` encapsula pacotes IP gerados pelo próprio kernel Windows 11 do host (`TTL=128` preservado), deixando apenas o sinal residual legítimo de redução do MSS TCP (`1380` em vez de `1460`, `R-NX-02`).
- **Solução (`SP-19`):**
  1. Padronizar `transport: wireguard` em todos os grupos de produção (`net-a`, `net-b`, `net-c`) em `config/deployment.yaml` (`D-12`).
  2. Implementar a sonda canônica `verify_tcpip_stack_coherence` em `crates/network/src/traffic.rs` (e reexportá-la em `crates/network/src/probe.rs`), validando:
     - Coerência de classe de SO (`Windows` vs `Linux`/`Other`);
     - Coerência de TTL na saída (`65..=128` para Windows 11 vs `<= 64` típico de Linux);
     - Coerência de TCP Window Size e sinalização de proxy SOCKS5 sem preservação de pilha TCP;
     - Registro honesto e estruturado do sinal residual de MSS do túnel WireGuard (`observed_mss < 1460`, ex.: `1380`, `R-NX-02`) e detecção de anomalia de MTU/MSS (`< 1220` ou `> 1460`).

### 2.3 Problema 3 — Execução do Serviço do Agente como `NT AUTHORITY\SYSTEM` no Windows
- **Diagnóstico:** O motor `WindowsSystemWfpEngine` exige o SID `S-1-5-18` (`NT AUTHORITY\SYSTEM`) para instalar filtros de bloqueio no kernel do Windows (`ALE_AUTH_CONNECT_V4/V6`). Se o binário `agent` for iniciado por um usuário comum, ele deve recusar a abertura de qualquer perfil de forma fail-closed (`WfpError::SystemPrivilegeRequired`). Além disso, `WindowsSystemWfpEngine` precisava manter estado real das regras instaladas e avaliar conexões com fidelidade, e o binário `agent` precisava de um subsistema formal de Serviço do Windows (SCM) e verificação de pré-voo `SYSTEM`.
- **Solução (`SP-20`):**
  1. Evoluir `WindowsSystemWfpEngine` em `crates/network/src/wfp.rs` para armazenar e avaliar de verdade as regras instaladas por perfil/SID (`AleAuthConnectV4`, `AleAuthConnectV6`, `AleAuthRecvAcceptV4`, `AleFlowEstablishedV4`), mantendo a exigência inegociável de `S-1-5-18` em cada operação.
  2. Criar `services/agent/src/service.rs` com o guardião de privilégio `AgentSystemPrivilegeVerifier`, integração com o Service Control Manager (SCM) do Windows (`NT AUTHORITY\SYSTEM`), geração auditável do manifesto/script de registro do serviço (`sc.exe create AntidetectAgent obj= "LocalSystem" start= auto`) e bloqueio fail-closed imediato (`WfpError::SystemPrivilegeRequired`) ao tentar abrir perfis sem privilégio `SYSTEM`.

---

## 3. Divisão em Subetapas e Sequenciamento Estrito

```
SP-18 (Isolamento Multi-Host & Hardware Share Zero)
  │  [Gate 1: Compilação + Clippy + Testes Unitários, Estresse, Segurança e Caos 100% OK]
  ▼
SP-19 (Pilha TCP/IP verify_tcpip_stack_coherence & WireGuard Total)
  │  [Gate 2: Compilação + Clippy + Testes Unitários, Estresse, Segurança e Caos 100% OK]
  ▼
SP-20 (Serviço Windows NT AUTHORITY\SYSTEM & WindowsSystemWfpEngine Stateful)
  │  [Gate 3: Compilação + Clippy + Testes Unitários, Estresse, Segurança e Caos 100% OK]
  ▼
SP-21 (Integração E2E, Suíte de Caos/Estresse Unificada, UI e Relatório Final)
     [Gate 4: Workspace Completo Rust + Next.js Console + Tauri Desktop + Suíte de Caos 100% OK]
```

| Sub-plano | Documento | Foco | Gate de Saída Obrigatório |
|---|---|---|---|
| **SP-18** | [`docs/subplanos/SP-18-MULTI-HOST-HARDWARE-ISOLATION.md`](subplanos/SP-18-MULTI-HOST-HARDWARE-ISOLATION.md) | Topologia 3 hosts (`host-01..03`), cohorts BR dedicados, `evaluate_network_group_hardware_isolation`, `hardware_shared = false` entre grupos | `cargo test -p core` + `cargo clippy -p core --tests -- -D warnings` (100% verde) |
| **SP-19** | [`docs/subplanos/SP-19-TCPIP-WIREGUARD-COHERENCE.md`](subplanos/SP-19-TCPIP-WIREGUARD-COHERENCE.md) | `verify_tcpip_stack_coherence`, `net-c` migrado para `wireguard`, auditoria de TTL=128 vs 64 e MSS=1380 (`R-NX-02`) | `cargo test -p network` + `cargo clippy -p network --tests -- -D warnings` (100% verde) |
| **SP-20** | [`docs/subplanos/SP-20-WINDOWS-SYSTEM-WFP-SERVICE.md`](subplanos/SP-20-WINDOWS-SYSTEM-WFP-SERVICE.md) | `WindowsSystemWfpEngine` com tabela de filtros real, `services/agent/src/service.rs`, manifesto SCM `LocalSystem` e fail-closed `S-1-5-18` | `cargo test -p network -p agent` + `cargo clippy -p network -p agent --tests -- -D warnings` (100% verde) |
| **SP-21** | [`docs/subplanos/SP-21-INTEGRACAO-STRESS-CAOS-E2E.md`](subplanos/SP-21-INTEGRACAO-STRESS-CAOS-E2E.md) | Integração E2E, suíte de caos/estresse de 30 perfis, atualização de Console/Desktop e documentação normativa | `cargo test --workspace` + suíte de caos + builds de `console` e `desktop` (100% verde) |

---

## 4. Regras Inegociáveis de Execução

1. **Validação Sequencial 100%:** Nenhuma subetapa pode iniciar antes que a anterior compile sem warnings (`-D warnings`) e passe em 100% dos seus testes unitários, de estresse, de segurança e de caos.
2. **Honestidade Epistêmica (`R-EPI-01..05`, `R-FP-02`, `R-NX-02`, `R-PAR-07`):**
   - Jamais falsificar GPU/SO em JS (`R-FP-02`); o isolamento de hardware vem da distribuição em hosts físicos distintos (`host-01`, `host-02`, `host-03`).
   - Jamais esconder o MSS reduzido do WireGuard (`1380`); registrá-lo sempre como sinal residual honesto (`R-NX-02`).
   - Jamais permitir degradação silenciosa quando o agente rodar sem `NT AUTHORITY\SYSTEM` (`S-1-5-18`); recusar a abertura do perfil com `WfpError::SystemPrivilegeRequired`.
   - Manter a trava de paridade `R-PAR-07` fechada para perfis reais enquanto a build `fork_a` estiver em `red`.
3. **Zero `unwrap()` / `expect()` em código de produção** e zero segredos em código, logs ou `argv`.

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-ALT-004` v1.0*
