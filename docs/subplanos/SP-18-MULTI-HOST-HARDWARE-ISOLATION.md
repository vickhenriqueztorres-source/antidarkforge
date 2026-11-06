# SP-18 — Isolamento Físico Multi-Host e Descorrelação de Hardware entre Grupos (`hardware_shared = false`)

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP18` |
| Versão | 1.0 |
| Fase | 6 — Endurecimento Operacional (`ALT-004`) |
| Agentes | `hw-topology-specialist`, `sec-chaos-stress-auditor` |
| Depende de | `SP-05-R2`, `SP-17` |
| Bloqueia | `SP-19`, `SP-20`, `SP-21` |
| Requisitos | `R-HW-01..08`, `R-FP-02`, `R-COH-01..02`, `D-17` |

---

## 1. Objetivo

Resolver de forma cirúrgica o **Problema 1 (Correlação de Hardware na Mesma Máquina Física — `hardware_shared = true` em `host-01`)**:
- Enquanto os 3 grupos de rede (`net-a`, `net-b`, `net-c`) operarem em uma única máquina física (`host-01`), todos os 15 perfis expõem a mesma GPU real (`RTX 3060`), mesmo sistema operacional, mesmas fontes e mesmos limites WebGL/WebGPU (`R-FP-02` proíbe mentir em JS sobre GPU/SO mantendo a pilha gráfica real).
- Este sub-plano escala a topologia de `config/deployment.yaml` e `cohorts/*.json` para **multi-host dedicado por grupo** (`host-01` para `net-a`, `host-02` para `net-b`, `host-03` para `net-c`) com GPUs físicas reais distintas por host, e implementa em `crates/core/src/cohort.rs` o motor de verificação `evaluate_network_group_hardware_isolation` com política configurável (`WarnOnSharedHost` vs. `RequireZeroHardwareShareAcrossGroups`).

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `config/deployment.yaml` | Topologia expandida com `host-01`, `host-02` e `host-03`; grupos `net-a -> host-01`, `net-b -> host-02`, `net-c -> host-03` |
| `cohorts/win11-rtx3060-br.json` | Cohort BR do `host-01` (NVIDIA GeForce RTX 3060, `America/Sao_Paulo`, `pt-BR`) |
| `cohorts/win11-rtx4060-br.json` | Novo cohort BR dedicado ao `host-02` (NVIDIA GeForce RTX 4060, driver distinto, `America/Sao_Paulo`, `pt-BR`) |
| `cohorts/win11-rx7600-br.json` | Novo cohort BR dedicado ao `host-03` (AMD Radeon RX 7600, driver distinto, `America/Sao_Paulo`, `pt-BR`) |
| `crates/core/src/cohort.rs` | `HardwareIsolationPolicy`, `NetworkGroupHostBinding`, `GroupHardwareIsolationReport`, `evaluate_network_group_hardware_isolation`, `validate_multi_host_group_allocation` e suíte completa de testes (unitários, estresse, segurança e caos) |

---

## 3. Passo a Passo de Implementação

### Passo 1 — Provisionamento de Cohorts Físicos Distintos por Host (`cohorts/*.json`)
1. Preservar `cohorts/win11-rtx3060-br.json` vinculado a `host-01` e `cohorts/win11-rtx4070-us.json` vinculado a `host-02` (garantindo 100% de compatibilidade retroativa com testes existentes).
2. Criar `cohorts/win11-rtx4060-br.json` vinculado a `host-02` com GPU real `ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)` e driver `31.0.15.5222`.
3. Criar `cohorts/win11-rx7600-br.json` vinculado a `host-03` com GPU real `ANGLE (AMD, AMD Radeon RX 7600 Direct3D11 vs_5_0 ps_5_0, D3D11)` e driver `31.0.24033.1003`.

### Passo 2 — Topologia Multi-Host em `config/deployment.yaml`
1. Declarar `host-01`, `host-02` e `host-03` em `deployment.hosts`.
2. Associar `net-a` a `host-01` (São Paulo, `AS28573`), `net-b` a `host-02` (Curitiba, `AS18881`) e `net-c` a `host-03` (Belo Horizonte, `AS262607`).

### Passo 3 — Motor de Isolamento de Hardware por Grupo e Política Fail-Closed (`crates/core/src/cohort.rs`)
1. Implementar `NetworkGroupHostBinding { group_id, cohort_key, host_id, max_channels }`.
2. Implementar `HardwareIsolationPolicy`:
   - `WarnOnSharedHost`: permite operação em máquina única emitindo alerta explícito `hardware_shared = true` para os grupos que dividem o mesmo `host_id`.
   - `RequireZeroHardwareShareAcrossGroups`: bloqueia de forma fail-closed (`CohortError::HardwareSharingAcrossGroupsForbidden`) qualquer configuração em que dois grupos de rede (`net-a`, `net-b`, `net-c`) apontem para o mesmo `host_id`.
3. Implementar `evaluate_network_group_hardware_isolation` que calcula a matriz completa `shared_by_peer_group`, `hardware_shared_across_groups: bool` e alertas auditáveis.
4. Garantir `R-FP-02`: bloquear qualquer tentativa de associar um grupo a um cohort cuja GPU declarada contradiga o inventário real do host físico.

---

## 4. Plano de Testes (Unitários, Estresse, Segurança e Caos)

1. **Teste Funcional Multi-Host (`R-HW-04`, `R-HW-05`):**
   - Carregar `config/deployment.yaml` e os 3 cohorts brasileiros (`win11-rtx3060-br` em `host-01`, `win11-rtx4060-br` em `host-02`, `win11-rx7600-br` em `host-03`) e comprovar `hardware_shared = false` em todos os pares de grupos (`net-a <-> net-b`, `net-a <-> net-c`, `net-b <-> net-c`).
2. **Teste de Segurança (`R-FP-02`, `D-17`, `R-HW-01`, `R-HW-06`):**
   - Tentar alocar `net-a` e `net-b` no mesmo `host-01` sob política `RequireZeroHardwareShareAcrossGroups` -> deve falhar fechado com `CohortError::HardwareSharingAcrossGroupsForbidden`.
   - Tentar migrar perfil existente de `host-01` para `host-02` sem flag de migração forçada -> bloqueado (`CohortError::ProfileHostMigrationForbidden`).
   - Tentar mentir sobre GPU no host (`RTX 4090` declarada num host com `RTX 3060` ou `SwiftShader`) -> `CohortStatus::Invalid` (`R-FP-02`).
3. **Teste de Estresse (30 Perfis Concorrentes em 3 Hosts):**
   - Distribuir 30 perfis concorrentes em 16 threads simultâneas sobre `host-01`, `host-02` e `host-03`, verificando determinismo absoluto da matriz `hardware_shared` e zero contenção/erro.
4. **Teste de Caos (Indisponibilidade de Host e Tentativa de Fallback Silencioso):**
   - Simular queda do `host-02` e tentativa de realocar silenciosamente os canais do grupo `net-b` para `host-01`: o motor recusa o fallback silencioso (`ProfileHostMigrationForbidden` e `HardwareSharingAcrossGroupsForbidden`), preservando isolamento fail-closed.

---

## 5. Critério de Aceitação

- [x] `config/deployment.yaml` declara `host-01`, `host-02` e `host-03` com 1 grupo por host (`hardware_shared = false` entre grupos)
- [x] `cohorts/win11-rtx3060-br.json`, `cohorts/win11-rtx4060-br.json` e `cohorts/win11-rx7600-br.json` carregam e validam sem discrepâncias
- [x] Política `RequireZeroHardwareShareAcrossGroups` rejeita compartilhamento de host entre grupos de rede
- [x] Modo `WarnOnSharedHost` registra `hardware_shared = true` e emite alerta explícito quando grupos dividem `host-01`
- [x] Testes de estresse, segurança e caos de `SP-18` passam com zero warnings no `cargo clippy -p core --tests -- -D warnings`

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP18` v1.0*
