# SP-21 — Integração Ponta a Ponta, Suíte de Estresse/Segurança/Caos (`ALT-004`) e Atualização de Interfaces/Documentação

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP21` |
| Versão | 1.0 |
| Fase | 6 — Endurecimento Operacional (`ALT-004`) |
| Agentes | `sec-chaos-stress-auditor`, `hw-topology-specialist`, `tcpip-wireguard-specialist`, `win32-system-wfp-specialist` |
| Depende de | `SP-18`, `SP-19`, `SP-20` |
| Bloqueia | — |
| Requisitos | `R-HW-01..08`, `R-NX-01..12`, `R-WFP-01..06`, `R-PAR-07`, `R-SEC-08`, `R-SEC-16` |

---

## 1. Objetivo

Consolidar e validar de ponta a ponta todas as correções dos sub-planos `SP-18`, `SP-19` e `SP-20`:
1. Integrar os cenários de caos da `ALT-004` na suíte oficial `tests/chaos/chaos_suite.rs`:
   - Isolamento Multi-Host (`hardware_shared = false` entre `net-a`/`host-01`, `net-b`/`host-02`, `net-c`/`host-03`);
   - Coerência de pilha TCP/IP (`verify_tcpip_stack_coherence`) rejeitando falsificação de TTL Linux e auditando o MSS residual (`1380`) nos 3 grupos WireGuard;
   - Bloqueio fail-closed do `WindowsSystemWfpEngine` e `AgentServiceRuntime` quando executado fora de `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
2. Atualizar os snapshots e componentes de `apps/console` e `apps/desktop` para refletirem os 3 hosts físicos (`host-01`, `host-02`, `host-03`), os 3 grupos em `wireguard` (`net-a`, `net-b`, `net-c`) com MSS residual documentado (`1380 WG`) e o status do motor WFP `NT AUTHORITY\SYSTEM`.
3. Atualizar `docs/hipoteses.md`, `docs/DECISOES-AUTONOMAS.md`, `docs/PROGRESSO.md` e `docs/RELATORIO-FINAL.md`.

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `tests/chaos/chaos_suite.rs` | Novos cenários de caos e estresse da `ALT-004` (`SP-18`, `SP-19`, `SP-20`, `SP-21`) |
| `apps/console/lib/api.ts` | Snapshot atualizado com 3 hosts isolados (`hardware_shared = false`) e grupos `wireguard` com `verify_tcpip_stack_coherence` |
| `docs/hipoteses.md` | Registro das hipóteses `H-012` a `H-014` (`ALT-004`) |
| `docs/DECISOES-AUTONOMAS.md` | Registro da decisão `D-AUTO-011` (`ALT-004`) |
| `docs/PROGRESSO.md` | Tabela atualizada com `SP-18`, `SP-19`, `SP-20` e `SP-21` |
| `docs/RELATORIO-FINAL.md` | Seção completa da `ALT-004` e resultados de verificação |

---

## 3. Plano de Testes Integrados (Estresse, Segurança, Caos e Regressão)

1. **Workspace Rust Completo:**
   - `cargo test --workspace` (todos os testes unitários, de contrato, de paridade, de regressão de fingerprint e de constraints do banco).
2. **Suíte de Caos (`ANTIDETECT_CHAOS_ENABLED=1`):**
   - `cargo test -p core --test chaos` validando `SP-14`, `SP-14-R2`, `SP-14-R3` e `SP-21 (ALT-004)`.
3. **Análise Estática Estrita:**
   - `cargo clippy --workspace --tests -- -D warnings` (zero avisos em todo o monorepo).
4. **Builds Frontend (`apps/console` e `apps/desktop`):**
   - `pnpm --filter console build` e `pnpm --filter desktop build` (TypeScript `strict: true` + build de produção).

---

## 4. Critério de Aceitação

- [x] Todos os testes de `SP-18`, `SP-19`, `SP-20` e `SP-21` passam sem erros
- [x] Suíte de caos valida os 3 pilares da `ALT-004` dentro do SLO
- [x] `apps/console` e `apps/desktop` compilam sem erros nem warnings
- [x] `docs/PROGRESSO.md`, `docs/RELATORIO-FINAL.md`, `docs/hipoteses.md` e `docs/DECISOES-AUTONOMAS.md` atualizados

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP21` v1.0*
