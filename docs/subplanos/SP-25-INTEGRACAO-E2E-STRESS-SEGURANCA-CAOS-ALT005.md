# SP-25 — Integração Ponta a Ponta, Suíte Global de Estresse/Segurança/Caos (`ALT-005`), Auditoria Especialista e Documentação Normativa

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP25` |
| Versão | 1.0 |
| Fase | 7 — Comutação Física Automática 4G (`ALT-005`) |
| Agentes | `sec-chaos-stress-auditor`, `win32-netsh-wlan-specialist`, `cycle4g-isolation-specialist`, `cyber-telemetry-ui-specialist` |
| Skill | `win32-4g-hotspot-isolation` |
| Depende de | `SP-22`, `SP-23`, `SP-24` (Gates 1, 2 e 3 100% validados) |
| Bloqueia | — |
| Requisitos | `R-4G-01` a `R-4G-08`, `R-PAR-07`, `R-SEC-08`, `R-EPI-03` |

---

## 1. Objetivo

Validar de ponta a ponta toda a feature `ALT-005` integrada ao ecossistema completo do monorepo:
1. Adicionar testes HTTP E2E reais sobre o `Router` Axum de `services/launcher` cobrindo `/api/state`, `/api/net4g/enable`, `/api/cycle/start`, `/api/cycle/probe`, `/api/cycle/open-current`, `/api/cycle/complete-current` e `/api/net4g/disable`, incluindo ataques de segurança (CORS externo bloqueado, command injection via JSON, religamento furtivo de cabo e sequestro de SSID).
2. Integrar os cenários formais de caos da `ALT-005` (`run_sp25_alt005_chaos_scenarios()`) em `tests/chaos/chaos_suite.rs` com verificação de SLO (`within_slo()`).
3. Executar auditoria independente completa pelo subagente especialista `sec-chaos-stress-auditor` sobre todos os arquivos criados/alterados e corrigir imediatamente qualquer apontamento.
4. Atualizar a documentação normativa do repositório (`docs/hipoteses.md` com `H-015` e `H-016`, `docs/DECISOES-AUTONOMAS.md` com `D-AUTO-012`, `docs/PROGRESSO.md` com `SP-22`..`SP-25` e `docs/RELATORIO-FINAL.md`).

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `services/launcher/src/lib.rs` | Testes HTTP E2E Axum completos da jornada `ALT-005` + ataques de segurança/CORS/injeção |
| `tests/chaos/chaos_suite.rs` | `run_sp25_alt005_chaos_scenarios()` e teste E2E `test_sp25_alt005_chaos_4g_ethernet_cut_wifi_s24plus_pinning_and_crash_rollback` |
| `docs/hipoteses.md` | Registro das hipóteses `H-015` e `H-016` (`ALT-005`) |
| `docs/DECISOES-AUTONOMAS.md` | Registro da decisão autônoma `D-AUTO-012` (`ALT-005`) |
| `docs/PROGRESSO.md` | Registro verificável dos sub-planos `SP-22`, `SP-23`, `SP-24` e `SP-25` |
| `docs/RELATORIO-FINAL.md` | Seção 7 consolidando a arquitetura, garantias e resultados da `ALT-005` |

---

## 3. Plano de Testes Integrados (Estresse, Segurança, Caos e Regressão Global)

1. **Testes HTTP E2E + Segurança Ofensiva (`services/launcher`):**
   - `POST /api/net4g/enable` com `Origin: https://evil.example` -> bloqueado `403 FORBIDDEN` antes de tocar na rede!
   - `POST /api/net4g/enable` com `{"preferredWifiProfile": "s24 plus; calc.exe"}` -> bloqueado `400 BAD_REQUEST` pelo sanitizador anti-injeção!
   - Jornada completa HTTP: `POST /api/cycle/start` -> desliga `Ethernet` automaticamente + bloqueia `brisa-4745389` + conecta em `S24+ de Brenda` -> aprova IP 4G -> `POST /api/cycle/stop` -> restaura `Ethernet` e perfis Wi-Fi!
2. **Suíte Global de Caos (`ANTIDETECT_CHAOS_ENABLED=1`):**
   - `alt005_ethernet_cut_and_competing_wifi_autoconnect_lockout` (`SLO <= 1500ms`, `0` pacotes vazados);
   - `alt005_rogue_ssid_hijack_during_airplane_mode_contained_fail_closed` (`SLO <= 1000ms`, `0` pacotes vazados);
   - `alt005_power_loss_orphan_snapshot_atomic_ethernet_restore` (`SLO <= 1500ms`, `0` pacotes vazados).
3. **Auditoria pelo Subagente `sec-chaos-stress-auditor`:**
   - Revisão linha a linha de `net4g_switch.rs`, `cycle4g.rs`, `runner.rs`, `http.rs`, `store.rs`, `Cycle4GDrawer.tsx` e `Iniciar-Painel.bat`.
4. **Regressão Completa do Monorepo:**
   - `cargo test --workspace`
   - `ANTIDETECT_CHAOS_ENABLED=1 cargo test -p core --test chaos`
   - `cargo clippy --workspace --tests -- -D warnings`
   - `pnpm --filter desktop build`
   - `pnpm --filter console build`
   - `cargo build --release -p launcher --bin painel`

---

## 4. Critério de Aceitação (Gate 4 — Final)

- [x] 100% dos testes de `workspace` e `chaos` aprovados sem falhas
- [x] Zero avisos no `cargo clippy --workspace --tests -- -D warnings`
- [x] `apps/desktop`, `apps/console` e `target/release/painel.exe` compilados com sucesso
- [x] Parecer aprovado pelo subagente `sec-chaos-stress-auditor`
- [x] Documentação normativa (`PROGRESSO.md`, `DECISOES-AUTONOMAS.md`, `hipoteses.md`, `RELATORIO-FINAL.md`) 100% sincronizada

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP25` v1.0*
