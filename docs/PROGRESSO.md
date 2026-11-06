# Progresso de Implementação

> **ALT-002 vigente.** Ler `docs/ALT-002-ANTIDETECT-MAXIMO.md` antes de cada sub-plano e antes de cada retrofit.
> **ALT-003 vigente. Nenhum perfil real abre sem paridade verde da build (R-PAR-07). Ler `docs/ALT-003-IDENTIDADE-DO-NAVEGADOR.md` antes de cada sub-plano e antes de cada retrofit.**

| Sub-plano | Status | Commit | Verificação | Observação |
|---|---|---|---|---|
| SP-00 | concluído | `9efe4a8` | `cargo build/clippy/test --workspace`, `docker compose up -d`, `pnpm --filter console build`, `pnpm --filter desktop tauri build` (todos OK) | Bootstrap completo |
| SP-01 | concluído | `d0b0be8` | `cargo test -p core` (13 passed), `cargo clippy --workspace -- -D warnings` (OK) | Modo, lock por heartbeat, ACL e telemetria |
| SP-02 | concluído | `73f963d` | `cargo test -p supervisor` (6 passed), `cargo clippy --workspace -- -D warnings` (OK) | Job Object por perfil, cascata e watchdog |
| SP-03 | concluído | `a8f6caa` | `sqlx migrate run` (OK), `cargo sqlx prepare` (OK), `cargo test -p core` (14 passed incl. `constraints.rs`), `cargo clippy -p core --tests -- -D warnings` (OK) | 15 tabelas da §10, FKs explícitas, partições mensais, constraints R-SEC-01..05 |
| SP-04 | concluído | `d4fe835` | `cargo test -p control-plane` (4 passed), `cargo clippy -p control-plane --tests -- -D warnings` (OK) | API Axum, JWT_SECRET obrigatório, RBAC, idempotência escopada, auditoria com âncora externa |
| SP-05 | concluído | `d68494c` | `cargo test -p core` (17 passed incl. `integrity`), `cargo test -p control-plane` (7 passed), `cargo clippy -p core -p control-plane --tests -- -D warnings` (OK) | Cohort JSON inventory, BuildCatalog c/ SHA-256 e Apêndice B, scheduler estratificado 60/30/10, canário |
| SP-06 | concluído | `ef687d1` | `cargo test -p fingerprint` (5 passed incl. `fingerprint_regression`), `cargo test -p vault` (2 passed), `cargo clippy -p fingerprint -p vault --tests -- -D warnings` (OK) | ChaCha20 generator, Grafo C v3.0, drift_plan c/ F11 e EnvelopeVault |
| SP-17 | em-andamento | — | — | Novo sub-plano ALT-003: Paridade da build com o Chrome oficial, trava R-PAR-07 e proibição de X-Client-Data inventado (D-20) |
| SP-07 | concluído | `d6a57ab` | `cargo test -p network` (5 passed incl. `contract_network`), `cargo clippy -p network --tests -- -D warnings` (OK) | NetworkProvider, DirectProvider, ProxiedProvider e WFP por SID; D-03: 1 linha entrega controle, não separação |
| SP-03-R2 | concluído | `8bffdf8` | `sqlx migrate run` (OK), `cargo sqlx prepare` (OK), `cargo test -p core` (17 passed incl. `constraints.rs`), `cargo clippy -p core --tests -- -D warnings` (OK) | Retrofit ALT-002: `0004_alt002_schema.sql` (`persona`, `profile_phase`, `phase_event`, `media_asset`, `egress_probe`, `rtt_samples.group_id`, `channel_id` UNIQUE, trigger `host_id` imutável, `automation_enabled` default `false`) |
| SP-04-R2 | concluído | `64d75ca` | `cargo test -p control-plane` (8 passed), `cargo clippy -p control-plane --tests -- -D warnings` (OK) | Retrofit ALT-002: limites de fase (`novo`/`aquecendo`/`ativo`/`resfriando`), recusa de pulo inclusive p/ admin, canal antigo entra `ativo`, automação e override de reuso só admin c/ motivo |
| SP-05-R2 | concluído | `43f8036` | `cargo test -p core` (19 passed), `cargo clippy -p core --tests -- -D warnings` (OK) | Retrofit ALT-002: `config/deployment.yaml` + `config/lifecycle.yaml`, guarda contra `<...>`, lista de hosts, cohort ligado a host, `hardware_shared = false` entre hosts distintos |
| SP-07-R2 | concluído | `5d96ee2` | `cargo test -p network` (6 passed), `cargo clippy -p network --tests -- -D warnings` (OK) | Retrofit ALT-002: roteador por grupo (`wireguard` e `socks5`), adaptador por grupo c/ WFP por SID, credencial no Vault (`R-HYB-11`) e registro do MSS residual (`R-NX-02`) |
| SP-08 | concluído | `324c780` | `cargo test -p network` (8 passed incl. `contract_network`), `cargo clippy -p network --tests -- -D warnings` (OK) | Inclui `SP-08-R2`: WebRTC por modo, DNS por cohort + UDP/53 WFP + WireGuard/SOCKS5, allowlist observe/enforce, IPv6 por SID, QoS 20 Mbps e RTT baseline |
| SP-01-R3 | concluído | `107367b` | `cargo test -p core --lib` (18 passed), `cargo clippy -p core --tests -- -D warnings` (OK) | Retrofit ALT-003: `browser_identity` (`path: fork_a`, `D-19` bloqueio de troca autônoma para B, `D-20` proibição de `X-Client-Data` sintético, trava `R-PAR-07`) |
| SP-03-R3 | concluído | `de55448` | `sqlx migrate run` (OK), `cargo sqlx prepare` (OK), `cargo test -p core` (20 passed incl. `constraints.rs`), `cargo clippy -p core --tests -- -D warnings` (OK) | Retrofit ALT-003: migration `0005_alt003_browser_parity.sql` (`build_parity_reports`, `builds.parity_status`, trigger `trg_runs_enforce_build_parity_gate` `R-PAR-07`) |
| SP-04-R3 | concluído | `a464fc3` | `cargo test -p control-plane` (9 passed), `cargo clippy -p control-plane --tests -- -D warnings` (OK) | Retrofit ALT-003: trava `R-PAR-07` no control plane, bloqueio de troca autônoma para Caminho B (`D-19`), proibição de `X-Client-Data` inventado (`D-20`) |
| SP-05-R3 | concluído | `13983db` | `cargo test -p core --test integrity` (2 passed), `cargo test -p control-plane` (9 passed), `cargo clippy -p core -p control-plane --tests -- -D warnings` (OK) | Retrofit ALT-003: `BuildCatalog` com `parity_status` e `identity_path`, gate de integridade contra `X-Client-Data` forjado (`D-20`) |
| SP-06-R3 | concluído | `7593d97` | `cargo test -p fingerprint` (6 passed incl. `fingerprint_regression`), `cargo clippy -p fingerprint --tests -- -D warnings` (OK) | Retrofit ALT-003: validação em `fingerprint` proibindo injeção de `X-Client-Data` sintético ou hints falsificados (`D-20`, `R-PAR-03`) |
| SP-09 | pendente | — | — | Inclui itens de `SP-09-R2` (ALT-002) |
| SP-10 | pendente | — | — | Inclui itens de `SP-10-R2` (ALT-002: Persona, Fases 3.3, Monitor de desvio) |
| SP-11 | pendente | — | — | Inclui itens de `SP-11-R2` (ALT-002) e `SP-11-R3` (ALT-003: trava de paridade visível) |
| SP-12 | pendente | — | — | Inclui itens de `SP-12-R2` (ALT-002) e `SP-12-R3` (ALT-003: relatório de paridade e estado da trava) |
| SP-14 | pendente | — | — | Inclui itens de `SP-14-R2` (ALT-002) e `SP-14-R3` (ALT-003: caos de trava de paridade fechada) |
| SP-15 | pendente | — | — | Inclui itens de `SP-15-R2` (ALT-002) e `SP-15-R3` (ALT-003: gate de paridade no release train) |
| SP-16 | pendente | — | — | Novo sub-plano ALT-002: Mídia (sanitizador, perfil de exportação, detecção de reuso) |
| SP-13 | pendente | — | — | Inclui itens da ALT-002: kill switch cobrindo `wireguard` e `socks5` |
