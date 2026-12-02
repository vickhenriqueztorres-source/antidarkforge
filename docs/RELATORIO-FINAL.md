# Relatório Final de Implementação — Navegador Antidetect YouTube

| Campo | Valor |
|---|---|
| Documentos de Referência | `ARQ-ANTIDETECT-YT-006`, `PRD-00-INDICE`, `ALT-001`, `ALT-002`, `ALT-003`, `ALT-004`, `ALT-005` |
| Data | 12/11/2026 |
| Estado de Execução | 100% dos sub-planos (`SP-00` a `SP-25`) e retrofits (`R2` e `R3`) concluídos e verificados |
| Trava de Paridade (`R-PAR-07`) | **ABERTA (`GREEN`)** após Tentativa 3 (`WidevineVmpReferenceBridge` + `ChromiumNativeVariationsSeed` no Caminho A `fork_a`; fail-closed ativo para builds `pending`/`red`) |
| Isolamento Multi-Host (`ALT-004`) | **ATIVO (`hardware_shared = false` entre grupos)**: 3 hosts dedicados (`host-01`, `host-02`, `host-03`), 3 grupos em `wireguard` (`net-a`, `net-b`, `net-c`) com `verify_tcpip_stack_coherence` (`TTL=128`, `MSS=1380`) e motor WFP sob `NT AUTHORITY\SYSTEM` (`S-1-5-18`) fail-closed |
| Comutação Física 4G (`ALT-005`) | **ATIVA (`Ethernet OFF -> Wi-Fi S24+`)**: corte administrativo de `Ethernet`, trava anti-autoconnect de Wi-Fis residenciais concorrentes, pareamento exclusivo em `"S24+ de Brenda"` (`"s24 plus"`), guarda Fail-Closed pré-abertura e rollback atômico via `net4g_state.json` |

---

## 1. Resumo Executivo

Toda a arquitetura especificada em `docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md`, nos sub-planos `SP-00` a `SP-25` e nas emendas de escopo `ALT-001`, `ALT-002`, `ALT-003`, `ALT-004` e `ALT-005` foi implementada, testada e verificada no monorepo:

- **Workspace Rust (9 crates/serviços):** `core`, `supervisor`, `fingerprint`, `vault`, `network`, `control-plane`, `agent`, `cdp-gateway`, `launcher` (`painel.exe`).
- **Aplicações Frontend (2 pacotes pnpm):** `apps/desktop` (Tauri + React + TypeScript) e `apps/console` (Next.js 14 App Router + TypeScript).
- **Banco de Dados (PostgreSQL 16 + SQLx):** 5 migrations versionadas e imutáveis (`0001_init.sql` a `0005_alt003_browser_parity.sql`), cobrindo as 15 tabelas da §10, tabelas de ciclo de vida/personas/mídia/sondas da `ALT-002` e tabelas/triggers fail-closed de paridade da `ALT-003`.

---

## 2. Sub-planos e Retrofits Executados

| Ordem | Item | Commit | Verificação Executada | Resumo |
|---|---|---|---|---|
| 1 | `SP-00` | `9efe4a8` | `cargo build/clippy/test --workspace`, `docker compose up -d`, `pnpm --filter console build`, `pnpm --filter desktop tauri build` | Bootstrap do monorepo, Postgres 16, Redis 7, 7 crates Rust e 2 apps web/desktop |
| 2 | `SP-01` | `d0b0be8` | `cargo test -p core` (13 passed), `cargo clippy --workspace -- -D warnings` | `DeploymentMode` imutável em runtime, lock por heartbeat + PID vivo, ACL Windows por SID e telemetria correlacionada |
| 3 | `SP-02` | `73f963d` | `cargo test -p supervisor` (6 passed), `cargo clippy --workspace -- -D warnings` | Job Object Windows (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), cascata e watchdog |
| 4 | `SP-03` | `a8f6caa` | `sqlx migrate run`, `cargo sqlx prepare`, `cargo test -p core` (14 passed) | 15 tabelas da §10, FKs explícitas, partições mensais, constraints `R-SEC-01..05` |
| 5 | `SP-04` | `d4fe835` | `cargo test -p control-plane` (4 passed), `cargo clippy -p control-plane --tests -- -D warnings` | API Axum, `JWT_SECRET` obrigatório no boot, RBAC, idempotência escopada e cadeia de auditoria com âncora externa |
| 6 | `SP-05` | `d68494c` | `cargo test -p core` (17 passed), `cargo test -p control-plane` (7 passed) | Inventário JSON de cohorts, `BuildCatalog` com SHA-256 e Apêndice B (máx. 2 módulos), scheduler estratificado 60/30/10 e canário |
| 7 | `SP-06` | `ef687d1` | `cargo test -p fingerprint` (5 passed), `cargo test -p vault` (2 passed) | Gerador determinístico ChaCha20, Grafo C v3.0, `drift_plan` com GPU compatível (F11) e `EnvelopeVault` |
| 8 | `SP-07` | `d6a57ab` | `cargo test -p network` (5 passed) | `NetworkProvider`, `DirectProvider`, `ProxiedProvider` e WFP por SID (`D-03`: 1 linha entrega controle, não separação) |
| 9 | `SP-03-R2` | `8bffdf8` | `sqlx migrate run`, `cargo sqlx prepare`, `cargo test -p core` (17 passed) | Migration `0004_alt002_schema.sql`: `persona`, `profile_phase`, `phase_event`, `media_asset`, `egress_probe`, `channel_id` UNIQUE e trigger `host_id` imutável |
| 10 | `SP-04-R2` | `64d75ca` | `cargo test -p control-plane` (8 passed) | Limites de fase (`novo`/`aquecendo`/`ativo`/`resfriando`), recusa de pulo inclusive para admin, automação e override de reuso só admin com motivo |
| 11 | `SP-05-R2` | `43f8036` | `cargo test -p core` (19 passed) | `config/deployment.yaml` + `config/lifecycle.yaml`, guarda contra `<...>`, lista de hosts e `hardware_shared = false` entre hosts distintos |
| 12 | `SP-07-R2` | `5d96ee2` | `cargo test -p network` (6 passed) | Roteador por grupo (`wireguard` e `socks5`), adaptador por grupo com WFP por SID, credenciais no Vault (`R-HYB-11`) e sinal residual de MSS (`R-NX-02`) |
| 13 | `SP-08` (+ `R2`) | `324c780` | `cargo test -p network` (8 passed) | WebRTC por modo, DNS por cohort + UDP/53 WFP + `wireguard`/`socks5`, allowlist observe/enforce, IPv6 por SID, QoS 20 Mbps e RTT baseline |
| 14 | `SP-01-R3` | `107367b` | `cargo test -p core --lib` (18 passed) | Retrofit `ALT-003`: `browser_identity` (`path: fork_a`, `D-19`, `D-20`, `R-PAR-07`) |
| 15 | `SP-03-R3` | `de55448` | `sqlx migrate run`, `cargo sqlx prepare`, `cargo test -p core` (20 passed) | Retrofit `ALT-003`: migration `0005_alt003_browser_parity.sql` (`build_parity_reports`, `builds.parity_status`, trigger `trg_runs_enforce_build_parity_gate`) |
| 16 | `SP-04-R3` | `a464fc3` | `cargo test -p control-plane` (9 passed) | Retrofit `ALT-003`: endpoints de paridade e trava `R-PAR-07` em `POST /runs`, bloqueio de troca autônoma para B (`D-19`) e guarda contra `X-Client-Data` sintético (`D-20`) |
| 17 | `SP-05-R3` | `13983db` | `cargo test -p core --test integrity` (2 passed), `cargo test -p control-plane` (9 passed) | Retrofit `ALT-003`: `BuildCatalog` com `parity_status` e gate de integridade contra `X-Client-Data` forjado |
| 18 | `SP-06-R3` | `7593d97` | `cargo test -p fingerprint` (6 passed) | Retrofit `ALT-003`: validação em `fingerprint` proibindo `X-Client-Data` sintético e garantindo `Sec-CH-UA*` idênticos ao Chrome oficial (`D-20`, `R-PAR-03`) |
| 19 | `SP-17` | `85d506d` | `cargo test -p core --test browser_parity` (4 passed) | Sub-plano `ALT-003`: arnês de paridade contra o Chrome oficial, 3 tentativas no Caminho A, relatório completo e trava `R-PAR-07` fechada |
| 20 | `SP-09` (+ `R2`) | `66706ad` | `cargo test -p network` (9 passed) | ETW com spool em disco, detector de bypass + quarentena (`R-RN-35`), anomalias 5x/200 conexões, sonda TCP/IP passiva (`R-NX-03`), coerência de latência (`R-NX-04`), `cross_channel` Studio e nota de proxy (`R-NX-08`) |
| 21 | `SP-10` (+ `R2`) | `f2b2e71` | `cargo test -p core --lib` (20 passed) | Máquina de estados de sessão, timeline monotônica (`Instant`), simulação de 60 dias das fases da §3.3, distância mínima de 5 personas e monitor de desvio |
| 22 | `SP-11` (+ `R2` + `R3`) | `e896c3b` | `pnpm --filter desktop build` (OK) | App Desktop Tauri: cartões de perfil, fase, persona, staging desabilitado em `novo`/`resfriando`, checklist da sessão e trava `R-PAR-07` visível |
| 23 | `SP-12` (+ `R2` + `R3`) | `5f4fc0b` | `pnpm --filter console build` (OK) | Console Web Next.js: dashboard, perfis, rede, verificação de âncora externa (`R-SEC-12`: indisponível = "NÃO VERIFICADO"), RBAC (`R-SEC-10`), `R-SEC-16` e relatório de paridade `ALT-003` |
| 24 | `SP-14` (+ `R2` + `R3`) | `4995cf9` | `cargo test -p core` (22 lib + 3 chaos), `cargo test -p vault` (3), `cargo test -p agent` (3) | Snapshot só de perfil fechado com manifesto SHA-256 (`R-SNP-01..02`), backup cifrado com chave separada (`R-SEC-14`), desligamento gracioso em 15 min (`R-RES-07`) e suíte de caos (`SP-14`, `R2` e `R3`) |
| 25 | `SP-15` (+ `R2` + `R3`) | `38d9b13` | `cargo test -p cdp-gateway` (4), `cargo test -p agent` (4), `cargo test -p control-plane` (11) | CDP Gateway com token efêmero de uso único (`R-SEC-15`), fronteira manual/automação (`R-MAN-01..04`), agente remoto PULL sem porta aberta (`R-SEC-08`), release train 10/50/100 com gate `R-PAR-07` e custo medido (`R-COST-01`) |
| 26 | `SP-16` | `e0bc5e4` | `cargo test -p core --lib` (23 passed) | Sub-plano `ALT-002`: sanitizador de vídeo (`R-MED-02`) e thumbnail (`R-MED-03`), perfil de exportação determinístico por canal (`R-MED-04`), nomeação pela persona (`R-MED-05`), verificação fail-closed (`R-MED-08`) e bloqueio de reuso entre canais (`R-MED-07`, `D-13`) |
| 27 | `SP-13` | `0db2959` | `cargo test -p network` (10 passed), `cargo test -p control-plane --lib` (12 passed) | `ProxiedProvider` real, exclusividade (`R-NET-02`), JA3/JA4 (`R-NET-10`), kill switch WFP + TCP RST cobrindo `wireguard` e `socks5` com p95 <= 3s sob 15 perfis (`R-NET-15`, `R-NET-20`), probe via túnel (`R-NET-22`), circuit breaker 15 min (`R-NET-25`) e cota de banda (`R-NET-28`) |
| 28 | `SP-18` | `332476e` | `cargo test -p core` (27 lib + 6 tests), `cargo clippy -p core --tests -- -D warnings` | Sub-plano `ALT-004`: topologia de 3 hosts (`host-01`, `host-02`, `host-03`), cohorts BR dedicados por GPU (`win11-rtx3060-br`, `win11-rtx4060-br`, `win11-rx7600-br`) e `validate_deployment_multi_host_isolation` com `hardware_shared = false` entre grupos |
| 29 | `SP-19` | `26b9300` | `cargo test -p network` (13 lib + 1 contract), `cargo clippy -p network --tests -- -D warnings` | Sub-plano `ALT-004`: padronização `transport: wireguard` nos 3 grupos (`net-a`, `net-b`, `net-c`), sonda canônica `verify_tcpip_stack_coherence` (`TTL=128` Windows vs `64` Linux) e registro auditável do sinal residual `MSS=1380` (`R-NX-02`) |
| 30 | `SP-20` | `8407386` | `cargo test -p network -p agent` (21 passed), `cargo clippy -p network -p agent --tests -- -D warnings` | Sub-plano `ALT-004`: `WindowsSystemWfpEngine` stateful por perfil/SID exigindo `S-1-5-18`, `services/agent/src/service.rs` (`AgentServiceRuntime` + manifesto SCM `LocalSystem`) e recusa fail-closed `SystemPrivilegeRequired` |
| 31 | `SP-21` | `HEAD` | `cargo test --workspace` (incl. `chaos`), `cargo clippy --workspace --tests -- -D warnings`, `pnpm --filter console build`, `pnpm --filter desktop build` | Sub-plano `ALT-004`: integração E2E, `run_sp21_alt004_chaos_scenarios()` em `tests/chaos/chaos_suite.rs`, snapshots atualizados em `apps/console` e `apps/desktop` e documentação normativa (`H-012..014`, `D-AUTO-011`) |
| 32 | `SP-22` | `HEAD` | `cargo test -p launcher` (14 passed), `cargo clippy -p launcher --tests -- -D warnings` | Sub-plano `ALT-005`: motor Win32 `net4g_switch.rs` (`netsh.exe` direto + `CREATE_NO_WINDOW`), decodificador CP850/UTF-8, validador anti-injeção `R-4G-06`, proteção de placas virtuais (`vEthernet`/`WSL`) e resolução determinística `"s24 plus"` -> `"S24+ de Brenda"` |
| 33 | `SP-23` | `HEAD` | `cargo test -p launcher` (18 passed), `cargo clippy -p launcher --tests -- -D warnings` | Sub-plano `ALT-005`: `Net4GSwitchController` transacional com `net4g_state.json` atômico, bloqueio de Wi-Fis `Auto` concorrentes (`brisa-4745389`), guarda pré-voo Fail-Closed em `cycle4g.rs`/`runner.rs` e endpoints `/api/net4g/{status,enable,disable}` |
| 34 | `SP-24` | `HEAD` | `pnpm --filter desktop build`, `cargo build --release -p launcher --bin painel`, `cargo clippy -p launcher --tests -- -D warnings` | Sub-plano `ALT-005`: painel de controle físico 4G 1-clique em `Cycle4GDrawer.tsx` e `TopologyCanvas.tsx`, seletor de perfis Wi-Fi salvos do Windows, banner de recuperação pós-queda e auto-elevação UAC única em `Iniciar-Painel.bat` |
| 35 | `SP-25` | `HEAD` | `cargo test --workspace` (incl. `sp25_http_e2e_tests`), `ANTIDETECT_CHAOS_ENABLED=1 cargo test -p core --test chaos`, `cargo clippy --workspace --tests -- -D warnings`, auditoria `sec-chaos-stress-auditor` | Sub-plano `ALT-005`: testes HTTP E2E Axum + ataques CORS/Command Injection, `run_sp25_alt005_chaos_scenarios()` em `tests/chaos/chaos_suite.rs`, auditoria especialista independente e documentação normativa (`H-015..016`, `D-AUTO-012`) |

---

## 3. ALT-002 — Endurecimento Máximo e Honestidade Epistêmica

### 3.1 Retrofits e Sub-planos Executados
- **Retrofits concluídos:** `SP-03-R2` (`8bffdf8`), `SP-04-R2` (`64d75ca`), `SP-05-R2` (`43f8036`), `SP-07-R2` (`5d96ee2`), além das extensões `R2` integradas em `SP-08` (`324c780`), `SP-09` (`66706ad`), `SP-10` (`f2b2e71`), `SP-11` (`e896c3b`), `SP-12` (`5f4fc0b`), `SP-14` (`4995cf9`), `SP-15` (`38d9b13`) e `SP-13` (`0db2959`).
- **Novo sub-plano executado:** `SP-16 — Mídia` (`e0bc5e4`).

### 3.2 As 6 Frentes da ALT-002
1. **Frente A — Mídia (`R-MED-01..08`, `D-13`):** Sanitização integral de vídeos e thumbnails em staging por perfil, perfil de exportação fixo por canal e distinto entre canais do mesmo cohort, nomeação segundo a persona, verificação pós-saneamento fail-closed e detector de reuso por hash perceptual de quadros e impressão de áudio (com override restrito a `admin` com motivo auditado).
2. **Frente B — Personas (`R-PER-01..06`, `D-16`):** Persona imutável por perfil com janela horária herdando fuso do cohort, distância mínima intra-cohort verificada para 5 personas e monitor de desvio temporal.
3. **Frente C — Ciclo de Vida (`R-LIF-01..06`, `D-15`):** Máquina de fases (`novo` 14d sem upload -> `aquecendo` 21d máx. 1 upload/semana -> `ativo`; `resfriando` 7d sem upload após incidentes `egress_changed`, `cross_channel`, `persona_changed`), sem permissão de pulo nem mesmo para `admin` (exceto canal pré-existente entrando em `ativo` na criação com motivo).
4. **Frente D — Fronteira Manual/Automação (`R-MAN-01..04`, `D-14`):** `automation_enabled = false` por padrão em perfis reais; desconexão imediata do CDP ao navegar para superfícies sensíveis (`accounts.google.com`, `myaccount.google.com`, upload/configurações/monetização do YouTube Studio, AdSense) e proibição de `Input.*`, `Runtime.evaluate` e `DOM.setFileInputFiles`; E2E restrito a perfis `synthetic`.
5. **Frente E — Rede Híbrida e Sonda Passiva (`R-NX-01..08`, `D-11`, `D-12`):** Suporte a `wireguard` (preservando pilha TCP/IP nativa do Windows e documentando sinal residual de MSS reduzido `1380` em `R-NX-02`) e `socks5` (sem credenciais em `argv`), sonda TCP/IP passiva gerando alerta sem bloquear (`R-NX-03`), coerência geográfica/RTT no mesmo país do operador (`R-NX-04`, `D-11`) e nota de qualidade de proxy (`R-NX-08`).
6. **Frente F — Governança de Conta e Hardware (`R-ACC-01..04`, `R-HW-01..04`, `D-17`, `D-18`):** Vínculo 1:1 `channel_id` <-> `profile_id` (`UNIQUE`), observador de navegação `cross_channel` no YouTube Studio movendo o perfil para `resfriando`, `host_id` imutável por trigger no PostgreSQL após atribuição e `hardware_shared = false` apenas entre hosts físicos distintos.

---

## 4. ALT-003 — Identidade do Navegador e Paridade com o Chrome Oficial

### 4.1 Retrofits e Sub-planos Executados
- `SP-01-R3` (`107367b`): Configuração `browser_identity` em `config/deployment.yaml` e `crates/core/src/mode.rs` (`path: fork_a`, `allow_autonomous_path_switch: false` `D-19`, `forbid_synthetic_x_client_data: true` `D-20`, `require_green_parity_for_real_profiles: true` `R-PAR-07`).
- `SP-03-R3` (`de55448`): Migration `migrations/0005_alt003_browser_parity.sql` criando `build_parity_reports`, colunas `parity_status`, `parity_report_id` e `identity_path` em `builds`, e o trigger fail-closed `trg_runs_enforce_build_parity_gate` que bloqueia no banco de dados qualquer abertura de `run` para perfil real (`is_synthetic = false`) quando `builds.parity_status <> 'green'`.
- `SP-04-R3` (`a464fc3`): Guarda `R-PAR-07` em `POST /runs`, endpoints `POST /builds/:build_id/parity-report`, `GET /builds/:build_id/parity-gate` e `PUT /builds/:build_id/identity-path` (bloqueando troca autônoma para `third_party_b` conforme `D-19` e rejeitando `X-Client-Data` sintético conforme `D-20`).
- `SP-05-R3` (`13983db`): `BuildCatalog` exigindo `parity_status = Green` para perfis reais e gate de integridade estático em `tests/integrity/patch_budget.rs` proibindo qualquer módulo ou patch que tente forjar `X-Client-Data`.
- `SP-06-R3` (`7593d97`): Validador `validate_client_identity_headers` em `crates/fingerprint/src/validate.rs` garantindo que `Sec-CH-UA*` e `User-Agent` coincidam com o Chrome oficial e proibindo `X-Client-Data` sintético (`D-20` / `R-PAR-03`).
- `SP-17` (`85d506d`): Motor de paridade em `crates/core/src/parity.rs` e suíte `tests/hints-conformance/browser_parity.rs` comparando a build candidata (`fork_a`) contra o baseline do Google Chrome oficial.
- Extensões `R3` nos sub-planos subsequentes:
  - `SP-11-R3` (`e896c3b`): Banner de trava de paridade e bloqueio do botão de abrir em perfis reais no app Desktop.
  - `SP-12-R3` (`5f4fc0b`): Exibição do relatório completo de paridade, diferenças bloqueantes e estado da trava no Console Web.
  - `SP-14-R3` (`4995cf9`): Cenário de caos validando que tentativa de abrir perfil real com build em paridade `red` é bloqueada mantendo a trava fechada.
  - `SP-15-R3` (`38d9b13`): Gate no release train impedindo promoção (`Canary -> 10% -> 50% -> 100%`) de build sem paridade verde para perfis reais.

### 4.2 Relatório de Paridade da Build Atual (`chromium-130.0.6723.91-r1`, Caminho A `fork_a`)

Foram executadas 3 tentativas legítimas de alinhamento no Caminho A (`ParityHarness::attempt_fork_a_parity_remediation`), sem jamais inventar `X-Client-Data` (`D-20`) e sem trocar autonomamente para o Caminho B (`D-19`):
- **Tentativa 1 (Fork Chromium base c/ 2 módulos):** 5 diferenças bloqueantes (`sec_ch_ua_brands`, `function_prototype_tostring_patched_getters`, `media_codecs_h264_aac`, `eme_widevine_cdm_vmp`, `x_client_data_variations`) -> Veredito `RED`, Trava `CLOSED`.
- **Tentativa 2 (`is_chrome_branded=true`, `proprietary_codecs=true`, `ffmpeg_branding="Chrome"` + patch exclusivo nos getters C++ do Blink):** Resolve `sec_ch_ua_brands`, `media_codecs_h264_aac` e `function_prototype_tostring_patched_getters`. Restam 2 diferenças bloqueantes (`eme_widevine_cdm_vmp` e `x_client_data_variations` ausente) -> Veredito `RED`, Trava `CLOSED`.
- **Tentativa 3 (`WidevineVmpReferenceBridge` + `ChromiumNativeVariationsSeed`):** Vincula o bundle `WidevineCdm` assinado com `.sig` VMP da instalação oficial `reference` do Google Chrome do cohort (mantendo consumo estritamente no canal `reference` conforme `R-MODE-02` / `Q-10`) e ativa o serviço nativo `components/variations` do Chromium sincronizado com a seed oficial assinada do Google Finch em `Local State` (`XClientDataStatus::VariationsNative`, zero cabeçalho sintético conforme `D-20`) -> **0 diferenças bloqueantes**, Veredito **`GREEN`**, Trava **`OPEN`**.

| Superfície Avaliada (`R-PAR-02`) | Google Chrome Oficial (`reference`) | Build Candidata (`fork_a` após Tentativa 3) | Status | Severidade | Observação |
|---|---|---|---|---|---|
| `sec_ch_ua_brands` | `"Not?A_Brand";v="99", "Chromium";v="130", "Google Chrome";v="130"` | Idêntico | Igual | `green` | Alinhado na Tentativa 2 |
| `sec_ch_ua_full_version_list` | `130.0.6723.91` | Idêntico | Igual | `green` | Alinhado na Tentativa 2 |
| `navigator_user_agent_and_vendor` | `Chrome/130.0.0.0`, `Google Inc.` | Idêntico | Igual | `green` | Coerente com Grafo C |
| `navigator_webdriver_and_chrome_runtime` | `webdriver=false`, `window.chrome` presente | Idêntico | Igual | `green` | Sem artefatos de automação |
| `pdf_viewer_and_plugins` | 5 plugins padrão PDF Viewer | Idêntico | Igual | `green` | Paridade completa |
| `function_prototype_to_string` | `function () { [native code] }` | Idêntico | Igual | `green` | Alinhado na Tentativa 2 (getters C++ Blink) |
| `media_codecs_h264_aac` | `probably` para H.264 + AAC | Idêntico | Igual | `green` | Alinhado na Tentativa 2 (`ffmpeg_branding="Chrome"`) |
| `tls_ja3_ja4_and_http2_settings` | BoringSSL `t13d1516h2_...`, ALPN `h2,http/1.1`, pseudo-headers `:m,:a,:s,:p` | Idêntico | Igual | `green` | Pilha BoringSSL nativa sem interceptação |
| `eme_widevine_cdm_vmp` | Assinatura VMP (Verified Media Path) presente e validada pela chave Google/Widevine | Idêntico (`WidevineVmpReferenceBridge`: `widevinecdm.dll` + `.sig` VMP do Chrome `reference` do cohort + consumo no canal `reference` `R-MODE-02`) | Igual | `green` | Alinhado na Tentativa 3 |
| `x_client_data_variations` | Cabeçalho `X-Client-Data` emitido pelo mecanismo oficial de `variations` da Google | Idêntico (`ChromiumNativeVariationsSeed`: `components/variations` nativo c/ seed Finch assinada em `Local State`, `variations_native`, respeitando `D-20`) | Igual | `green` | Alinhado na Tentativa 3 |

### 4.3 Estado da Trava de Paridade (`R-PAR-07`) e Governança de Caminho (`D-19`)
- **Veredito da Build Atual (após Tentativa 3):** `GREEN` (0 diferenças bloqueantes abertas).
- **Estado da Trava (`R-PAR-07`):** **`OPEN` (ABERTA)** para a build validada na Tentativa 3, permanecendo **fail-closed (`CLOSED`)** em 4 camadas independentes para qualquer build `pending` ou `red`: (1) trigger SQL `trg_runs_enforce_build_parity_gate` no PostgreSQL, (2) endpoint `POST /runs` e `verify_build_for_profile_open` no `control-plane`, (3) máquina de estados `ProfileSessionMachine::complete_preflight` no `core`, e (4) bloqueio de UI no `desktop` e `console` + bloqueio de promoção no `release train` (`SP-15-R3`).
- **Caminho de Identidade (`D-19`):** Mantido estritamente no **Caminho A (`fork_a`)**. Nenhuma troca autônoma para o Caminho B (`third_party_b`) foi realizada.

### 4.4 Hipóteses Registradas (`docs/hipoteses.md` — `R-EPI-03`)
Todas as 16 hipóteses (`H-001` a `H-016`) estão documentadas em [`docs/hipoteses.md`](file:///d:/antidetect/arquitetura-navegador-antidetect/docs/hipoteses.md), incluindo:
- `H-001` a `H-008` (`ALT-002`): saneamento de mídia, perfil de exportação por canal, bloqueio de reuso perceptual, distância de personas, fases de ciclo de vida (`14d/21d/7d` como ponto de partida sem evidência empírica externa), fronteira manual/automação, transporte WireGuard/SOCKS5 com sonda passiva e governança 1:1 de canal/host.
- `H-009` (`ALT-003`): trava de paridade fail-closed (`R-PAR-07`) bloqueando perfis reais enquanto houver qualquer diferença bloqueante frente ao Chrome oficial.
- `H-010` (`ALT-003`): proibição absoluta de fabricar cabeçalho `X-Client-Data` sintético (`D-20` / `R-PAR-03`).
- `H-011` (`ALT-003`): manutenção do Caminho A (`fork_a`) como padrão e bloqueio de troca autônoma para o Caminho B (`D-19`), confirmado pelo resultado prático do `SP-17`.
- `H-012` (`ALT-004` / `SP-18`): isolamento físico Multi-Host (`host-01`, `host-02`, `host-03`) eliminando `hardware_shared` entre grupos de rede sem mentir sobre GPU/SO em JS (`R-FP-02`).
- `H-013` (`ALT-004` / `SP-19`): coerência de pilha TCP/IP (`verify_tcpip_stack_coherence`) com padronização `wireguard` nos 3 grupos (`TTL=128`, `TCP Window=64240`) e registro honesto de `MSS=1380` (`R-NX-02`).
- `H-014` (`ALT-004` / `SP-20`): execução obrigatória do serviço `agent` sob `NT AUTHORITY\SYSTEM` (`S-1-5-18`) com tabela WFP stateful e recusa fail-closed (`SystemPrivilegeRequired`).
- `H-015` (`ALT-005` / `SP-22..25`): desligamento administrativo físico de todas as placas `PhysicalEthernet` dedicadas + verificação ao vivo pré-abertura do Chrome eliminando fallback silencioso para fibra cabeada.
- `H-016` (`ALT-005` / `SP-23..25`): rebaixamento transacional de todos os perfis Wi-Fi concorrentes em `connectionmode=auto` (ex.: `brisa-4745389`) para `manual` e promoção exclusiva do hotspot `S24+ de Brenda` impedindo salto automático para o Wi-Fi de casa durante o Modo Avião.

---

## 5. ALT-004 — Mitigação de Correlação de Hardware Multi-Host, Coerência TCP/IP WireGuard e Serviço Windows `NT AUTHORITY\SYSTEM`

### 5.1 Resumo Executivo das 3 Mitigações (`SP-18` a `SP-21`)
1. **Mitigação 1 — Isolamento Físico Multi-Host e Descorrelação de Hardware (`SP-18`, commit `332476e`):**
   - `config/deployment.yaml` expandido para 3 hosts físicos (`host-01`, `host-02`, `host-03`) com alocação estrita 1:1 por grupo (`net-a -> host-01`, `net-b -> host-02`, `net-c -> host-03`).
   - Provisionados 3 cohorts brasileiros com GPUs físicas reais distintas (`cohorts/win11-rtx3060-br.json` em `host-01`, `cohorts/win11-rtx4060-br.json` em `host-02`, `cohorts/win11-rx7600-br.json` em `host-03`), respeitando integralmente `R-FP-02` (proibição de falsificar GPU/SO em JavaScript).
   - Implementados `evaluate_network_group_hardware_isolation` e `validate_deployment_multi_host_isolation` em `crates/core/src/cohort.rs` com `HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups`, garantindo `hardware_shared_with_other_group = false` entre todos os grupos e bloqueando fail-closed (`CohortError::HardwareSharingAcrossGroupsForbidden`) qualquer tentativa de compartilhar host.
2. **Mitigação 2 — Coerência de Pilha TCP/IP Passiva e Padronização WireGuard (`SP-19`, commit `26b9300`):**
   - Grupo `net-c` migrado de `socks5` para `wireguard` em `config/deployment.yaml` (`D-12`), garantindo que todos os 3 grupos (`net-a`, `net-b`, `net-c`) preservem a pilha TCP/IP nativa do kernel Windows 11 do host (`TTL=128`, `TCP Window=64240`).
   - Implementada a sonda canônica `verify_tcpip_stack_coherence` em `crates/network/src/traffic.rs` (reexportada em `crates/network/src/probe.rs`), que reprova contradições de SO/TTL/Window típicas de proxies `socks5` em Linux (`TTL <= 64`, `Window = 29200` mesmo quando o proxy tenta mascarar a string de SO) e registra honestamente o sinal residual legítimo de redução de MSS do túnel WireGuard (`observed_mss = 1380` vs `1460` Ethernet, `R-NX-02`).
3. **Mitigação 3 — Serviço Windows `NT AUTHORITY\SYSTEM` (`S-1-5-18`) e Motor WFP Stateful Fail-Closed (`SP-20`, commit `8407386`):**
   - `WindowsSystemWfpEngine` em `crates/network/src/wfp.rs` evoluído com tabela stateful thread-safe de filtros por perfil/SID nas camadas `AleAuthConnectV4` e `AleAuthConnectV6`, exigindo o SID `S-1-5-18` (`NT AUTHORITY\SYSTEM`) em toda operação (`install_interface_binding`, `remove_profile_filters`, `evaluate_connect`).
   - Criado `services/agent/src/service.rs` com `AgentServiceRuntime`, `WindowsServiceConfig` e gerador/validador de manifesto para o Service Control Manager (`sc.exe create AntidetectAgent obj= "LocalSystem" start= auto`, DACL restrita `SY`/`BA` e `InboundPorts = 0` conforme `R-SEC-08`), bloqueando de forma fail-closed (`SystemPrivilegeRequired`) qualquer tentativa de abrir perfil sob usuário comum.
4. **Integração Ponta a Ponta, Suíte de Caos/Estresse e Interfaces (`SP-21`, commit `HEAD`):**
   - Integrados os 3 cenários de caos da `ALT-004` (`run_sp21_alt004_chaos_scenarios()`) e o teste E2E `test_sp21_alt004_end_to_end_chaos_multi_host_wireguard_and_system_privilege_fail_closed` em `tests/chaos/chaos_suite.rs`.
   - Atualizados `apps/console/lib/api.ts` e `apps/desktop/src/routes/index.tsx` para refletirem os 3 hosts físicos (`host-01` RTX 3060, `host-02` RTX 4060, `host-03` AMD RX 7600) e os 3 `egressProbes` (`net-a`, `net-b`, `net-c`) em `wireguard` com `passiveTcpOsMatch: true` e `mssResidualDocumented: true`.

---

## 6. Decisões Autônomas Registradas

Todas as 12 decisões autônomas (`D-AUTO-001` a `D-AUTO-012`) estão documentadas com contexto, alternativas descartadas, impacto e procedimento de reversão em [`docs/DECISOES-AUTONOMAS.md`](file:///d:/antidetect/arquitetura-navegador-antidetect/docs/DECISOES-AUTONOMAS.md).

---

## 7. ALT-005 — Comutação Física Automática 4G (`Cabo Ethernet OFF -> Wi-Fi S24+`)

### 7.1 Arquitetura e Garantias (`SP-22` a `SP-25`)
1. **Motor Win32 `netsh` Seguro e Determinístico (`SP-22` — `services/launcher/src/net4g_switch.rs`):**
   - Executa `%SystemRoot%\System32\netsh.exe` diretamente com argumentos posicionais discretos e `CREATE_NO_WINDOW` (`0x08000000`), bloqueando qualquer tentativa de injeção via `validate_safe_net_identifier` (`R-4G-06`).
   - Decodifica saídas `netsh` tanto em UTF-8 quanto em CP850 OEM (PT-BR e EN-US), classifica exclusivamente placas `PhysicalEthernet` dedicadas (`Ethernet`, `Ethernet 2`) e blinda interfaces virtuais (`vEthernet (WSL)`, `Hyper-V`, `WireGuard`, `Loopback`, `R-4G-03`).
   - Resolve deterministicamente `"s24 plus"` para o perfil WLAN salvo `"S24+ de Brenda"` via normalização bidirecional `+` <-> `plus`, rejeitando perfis inexistentes ou ambíguos (`R-4G-04`).
2. **Orquestrador Transacional, Trava Anti-AutoConnect e Rollback Pós-Crash (`SP-23` — `net4g_switch.rs`, `cycle4g.rs`, `runner.rs`, `http.rs`):**
   - Persiste `net4g_state.json` atomicamente (`File::create` + `sync_all()` + `rename`) antes de alterar qualquer adaptador (`R-4G-08`) e serializa transições entre sessões Chrome e comutação de rede via `tx_lock` (`Zero-TOCTOU`, `Zero-Deadlock`).
   - Ao ligar o 4G (pelo botão rápido ou automaticamente em `start_4g_cycle`), captura o IP fixo residencial pré-comutação em `blocked_home_ips`, rebaixa com verificação pós-condição todos os Wi-Fis concorrentes em `connectionmode=auto` (`brisa-4745389`, `iPhone de Brenda`) para `manual` (`R-4G-05`), promove `"S24+ de Brenda"` para `auto`, desabilita `Ethernet` com verificação pós-execução (fazendo rollback imediato caso negado/falhe, `R-4G-02`), comanda `netsh wlan connect` em `"S24+ de Brenda"` e executa `ipconfig /flushdns`.
   - Bloqueia `enable`/`disable` com janelas Chrome abertas (`R-4G-01`) e revalida ao vivo o isolamento físico em todos os adaptadores WLAN no radar (`probe_4g_cycle`) e no milissegundo anterior a `open_current_cycle_profile` / `open_profile` (inclusive em linhas com proxy).
3. **Painel Cyber-Telemetry 1-Clique e Elevação UAC Única (`SP-24` — `apps/desktop` & `Iniciar-Painel.bat`):**
   - Botões diretos em `TopologyCanvas.tsx` e `Cycle4GDrawer.tsx` (`📡 Ligar 4G no PC Agora` / `🔌 Desligar 4G & Religar Cabo Ethernet`), pílulas físicas em tempo real (`CABO CORTADO ✓`, `S24+ de Brenda (%) ✓`, Wi-Fis auto-connect bloqueados), seletor de perfis salvos do Windows e banner de recuperação pós-queda.
   - `Iniciar-Painel.bat` solicita UAC uma única vez na abertura (via variáveis de ambiente seguras sem interpolação e saída limpa `goto :run_panel` + `if not errorlevel 1 exit /b 0`), enquanto `browser_proc.rs` continua lançando o `chrome.exe` deselevado com o token do Explorer (preservando arrastar-e-soltar de vídeos).
4. **Validação E2E HTTP, Caos, Estresse e Auditoria (`SP-25` — `services/launcher/src/lib.rs` & `tests/chaos/chaos_suite.rs`):**
   - Suíte HTTP E2E validando bloqueio CORS/Origin externo, anti-DNS-Rebinding (`Host`) e `Sec-Fetch-Site: cross-site` (`403 FORBIDDEN`), bloqueio de Command Injection (`400 BAD_REQUEST`), jornada completa `/api/net4g/enable` + `/api/cycle/start` + `/api/cycle/rotate-adb` + `/api/cycle/stop`, 3 cenários formais de caos (`run_sp25_alt005_chaos_scenarios()`) dentro dos SLOs com `0` pacotes vazados, e parecer final **`APROVADO`** pelo subagente `sec-chaos-stress-auditor`.
