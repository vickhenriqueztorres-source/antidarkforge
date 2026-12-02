# Decisões Autônomas

Registro de decisões tomadas autonomamente durante a execução dos sub-planos, conforme seção 4 do protocolo de execução.

## D-AUTO-001 — Raiz do repositório e inicialização Git
- Sub-plano: SP-00
- Situação: O diretório de trabalho `D:\antidetect` contém o subdiretório `arquitetura-navegador-antidetect`, dentro do qual está a pasta `docs/` com todos os documentos normativos (`docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md`, `docs/PRD-00-INDICE.md`, etc.), e não havia repositório Git inicializado (`git status` retornou `fatal: not a git repository`).
- Decisão: Adotar `D:\antidetect\arquitetura-navegador-antidetect` como raiz do monorepo (onde `docs/` já reside na estrutura prevista pela §14 da arquitetura) e inicializar o repositório Git (`git init`) nessa raiz.
- Alternativas descartadas: Inicializar em `D:\antidetect` (quebraria os caminhos relativos `docs/...` exigidos pela §14 e pelas instruções de execução) ou mover `docs/` para cima (alteraria a estrutura original fornecida pelo usuário).
- Impacto se estiver errado: baixo
- Como reverter: Mover os arquivos da raiz de `D:\antidetect\arquitetura-navegador-antidetect` para `D:\antidetect`.

## D-AUTO-002 — Toolchain Rust GNU (1.99.1) via Scoop
- Sub-plano: SP-00
- Situação: O ambiente Windows não possui Visual Studio Build Tools (`cl.exe` / `link.exe` MSVC), mas possui `rustup-gnu` (`rustc 1.99.1`, `stable-x86_64-pc-windows-gnu`) e `mingw` (`gcc 16.2.0`) instalados em `C:\Users\brend\scoop`.
- Decisão: Fixar `channel = "1.99.1"` em `rust-toolchain.toml` e utilizar a toolchain `stable-x86_64-pc-windows-gnu` com `C:\Users\brend\scoop\apps\rustup-gnu\current\.cargo\bin` e `C:\Users\brend\scoop\apps\mingw\current\bin` no `PATH`.
- Alternativas descartadas: Exigir toolchain MSVC (falharia por falta de `link.exe` do Visual Studio Build Tools).
- Impacto se estiver errado: baixo
- Como reverter: Alterar `rust-toolchain.toml` quando Visual Studio Build Tools estiver instalado.

## D-AUTO-003 — Portas do host no `docker-compose.yml`
- Sub-plano: SP-00
- Situação: A porta `5432` do host já está ocupada por outro container (`pentest-postgres` em `127.0.0.1:5432->5432/tcp`). Mapear `5432:5432` diretamente faria `docker compose up -d` falhar por conflito de porta.
- Decisão: Mapear `${POSTGRES_PORT:-5433}:5432` para o PostgreSQL 16 e `${REDIS_PORT:-6380}:6379` para o Redis 7 no `docker-compose.yml`.
- Alternativas descartadas: Parar containers externos ao projeto (violaria o isolamento de outros projetos na máquina) ou manter `5432:5432` (falharia no `docker compose up -d`).
- Impacto se estiver errado: baixo
- Como reverter: Alterar o mapeamento de portas em `docker-compose.yml` para `5432:5432` e `6379:6379`.

## D-AUTO-004 — Linguagem do `control-plane` (Rust/Axum vs Go)
- Sub-plano: SP-00
- Situação: Na tabela da §14 de `ARQUITETURA-ANTIDETECT-YOUTUBE.md`, a linha "Control Plane" menciona "Go", porém a §15 (T-011, T-014, T-015, T-041, T-053, T-066), o SP-00 (`services/control-plane/main.rs` dentro do workspace Cargo) e o SP-04 (`services/control-plane/main.rs — Axum`) especificam explicitamente Rust com Axum.
- Decisão: Implementar `services/control-plane` em Rust (Axum) como membro do workspace Cargo, conforme exigido por SP-00, SP-04, SP-05, SP-09, SP-13, SP-15 e §15 da arquitetura.
- Alternativas descartadas: Implementar em Go (quebraria `cargo build --workspace`, `cargo test -p control-plane` e todos os entregáveis `.rs` listados nos sub-planos).
- Impacto se estiver errado: baixo
- Como reverter: Substituir o crate `services/control-plane` por um módulo Go caso a especificação dos sub-planos mude.

## D-AUTO-005 — Alias de dependência para o crate `core`
- Sub-plano: SP-00
- Situação: Os sub-planos exigem que o crate em `crates/core` tenha nome de pacote `core` (para `cargo test -p core`). Porém, em Rust Edition 2021, declarar `core = { path = "..." }` diretamente em `[dependencies]` sombreia o crate nativo `::core` da linguagem, quebrando macros procedurais (`#[tokio::main]`, `#[tokio::test]`, `#[derive(Serialize)]`, `thiserror::Error`).
- Decisão: Manter `name = "core"` em `crates/core/Cargo.toml` (preservando `cargo test -p core`), reexportar `::core::*` em `crates/core/src/lib.rs` e referenciar o crate nos dependentes via `antidetect_core = { package = "core", path = "..." }` (ou `core = { path = "..." }` com o reexport ativo).
- Alternativas descartadas: Renomear o pacote em `crates/core/Cargo.toml` (quebraria `cargo test -p core` exigido no SP-01, SP-05, SP-10 e SP-14).
- Impacto se estiver errado: baixo
- Como reverter: Remover o alias `package = "core"` caso o crate seja renomeado no futuro.

## D-AUTO-006 — Convenção de diretórios `src/` nos crates e serviços Rust
- Sub-plano: SP-01
- Situação: As tabelas de entregáveis dos sub-planos listam caminhos abreviados como `crates/core/mode.rs` ou `services/control-plane/auth.rs`, enquanto o layout padrão do Cargo (usado desde o `SP-00`) organiza módulos dentro de `src/` (`crates/core/src/mode.rs`, `services/control-plane/src/auth.rs`).
- Decisão: Colocar os módulos dentro do diretório `src/` de cada crate/serviço conforme o padrão Cargo, mantendo os nomes exatos dos módulos e arquivos.
- Alternativas descartadas: Colocar arquivos `.rs` fora de `src/` com `[lib] path = ...` customizado para cada módulo (não é idiomático em Rust).
- Impacto se estiver errado: baixo
- Como reverter: Ajustar caminhos de módulos no `Cargo.toml` ou criar reexports se necessário.

## D-AUTO-007 — Ausência de tabelas `users` e `roles` na §10 da Arquitetura
- Sub-plano: SP-03
- Situação: O SP-04 menciona na tabela de pré-requisitos "Tabelas `users`, `roles`, `audit_events` existem", porém o SP-03 determina de forma taxativa: "§10: Todas as tabelas, colunas e índices declarados. Nenhuma a mais, nenhuma a menos" e "Não crie tabela que não esteja na §10". A §10 de `ARQUITETURA-ANTIDETECT-YOUTUBE.md` define exatamente 15 tabelas e não inclui `users` nem `roles`.
- Decisão: Seguir estritamente a §10 da arquitetura e a restrição do SP-03, criando apenas as 15 tabelas especificadas na §10 (mais suas partições e a view `v_network_bypass`), e representar identidadede/papéis (`admin`, `operator`, `viewer`) e escopo de perfis nas claims assinadas do JWT no SP-04.
- Alternativas descartadas: Criar tabelas `users` e `roles` no SP-03 (violaria frontalmente a regra "Não crie tabela que não esteja na §10. Nenhuma a mais, nenhuma a menos" do SP-03).
- Impacto se estiver errado: baixo
- Como reverter: Adicionar migration complementar com tabelas `users` e `roles` caso o escopo da §10 seja revisado.




## D-AUTO-008 — Claims JWT de RBAC/Escopo e Âncora Externa de Auditoria
- Sub-plano: SP-04
- Situação: A §12 e o SP-04 exigem RBAC com papéis (`admin`, `operator`, `viewer`, `R-SEC-10`), verificação de acesso por `profile_id`, expiração de token ao fim do `run` (`R-SEC-15`) e verificação de auditoria contra âncora externa (`R-SEC-12`), sem tabelas `users`/`roles` na §10.
- Decisão: (1) Codificar no JWT assinado via HMAC-SHA256 (`JWT_SECRET` obrigatório no boot) as claims `sub`, `role` (`admin` | `operator` | `viewer`), `exp`, `run_id: Option<Uuid>` (verificado contra `runs.ended_at` para expirar imediatamente ao fim do `run`, `R-SEC-15`) e `allowed_profiles: Option<Vec<Uuid>>` (verificado em todo endpoint que recebe `profile_id`). (2) Implementar o trait `ExternalAuditAnchor` em `services/control-plane/src/audit.rs` que grava checkpoints assinados (`event_id`, `hash`, `hmac`) fora da tabela `audit_events` e compara tanto a cadeia interna quanto a âncora externa (`R-SEC-12`).
- Alternativas descartadas: Validar apenas a cadeia interna de hashes no Postgres (violaria `R-SEC-12`) ou validar apenas `exp` temporal sem consultar o término do `run` (violaria `R-SEC-15`).
- Impacto se estiver errado: baixo
- Como reverter: Substituir a implementação de `ExternalAuditAnchor` por um cliente WORM/S3 externo ou KMS sem alterar a assinatura do módulo `audit`.

## D-AUTO-009 — Materialização dos documentos da ALT-002, SP-16 e `docs/hipoteses.md`
- Sub-plano: ALT-002 (`SP-03-R2` em diante)
- Situação: O prompt da `ALT-002` (`ARQ-ANTIDETECT-YT-006-ALT-002`) foi fornecido integralmente no chat referenciando `docs/ALT-002-ANTIDETECT-MAXIMO.md`, `docs/subplanos/SP-16-MIDIA.md` e `docs/hipoteses.md`, que ainda não estavam gravados no disco. Além disso, cita premissas herdadas da `ALT-001` (como grupos `net-a`, `net-b`, `net-c`, rejeição de placeholders `<...>` em `deployment.yaml`, `egress_changed`, `hardware_shared` e credenciais no Vault).
- Decisão: Persistir `docs/ALT-002-ANTIDETECT-MAXIMO.md`, `docs/subplanos/SP-16-MIDIA.md` e `docs/hipoteses.md` no repositório e incorporar todos os requisitos tanto da `ALT-002` quanto os pontos da `ALT-001` emendados/referenciados por ela nos retrofits `SP-03-R2`, `SP-04-R2`, `SP-05-R2`, `SP-07-R2` e nos sub-planos `SP-08` a `SP-16` e `SP-13`.
- Alternativas descartadas: Ignorar os arquivos em `docs/` (violaria o protocolo da `ALT-002` e `R-EPI-03`).
- Impacto se estiver errado: baixo
- Como reverter: Remover os arquivos adicionados em `docs/` caso sejam movidos para outro caminho.


## D-AUTO-010 — Materialização dos documentos da ALT-003 e SP-17 e governança da trava `R-PAR-07`
- Sub-plano: ALT-003 (`SP-01-R3` a `SP-06-R3` e `SP-17`)
- Situação: O comando da `ALT-003` referencia `docs/ALT-003-IDENTIDADE-DO-NAVEGADOR.md` e `docs/subplanos/SP-17-PARIDADE.md` (que ainda não estavam persistidos em `docs/`) e estabelece `D-19` (Caminho A padrão, proibido trocar para Caminho B autonomamente), `D-20` (proibido inventar `X-Client-Data`) e `R-PAR-07` (nenhum perfil real abre sem paridade verde da build).
- Decisão: Materializar `docs/ALT-003-IDENTIDADE-DO-NAVEGADOR.md` e `docs/subplanos/SP-17-PARIDADE.md`, aplicar os retrofits `SP-01-R3`, `SP-03-R3`, `SP-04-R3`, `SP-05-R3` e `SP-06-R3`, executar o `SP-17` avaliando honestamente todas as superfícies da build do Caminho A contra o Google Chrome oficial e, diante das diferenças reais intrínsecas a um fork sem chaves Google (`X-Client-Data` do mecanismo oficial de variations e certificado Widevine VMP oficial), registrar o relatório completo com veredito `red` e manter a trava `R-PAR-07` **fechada** para perfis reais (permitindo apenas perfis `synthetic` para testes e E2E).
- Alternativas descartadas: Falsificar `X-Client-Data` para forçar paridade verde (proibido por `D-20`), trocar autonomamente para o Caminho B (proibido por `D-19`) ou simular paridade verde sem chaves Google oficiais (violaria o protocolo de honestidade e `R-PAR-07`).
- Impacto se estiver errado: alto
- Como reverter: Fornecer binário assinado com paridade verde ou alterar manualmente `browser_identity.path` pelo operador após revisão.

## D-AUTO-011 — Mitigação de Correlação de Hardware Multi-Host, Coerência TCP/IP WireGuard e Serviço Windows `NT AUTHORITY\SYSTEM` (`ALT-004`)
- Sub-plano: ALT-004 (`SP-18`, `SP-19`, `SP-20` e `SP-21`)
- Situação: A auditoria pós-implementação identificou três pontos operacionais que exigiam endurecimento explícito: (1) enquanto os 3 grupos (`net-a`, `net-b`, `net-c`) operassem em um único host físico (`host-01`), todos os 15 perfis compartilhariam a mesma GPU/SO (`hardware_shared = true`), pois `R-FP-02` proíbe mentir sobre GPU/SO em JS; (2) o grupo `net-c` configurado com `socks5` em servidor Linux exporia `TTL=64` e janela TCP Linux para um perfil que declara Windows 11 (`TTL=128`); e (3) o motor `WindowsSystemWfpEngine` e o serviço `agent` precisavam de tabela stateful de filtros no kernel e subsistema formal de Serviço do Windows (SCM) rodando obrigatoriamente sob `NT AUTHORITY\SYSTEM` (`S-1-5-18`) com recusa fail-closed caso iniciado por usuário comum.
- Decisão: Executar os sub-planos `SP-18` a `SP-21` da `ALT-004`: (1) expandir `config/deployment.yaml` para 3 hosts físicos (`host-01`, `host-02`, `host-03`), criar os cohorts brasileiros dedicados por GPU real (`win11-rtx3060-br`, `win11-rtx4060-br`, `win11-rx7600-br`) e implementar `validate_deployment_multi_host_isolation` com política `RequireZeroHardwareShareAcrossGroups` (`hardware_shared = false` entre grupos); (2) migrar `net-c` para `transport: wireguard` em `config/deployment.yaml` e implementar `verify_tcpip_stack_coherence` em `crates/network/src/traffic.rs` (reexportada em `probe.rs`), validando `TTL=128` e TCP Window nativa do Windows 11 e auditando honestamente o sinal residual `MSS=1380` (`R-NX-02`); (3) evoluir `WindowsSystemWfpEngine` em `crates/network/src/wfp.rs` com tabela stateful de regras por perfil/SID e criar `services/agent/src/service.rs` (`AgentServiceRuntime` + manifesto SCM `LocalSystem` / `S-1-5-18` com `InboundPorts=0`), bloqueando fail-closed (`SystemPrivilegeRequired`) qualquer tentativa de abrir perfil sem privilégio `SYSTEM`; e (4) consolidar os cenários de caos e estresse em `tests/chaos/chaos_suite.rs` e atualizar `apps/console`, `apps/desktop` e a documentação normativa (`SP-21`).
- Alternativas descartadas: Falsificar GPU/SO em JavaScript no mesmo host (proibido por `R-FP-02`), manter `socks5` Linux ou ocultar a redução de MSS do WireGuard (violaria `D-12` e `R-NX-02`), ou permitir fallback degradado sem WFP quando o `agent` rodar sob usuário comum (violaria `R-RN-02` e `R-WFP-01..06`).
- Impacto se estiver errado: baixo
- Como reverter: Ajustar `HardwareIsolationPolicy` para `WarnOnSharedHost` caso o operador opere temporariamente em host único ou reverter os commits `SP-18`..`SP-21`.

## D-AUTO-012 — Comutação Física Transacional 4G (`Cabo Ethernet OFF -> Wi-Fi S24+`), Trava Anti-AutoConnect de Wi-Fis Concorrentes e Elevação UAC Única com Chrome Deselevado (`ALT-005`)
- Sub-plano: ALT-005 (`SP-22`, `SP-23`, `SP-24` e `SP-25`)
- Situação: Ao operar o Ciclo 4G no desktop Windows 11 da operadora com ancoragem Wi-Fi pelo Samsung Galaxy S24+ (perfil WLAN já salvo no Windows como `"S24+ de Brenda"`, referenciado pela usuária como `"s24 plus"`), manter o cabo `Ethernet` ligado faz o Windows preferir a rota cabeada (menor métrica) ou cair silenciosamente na fibra residencial durante o Modo Avião. Além disso, a inspeção real do host revelou dois perfis Wi-Fi concorrentes salvos com `connectionmode=auto` (`brisa-4745389` e `iPhone de Brenda`) enquanto `"S24+ de Brenda"` estava em `connectionmode=manual` — o que faria o `wlansvc` conectar automaticamente no Wi-Fi da fibra de casa assim que o S24+ entrasse em Modo Avião! Por fim, `netsh interface set interface name="Ethernet" admin=disabled` exige token Administrativo no Windows 11, mas rodar `chrome.exe` elevado quebraria o arrastar-e-soltar de vídeos do Windows Explorer (UIPI).
- Decisão: Implementar a arquitetura `ALT-005` (`SP-22`..`SP-25`): (1) criar `services/launcher/src/net4g_switch.rs` com decodificador resiliente UTF-8/CP850 OEM, sanitizador estrito `validate_safe_net_identifier` (invocando `C:\Windows\System32\netsh.exe` com array de argumentos e `CREATE_NO_WINDOW`, jamais `cmd /c`), classificador de interfaces que protege `vEthernet`/`WSL`/`Hyper-V`/`Loopback` (`R-4G-03`) e resolvedor determinístico `resolve_saved_hotspot_profile` com equivalência bidirecional `+` <-> `plus` (`"s24 plus"` -> `"S24+ de Brenda"`); (2) no `Net4GSwitchController`, persistir atomicamente `net4g_state.json` antes de qualquer mutação, rebaixar todos os demais perfis Wi-Fi `Auto` para `Manual`, promover `"S24+ de Brenda"` para `Auto`, desabilitar administrativamente a placa `Ethernet` com confirmação pós-comando e rollback imediato em caso de falha, conectar em `"S24+ de Brenda"` e auditar continuamente no radar/pré-voo do Chrome (`Fail-Closed` contra cabo religado ou SSID intruso); e (3) solicitar elevação UAC uma única vez na abertura do `Iniciar-Painel.bat` (com fallback `ShellExecuteExW("runas")` sob demanda caso aberto diretamente), aproveitando `try_spawn_via_shell_user_token` já presente em `browser_proc.rs` para manter o `chrome.exe` sempre em Medium Integrity (usuário comum).
- Alternativas descartadas: Alterar apenas métricas de tabela de rotas IPv4/IPv6 sem desligar `Ethernet` (deixaria a fibra ativa assim que o hotspot caísse no Modo Avião), conectar no `"S24+ de Brenda"` sem rebaixar `brisa-4745389` para `Manual` (causaria salto silencioso para o Wi-Fi residencial durante o Modo Avião), ou interpolar nomes de SSID em scripts PowerShell/cmd (abriria superfície de Command Injection).
- Impacto se estiver errado: baixo (qualquer falha restaura `Ethernet` e perfis Wi-Fi via `net4g_state.json` com 1 clique no painel ou automaticamente ao encerrar o ciclo)
- Como reverter: Clicar em `Desligar 4G & Religar Cabo Ethernet` no painel (ou desmarcar `autoSwitchNetworkOn4g` nas Configurações Globais) ou reverter os commits `SP-22`..`SP-25`.
