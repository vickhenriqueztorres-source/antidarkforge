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
