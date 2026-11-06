# SP-00 — Bootstrap do monorepo

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP00` |
| Versão | 1.0 |
| Fase | 0 — Fundação |
| Depende de | — |
| Bloqueia | SP-01, SP-03 |
| Tarefas | — (pré-requisito de todas) |
| Requisitos | R-MODE-01 |
| Marco | M1 |

---

## 1. Objetivo

Criar o esqueleto do repositório que compila, testa e sobe vazio. Nenhuma lógica de domínio.

Este sub-plano existe para que os seguintes não gastem tempo com configuração. Se ele estiver certo, o agente nunca mais precisa pensar em `Cargo.toml`, `tsconfig` ou CI.

---

## 2. Pré-requisitos

Nada. É o primeiro sub-plano.

Ferramentas necessárias na máquina: Rust estável, Node 20+, pnpm, Docker, Visual Studio Build Tools com C++ (para o Tauri no Windows).

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `Cargo.toml` (workspace) | Membros: `crates/*`, `services/*` |
| `crates/core/` | `lib.rs` + teste trivial |
| `crates/fingerprint/` | `lib.rs` + teste trivial |
| `crates/network/` | `lib.rs` + teste trivial |
| `crates/supervisor/` | `lib.rs` + teste trivial |
| `crates/vault/` | `lib.rs` + teste trivial |
| `services/control-plane/` | `main.rs` que sobe e responde `GET /health` |
| `services/agent/` | `main.rs` que sobe e responde `GET /health` |
| `services/cdp-gateway/` | `main.rs` que sobe e responde `GET /health` |
| `apps/desktop/` | Tauri 2 + React + Vite, janela vazia |
| `apps/console/` | Next.js App Router, página vazia |
| `docker-compose.yml` | Postgres 16, Redis 7 |
| `config/deployment.yaml` | `mode: direct` |
| `.github/workflows/ci.yml` | clippy, test, tsc, build |
| `rust-toolchain.toml` | Versão fixa |
| `.gitignore` | Rust, Node, Tauri, `.env` |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-MODE-01 | O sistema não sobe sem `config/deployment.yaml`. O arquivo já nasce com `mode: direct` |

---

## 5. Restrições

- Não implemente nenhuma regra de negócio. Nenhum struct de domínio além do trivial.
- Não crie tabelas. Isso é SP-03.
- Não configure WFP, ETW ou qualquer API do Windows. Isso é SP-07 em diante.
- Use **pnpm**, não npm nem yarn.
- Não adicione dependência que nenhum sub-plano vá usar. Cada crate começa com o mínimo.

---

## 6. Critério de aceitação

- [ ] `cargo build --workspace` compila
- [ ] `cargo clippy --workspace -- -D warnings` passa
- [ ] `cargo test --workspace` passa
- [ ] `docker compose up -d` sobe Postgres e Redis
- [ ] `pnpm --filter console build` passa
- [ ] `pnpm --filter desktop tauri build` passa
- [ ] CI verde no primeiro push
- [ ] `config/deployment.yaml` existe com `mode: direct`

---

## 7. Prompt

```text
Implemente o SP-00 — Bootstrap do monorepo.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 14 (Stack e estrutura do
repositório) e docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
Criar o esqueleto do repositório descrito na seção 14. Nada de lógica de domínio.
Só o suficiente para que o projeto compile, teste e suba vazio.

ENTREGÁVEIS
- Cargo.toml de workspace com membros crates/* e services/*
- crates/{core,fingerprint,network,supervisor,vault}/ com lib.rs e um teste trivial cada
- services/{control-plane,agent,cdp-gateway}/ com main.rs que sobe e responde GET /health
- apps/desktop/ com Tauri 2 + React + Vite, janela vazia
- apps/console/ com Next.js App Router, página vazia
- docker-compose.yml com Postgres 16 e Redis 7
- config/deployment.yaml com mode: direct
- .github/workflows/ci.yml rodando clippy -D warnings, cargo test, tsc --noEmit, pnpm build
- rust-toolchain.toml com versão fixa
- .gitignore cobrindo Rust, Node, Tauri e .env

RESTRIÇÕES
- Não implemente nenhuma regra de negócio. Nenhum struct de domínio além do trivial.
- Não crie tabelas. Isso é SP-03.
- Não configure WFP, ETW ou qualquer API do Windows. Isso é SP-07 em diante.
- Use pnpm, não npm nem yarn.
- Não adicione dependência que nenhum sub-plano vá usar.

CRITÉRIO DE ACEITAÇÃO
- cargo build --workspace compila
- cargo clippy --workspace -- -D warnings passa
- cargo test --workspace passa
- docker compose up -d sobe os dois serviços
- pnpm --filter console build passa
- pnpm --filter desktop tauri build passa
- config/deployment.yaml existe com mode: direct

Ao terminar, rode os seis comandos acima e reporte a saída de cada um.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | — |
| Próximo | [`SP-01-FUNDACAO.md`](SP-01-FUNDACAO.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP00` v1.0*
