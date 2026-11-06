# SP-03 — Modelo de dados e migrations

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP03` |
| Versão | 1.0 |
| Fase | 0 — Fundação |
| Depende de | SP-00 |
| Bloqueia | SP-04, SP-14 |
| Tarefas | — (§10) |
| Requisitos | §10 (DDL completo), R-SEC-01…15 |
| Marco | M1 |

---

## 1. Objetivo

Materializar a §10 inteira em migrations SQLx. É a fundação de todo o resto — e a parte mais fácil de errar por omissão.

O erro clássico aqui é criar as tabelas e esquecer as constraints. Uma tabela sem `ON DELETE` explícito, ou sem a regra de `interface_id` obrigatório, produz dados inválidos que só aparecem três sub-planos depois.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-00 concluído | Workspace e `docker-compose.yml` com Postgres |
| Postgres rodando | `docker compose up -d` |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `migrations/0001_init.sql` | Todas as tabelas da §10, na ordem de dependência de FK |
| `migrations/0002_indexes.sql` | Todos os índices da §10 |
| `migrations/0003_partitions.sql` | Partição mensal de `network_events` |
| `crates/core/db.rs` | Pool, `sqlx::migrate!`, health check |
| `tests/constraints.rs` | Testes de constraint e de regra de negócio no banco |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| §10 | Todas as tabelas, colunas e índices declarados. Nenhuma a mais, nenhuma a menos |
| R-SEC-01 | `profiles.interface_id` obrigatório quando o host tem >1 interface ativa |
| R-SEC-02 | `allowlist_entries.mode = 'enforce'` exige `approved_by` não nulo |
| R-SEC-03 | `network_events` com `run_id IS NULL` é bypass por definição |
| R-SEC-04 | `audit_events.hash` encadeia o hash anterior |
| R-SEC-05 | `traffic_daily` é derivada e reconstruível |

---

## 5. Restrições

- Não crie tabela que não esteja na §10.
- Não adicione coluna "por precaução".
- Toda FK precisa de `ON DELETE` explícito. Nenhum default implícito.
- Use tipos nativos: `INET` para IP, `TIMESTAMPTZ` para tempo, `JSONB` só onde a §10 usa `JSONB`.
- Não use `SERIAL`. Use `BIGINT GENERATED ALWAYS AS IDENTITY` ou UUID, conforme a §10.
- Não crie trigger para regra que pode ser `CHECK`. Trigger esconde a regra.

---

## 6. Critério de aceitação

- [ ] `sqlx migrate run` cria todas as tabelas da §10 sem erro
- [ ] Toda FK tem `ON DELETE` explícito
- [ ] `network_events` é particionada por mês
- [ ] `profiles.interface_id` é obrigatório quando o host tem >1 interface (R-SEC-01)
- [ ] `allowlist_entries.mode = 'enforce'` exige `approved_by` não nulo (R-SEC-02)
- [ ] View `v_network_bypass` expõe linhas com `run_id IS NULL`
- [ ] Teste: deletar um `profile` com `runs` associados falha ou cascateia conforme declarado
- [ ] `cargo sqlx prepare` roda sem erro

---

## 7. Prompt

```text
Implemente o SP-03 — Modelo de dados e migrations.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 10 (Modelo de dados) INTEIRA.
Ela tem o DDL completo, os índices e as regras. Não invente tabela nem coluna.
Leia docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
Materializar a seção 10 em migrations SQLx, com as constraints e as regras de
negócio que o documento declara.

ENTREGÁVEIS
- migrations/0001_init.sql — todas as tabelas, na ordem de dependência de FK
- migrations/0002_indexes.sql — todos os índices declarados
- migrations/0003_partitions.sql — partição mensal de network_events
- crates/core/db.rs — pool, sqlx::migrate!, health check
- tests/constraints.rs — testes de constraint

REGRAS QUE PRECISAM VIRAR CONSTRAINT OU TESTE
- profiles.interface_id é obrigatório quando o host tem mais de uma interface
  ativa (R-SEC-01)
- allowlist_entries.mode = 'enforce' exige approved_by não nulo (R-SEC-02)
- network_events com run_id IS NULL é bypass por definição (R-SEC-03) — crie uma
  view v_network_bypass que exponha essas linhas
- audit_events.hash encadeia o hash anterior (R-SEC-04)
- traffic_daily é derivada de network_events e reconstruível (R-SEC-05)

RESTRIÇÕES
- Não crie tabela que não esteja na seção 10.
- Não adicione coluna "por precaução".
- Toda FK precisa de ON DELETE explícito. Nenhum default implícito.
- Use tipos nativos: INET para IP, TIMESTAMPTZ para tempo, JSONB só onde a
  seção 10 usa JSONB.
- Não use SERIAL. Use BIGINT GENERATED ALWAYS AS IDENTITY ou UUID, conforme a
  seção 10.
- Não crie trigger para regra que pode ser CHECK. Trigger esconde a regra.

CRITÉRIO DE ACEITAÇÃO
- sqlx migrate run cria tudo sem erro
- Toda FK tem ON DELETE explícito
- network_events é particionada por mês
- Os testes de constraint passam
- View v_network_bypass existe e expõe run_id IS NULL
- cargo sqlx prepare roda sem erro

Ao terminar, rode sqlx migrate run, cargo sqlx prepare e cargo test e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-02-SUPERVISOR.md`](SP-02-SUPERVISOR.md) |
| Próximo | [`SP-04-CONTROL-PLANE.md`](SP-04-CONTROL-PLANE.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP03` v1.0*
