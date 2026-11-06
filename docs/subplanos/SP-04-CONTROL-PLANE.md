# SP-04 — Control plane: API, RBAC, idempotência

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP04` |
| Versão | 1.0 |
| Fase | 3 — Operação (executado antes, é pré-requisito) |
| Depende de | SP-03 |
| Bloqueia | SP-05, SP-07, SP-11, SP-12, SP-14 |
| Tarefas | T-040, T-041 |
| Requisitos | R-SEC-01…19, R-INT-01…03 |
| Marco | M4 |

---

## 1. Objetivo

A API que tudo consome. Autenticação, autorização por papel, idempotência em escrita e auditoria ancorada.

Este sub-plano é o gargalo do projeto: cinco outros dependem dele. Ele precisa estar certo antes de qualquer UI existir, porque a UI só reflete o que a API permite.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-03 concluído | Tabelas `users`, `roles`, `audit_events` existem |
| Postgres rodando | `docker compose up -d` |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `services/control-plane/main.rs` | Axum, middlewares, graceful shutdown |
| `services/control-plane/auth.rs` | JWT, sessão, expiração |
| `services/control-plane/rbac.rs` | Papéis: `admin`, `operator`, `viewer` |
| `services/control-plane/idempotency.rs` | Chave de idempotência em POST/PUT |
| `services/control-plane/audit.rs` | Registro encadeado + ancoragem externa |
| `services/control-plane/routes/profiles.rs` | CRUD de perfil |
| `services/control-plane/routes/hosts.rs` | Registro de host |
| `services/control-plane/routes/cohorts.rs` | Cohort |
| `services/control-plane/routes/runs.rs` | Ciclo de vida de execução |
| `services/control-plane/routes/network.rs` | Consulta de auditoria de rede |
| `openapi.yaml` | Especificação completa |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-INT-01 | Repetir um POST com a mesma chave devolve a mesma resposta, sem duplicar |
| R-INT-02 | A chave de idempotência tem TTL e é escopada por usuário |
| R-SEC-10 | `viewer` recebe 403 em toda rota de escrita |
| R-SEC-11 | Toda escrita gera linha em `audit_events` com hash encadeado |
| R-SEC-12 | Verificação de auditoria compara com a âncora externa, não só interna |
| R-SEC-15 | Token expira ao fim do `run` |
| R-SEC-16 | `network_events.domain` nunca aparece em log de aplicação |

---

## 5. Restrições

- Não implemente lógica de negócio de perfil. Só CRUD e autorização.
- Não implemente scheduler. Isso é SP-05.
- Não exponha rota sem autenticação, exceto `GET /health`.
- Nenhum segredo em código. O JWT secret vem de variável de ambiente, e o serviço **não sobe** se ela faltar.
- Não use `SELECT *`. Liste as colunas — o `sqlx` precisa disso para verificar tipos.
- Não coloque `profile_id` em rota sem verificar que o chamador tem acesso a ele.

---

## 6. Critério de aceitação

- [ ] Repetir um POST com a mesma chave devolve a mesma resposta, sem duplicar (R-INT-01)
- [ ] `viewer` recebe 403 em toda rota de escrita
- [ ] Toda escrita gera linha em `audit_events` com hash encadeado
- [ ] Verificação de auditoria compara com a âncora externa, não só interna (R-SEC-12)
- [ ] Token expira ao fim do `run` (R-SEC-15)
- [ ] Nenhum endpoint aceita `profile_id` sem verificar acesso
- [ ] `openapi.yaml` valida
- [ ] Serviço não sobe sem `JWT_SECRET`

---

## 7. Prompt

```text
Implemente o SP-04 — Control plane.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 12 (Segurança) INTEIRA e
seção 10 (tabelas audit_events, users, roles). Leia as tarefas T-040 e T-041.
Leia docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
A API central: autenticação, autorização, idempotência e auditoria ancorada.

ENTREGÁVEIS
- services/control-plane/main.rs — Axum, middlewares, graceful shutdown
- services/control-plane/auth.rs — JWT, sessão, expiração
- services/control-plane/rbac.rs — papéis admin, operator, viewer
- services/control-plane/idempotency.rs — chave de idempotência em POST/PUT
- services/control-plane/audit.rs — hash encadeado + ancoragem externa
- services/control-plane/routes/{profiles,hosts,cohorts,runs,network}.rs
- openapi.yaml

REQUISITOS CRÍTICOS
- R-INT-01: repetir POST com a mesma chave devolve a mesma resposta, sem duplicar
- R-INT-02: a chave de idempotência tem TTL e é escopada por usuário
- R-SEC-10: viewer recebe 403 em toda rota de escrita
- R-SEC-11: toda escrita gera linha em audit_events com hash encadeado
- R-SEC-12: verificação de auditoria compara com a âncora externa, não só interna
- R-SEC-15: token expira ao fim do run
- R-SEC-16: network_events.domain NUNCA aparece em log de aplicação
- Toda rota de escrita exige papel operator ou admin

RESTRIÇÕES
- Não implemente lógica de negócio de perfil. Só CRUD e autorização.
- Não implemente scheduler. Isso é SP-05.
- Não exponha rota sem autenticação, exceto GET /health.
- Nenhum segredo em código. JWT secret via variável de ambiente, e o serviço
  NÃO sobe se ela faltar.
- Não use SELECT *. Liste as colunas — o sqlx precisa disso para verificar tipos.
- Não coloque profile_id em rota sem verificar que o chamador tem acesso a ele.

CRITÉRIO DE ACEITAÇÃO
- POST repetido com mesma chave não duplica
- viewer recebe 403 em toda rota de escrita
- Toda escrita gera audit_events com hash encadeado
- Verificação de auditoria detecta adulteração comparando com a âncora
- Token expira ao fim do run
- Serviço não sobe sem JWT_SECRET
- openapi.yaml valida

Ao terminar, rode cargo test -p control-plane e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-03-DADOS.md`](SP-03-DADOS.md) |
| Próximo | [`SP-05-COHORT-BUILD.md`](SP-05-COHORT-BUILD.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP04` v1.0*
