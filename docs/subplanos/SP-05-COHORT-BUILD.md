# SP-05 — Cohort e build registry

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP05` |
| Versão | 1.0 |
| Fase | 1 — Identidade |
| Depende de | SP-04 |
| Bloqueia | SP-06 |
| Tarefas | T-010, T-011, T-012, T-014, T-015 |
| Requisitos | R-COH-01…06, R-BLD-01…04, R-CAN-01…02 |
| Marco | M2 |

---

## 1. Objetivo

Garantir que todo perfil pertence a um cohort coerente e roda um build do catálogo. É o que impede o perfil de se contradizer antes mesmo de abrir.

Um perfil com GPU de datacenter, fuso de Tóquio e fontes de escritório americano se contradiz sem nenhum sinal de fingerprint. O cohort é a primeira linha de defesa, e é mais barato que o validador do SP-06.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-04 concluído | API e RBAC prontos |
| **D-02 decidida** | Fork próprio ou produto de terceiro — define o que o catálogo de builds contém |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/core/cohort.rs` | Validação de inventário: SO, GPU, fontes, fuso |
| `services/control-plane/builds.rs` | Catálogo de builds com checksum |
| `services/control-plane/scheduler.rs` | Distribuição 60/30/10 entre canais |
| `services/control-plane/canary.rs` | Canário permanente com alerta |
| `tests/integrity/` | Gate de orçamento de patch no CI |
| `cohorts/*.json` | Definições de cohort |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-COH-01 | Cohort com SO/GPU/fonte/fuso divergente é marcado `invalid` (F19) |
| R-COH-02 | Todo perfil pertence a exatamente um cohort |
| R-BLD-01 | Build fora do catálogo não abre |
| R-BLD-02 | Build tem checksum verificado antes do uso |
| R-BLD-03 | Build com patch fora da lista falha no CI (F18) |
| R-CAN-01 | Canário permanente roda em paralelo à frota |
| R-CAN-02 | Canário degradado abre incidente apontando o build como suspeito |

---

## 5. Restrições

- Não implemente geração de fingerprint. Isso é SP-06.
- Não implemente o build do Chromium. Só o registro e a validação.
- O gate de integridade lê a lista de módulos permitidos do **Apêndice B** da arquitetura. Não invente a lista.
- Não use distribuição aleatória simples para 60/30/10. Use amostragem estratificada, senão a variância estoura em frota pequena.
- Não permita cohort sem `cohorts/*.json` correspondente.

---

## 6. Critério de aceitação

- [ ] Cohort com SO/GPU/fonte/fuso divergente é marcado `invalid` (F19)
- [ ] Build fora do catálogo não abre (R-BLD-01)
- [ ] Build com patch fora da lista falha no CI (F18)
- [ ] Distribuição 60/30/10 é respeitada em 1000 alocações (teste estatístico)
- [ ] Canário degradado abre incidente apontando o build como suspeito
- [ ] Checksum de build verificado antes do uso

---

## 7. Prompt

```text
Implemente o SP-05 — Cohort e build registry.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seções 4 (Host cohort e templates)
e 5 (Frota de builds) INTEIRAS, e o Apêndice B (módulos permitidos). Leia as
tarefas T-010 a T-015. Leia docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
Garantir que todo perfil pertença a um cohort coerente e rode um build do
catálogo. É a defesa contra o perfil se contradizer.

ENTREGÁVEIS
- crates/core/cohort.rs — validação de inventário (SO, GPU, fontes, fuso)
- services/control-plane/builds.rs — catálogo com checksum
- services/control-plane/scheduler.rs — distribuição 60/30/10 entre canais
- services/control-plane/canary.rs — canário permanente com alerta
- tests/integrity/ — gate de orçamento de patch no CI
- cohorts/*.json — definições de cohort

REQUISITOS CRÍTICOS
- F19 / R-COH-01: cohort com SO/GPU/fonte/fuso divergente é marcado invalid
- R-COH-02: todo perfil pertence a exatamente um cohort
- R-BLD-01: build fora do catálogo não abre
- R-BLD-02: checksum do build verificado antes do uso
- F18 / R-BLD-03: build com patch fora da lista falha no CI
- R-CAN-01: canário permanente roda em paralelo à frota
- R-CAN-02: canário degradado abre incidente com o build como suspeito
- Distribuição 60/30/10 respeitada em 1000 alocações (teste estatístico)

RESTRIÇÕES
- Não implemente geração de fingerprint. Isso é SP-06.
- Não implemente o build do Chromium. Só o registro e a validação.
- O gate de integridade lê a lista de módulos permitidos do Apêndice B da
  arquitetura. Não invente a lista.
- Não use distribuição aleatória simples para 60/30/10. Use amostragem
  estratificada, senão a variância estoura em frota pequena.
- Não permita cohort sem cohorts/*.json correspondente.

CRITÉRIO DE ACEITAÇÃO
- Cohort divergente é marcado invalid
- Build fora do catálogo é rejeitado
- CI falha com patch fora da lista
- Teste estatístico de distribuição passa
- Canário degradado gera incidente
- Checksum verificado antes do uso

Ao terminar, rode cargo test -p core e cargo test -p control-plane e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-04-CONTROL-PLANE.md`](SP-04-CONTROL-PLANE.md) |
| Próximo | [`SP-06-FINGERPRINT.md`](SP-06-FINGERPRINT.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP05` v1.0*
