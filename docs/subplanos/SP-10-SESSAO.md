# SP-10 — Sessão e comportamento

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP10` |
| Versão | 1.0 |
| Fase | 4 — Escala |
| Depende de | SP-06, SP-07 |
| Bloqueia | — |
| Tarefas | — (§8) |
| Requisitos | R-BEH-01…12, R-EPI-01…05 |
| Marco | M5 |

---

## 1. Objetivo

A camada que faz o perfil se comportar como um perfil, não como um processo. Timeline, warm-up, episódios e drift comportamental.

Este sub-plano é o menos crítico para o MVP e o mais fácil de superestimar. Ele melhora a plausibilidade; não resolve detecção. A §17 da arquitetura é explícita sobre esse limite.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-06 concluído | Fingerprint e drift prontos |
| SP-07 concluído | Rede pronta — a timeline registra eventos de rede |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/core/session.rs` | Máquina de estados da sessão |
| `crates/core/timeline.rs` | Registro de eventos com timestamp monotônico |
| `crates/core/warmup.rs` | Sequência de aquecimento |
| `crates/core/episode.rs` | Episódios e intervalos |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-BEH-01 | Sessão tem máquina de estados explícita, sem transição inválida |
| R-BEH-02 | Timeline registra todo evento com `run_id` e timestamp monotônico |
| R-BEH-03 | Warm-up respeita a sequência definida na §8 |
| R-EPI-01 | Episódios respeitam os intervalos mínimos |
| R-EPI-02 | Episódio não pode ser mais curto que o mínimo da §8 |

---

## 5. Restrições

- Não implemente automação de navegação. Isso é SP-15.
- Não simule comportamento humano em escala. A §17 trata dos limites.
- Não invente sequência de warm-up. Está na §8.
- Não use `SystemTime` para timestamp monotônico. Use `Instant`.
- Não silencie transição inválida. Ela é erro, não no-op.

---

## 6. Critério de aceitação

- [ ] Sessão tem máquina de estados explícita, sem transição inválida
- [ ] Timeline registra todo evento com `run_id` e timestamp monotônico
- [ ] Warm-up respeita a sequência definida na §8
- [ ] Episódios respeitam os intervalos mínimos
- [ ] Teste: transição inválida é rejeitada, não silenciada
- [ ] Teste com clock mockado: timestamp nunca retrocede

---

## 7. Prompt

```text
Implemente o SP-10 — Sessão e comportamento.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 8 (Camada comportamental)
INTEIRA. Leia docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
A camada que faz o perfil se comportar como um perfil, não como um processo.

ENTREGÁVEIS
- crates/core/session.rs — máquina de estados da sessão
- crates/core/timeline.rs — registro de eventos com timestamp monotônico
- crates/core/warmup.rs — sequência de aquecimento
- crates/core/episode.rs — episódios e intervalos

REQUISITOS
- R-BEH-01: sessão tem máquina de estados explícita. Transição inválida é erro,
  não no-op.
- R-BEH-02: timeline registra todo evento com run_id e timestamp monotônico
- R-BEH-03: warm-up respeita a sequência da seção 8
- R-EPI-01: episódios respeitam os intervalos mínimos da seção 8
- R-EPI-02: episódio não pode ser mais curto que o mínimo

RESTRIÇÕES
- Não implemente automação de navegação. Isso é SP-15.
- Não simule comportamento humano em escala. A seção 17 trata dos limites.
- Não invente sequência de warm-up. Está na seção 8.
- Não use SystemTime para timestamp monotônico. Use Instant.
- Não silencie transição inválida. Ela é erro, não no-op.

CRITÉRIO DE ACEITAÇÃO
- Transição inválida é rejeitada
- Timeline tem timestamp monotônico (teste com clock mockado)
- Warm-up segue a sequência
- Intervalos de episódio respeitados

Ao terminar, rode cargo test -p core e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-09-REDE-AUDITORIA.md`](SP-09-REDE-AUDITORIA.md) |
| Próximo | [`SP-11-DESKTOP.md`](SP-11-DESKTOP.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP10` v1.0*
