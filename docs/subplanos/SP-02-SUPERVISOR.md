# SP-02 — Supervisor: Job Object, cascata, watchdog

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP02` |
| Versão | 1.0 |
| Fase | 0 — Fundação |
| Depende de | SP-01 |
| Bloqueia | SP-07 (o WFP precisa do SID do processo) |
| Tarefas | T-002, T-006 |
| Requisitos | R-RES-01…08 |
| Marco | M1 |

---

## 1. Objetivo

Garantir que nenhum processo sobreviva ao perfil. Um Job Object por perfil, encerramento em cascata e watchdog que não derruba os vizinhos.

Este é o sub-plano que separa "isolamento" de "isolamento de verdade". Um Job Object global parece funcionar em teste com um perfil e falha em produção com quinze: matar um derruba todos.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-01 concluído | Lock e `data_dir` prontos |
| Privilégio de `SYSTEM` no serviço | Job Object com `KILL_ON_JOB_CLOSE` exige |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/supervisor/launch.rs` | Criação de Job Object **por perfil**, spawn do Chromium dentro dele |
| `crates/supervisor/terminate.rs` | Cascata: `Browser.close` → `WM_CLOSE` → `TerminateProcess` |
| `crates/supervisor/watchdog.rs` | Watchdog por perfil, isolado |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-RES-01 | Um Job Object por perfil. Nunca um global |
| R-RES-02 | Crash do supervisor de um perfil não derruba processos de outro Job |
| R-RES-03 | Encerrar um perfil mata todos os filhos, inclusive netos |
| R-RES-04 | `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` ativo |
| R-RES-05 | Cascata respeita a ordem e o timeout de cada etapa |
| R-RES-06 | O SID do processo é exposto para o WFP usar no SP-07 |

---

## 5. Restrições

- Windows-only. Use `windows-rs`. `cfg(windows)` obrigatório.
- Não implemente abertura de perfil completa (máquina de estados). Isso é SP-04.
- Não implemente rede. Isso é SP-07.
- Não use `TerminateProcess` como primeira opção em nenhum caminho.
- Não compartilhe o `HANDLE` do Job entre perfis. Cada perfil tem o seu, e ele é fechado no encerramento.

---

## 6. Critério de aceitação

- [ ] Crash do supervisor de um perfil não derruba processos de outro Job (R-RES-02)
- [ ] Encerrar um perfil mata todos os filhos, inclusive netos (R-RES-03)
- [ ] Cascata respeita a ordem e o timeout de cada etapa
- [ ] Teste: abrir 5 perfis, matar 1 à força, verificar que os outros 4 seguem vivos
- [ ] Teste: matar o supervisor, verificar que o Job Object ainda encerra os filhos
- [ ] SID do processo acessível por API pública do crate

---

## 7. Prompt

```text
Implemente o SP-02 — Supervisor.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 3 (arquitetura), seção 9
(antifalhas F01, F02) e as tarefas T-002 e T-006 da seção 15. Leia
docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
Garantir que nenhum processo sobreviva ao perfil, e que a falha de um perfil
não afete os outros.

ENTREGÁVEIS
- crates/supervisor/launch.rs
  * um Job Object POR PERFIL (não um global) — R-RES-01 e R-RES-02
  * spawn do Chromium dentro do Job
  * JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE ativo (R-RES-04)
  * associação do SID do processo ao perfil, exposta por API pública, para uso
    posterior pelo WFP no SP-07 (R-RES-06)
- crates/supervisor/terminate.rs
  * cascata em ordem: Browser.close via CDP -> WM_CLOSE -> TerminateProcess
  * timeout por etapa, configurável (R-RES-05)
  * retorna relatório do que foi encerrado em cada etapa
- crates/supervisor/watchdog.rs
  * watchdog por perfil, em thread separada
  * detecta processo morto e libera o lock
  * NUNCA encerra processos de outro perfil

RESTRIÇÕES
- Windows-only. Use windows-rs. cfg(windows) obrigatório.
- Não implemente abertura de perfil completa (máquina de estados). Isso é SP-04.
- Não implemente rede. Isso é SP-07.
- Não use TerminateProcess como primeira opção em nenhum caminho.
- Não compartilhe o HANDLE do Job entre perfis. Cada perfil tem o seu, fechado
  no encerramento.

CRITÉRIO DE ACEITAÇÃO
- Crash do supervisor de um perfil não derruba processos de outro Job
- Encerrar um perfil mata todos os filhos, inclusive netos
- Cascata respeita a ordem e o timeout
- Teste: 5 perfis, matar 1 à força, os outros 4 seguem vivos
- Teste: matar o supervisor, o Job Object ainda encerra os filhos
- SID do processo acessível por API pública do crate

Ao terminar, rode cargo test -p supervisor e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-01-FUNDACAO.md`](SP-01-FUNDACAO.md) |
| Próximo | [`SP-03-DADOS.md`](SP-03-DADOS.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP02` v1.0*
