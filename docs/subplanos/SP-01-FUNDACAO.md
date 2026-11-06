# SP-01 — Fundação: modo, lock, data_dir, telemetria

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP01` |
| Versão | 1.0 |
| Fase | 0 — Fundação |
| Depende de | SP-00 |
| Bloqueia | SP-02, SP-03 |
| Tarefas | T-001, T-003, T-004, T-005 |
| Requisitos | R-MODE-01…05, R-LCK-01…05 |
| Marco | M1 |

---

## 1. Objetivo

As quatro invariantes que todo o resto do sistema assume: o sistema sabe em que modo opera, não abre perfil em lock alheio, isola o diretório de dados e correlaciona todo log.

São pequenas em código e grandes em consequência. Um lock mal feito produz dois processos no mesmo `data_dir` — e o perfil se corrompe de forma silenciosa, que é o pior tipo de falha.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-00 concluído | Workspace compilando |
| `config/deployment.yaml` | Já criado no SP-00 com `mode: direct` |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/core/mode.rs` | `DeploymentMode` (`Direct`/`Proxied`), leitura de `config/deployment.yaml`, erro fatal se ausente |
| `crates/core/lock.rs` | Lock por heartbeat, verificação de PID vivo, `SingletonLock` do Chromium |
| `crates/core/profile.rs` | Alocação de `data_dir` com ACL restrita ao SID do serviço |
| `crates/core/telemetry.rs` | Log estruturado com `profile_id`, `run_id`, `build_id` |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-MODE-01 | Sem `config/deployment.yaml`, o binário sai com código ≠ 0 e mensagem clara |
| R-MODE-02 | O modo é lido uma vez, no boot. Não é relido em runtime |
| R-LCK-01 | Um `data_dir` tem no máximo um dono por vez |
| R-LCK-02 | Lock órfão só é reivindicado após 30 s sem heartbeat **e** PID morto |
| R-LCK-03 | `SingletonLock` do Chromium é verificado antes de abrir |
| R-LCK-04 | Lock liberado no encerramento, inclusive em crash do supervisor |

---

## 5. Restrições

- Não implemente spawn de processo. Isso é SP-02.
- Não crie tabelas. Isso é SP-03.
- Não use `unwrap()`/`expect()` fora de teste.
- A ACL é Windows-only: use `cfg(windows)` e deixe o caminho não-Windows retornando erro explícito `"unsupported platform"`.
- Não use `std::fs::canonicalize` para comparar caminhos de `data_dir` — no Windows ele resolve para `\\?\` e quebra a comparação. Normalize você mesmo.

---

## 6. Critério de aceitação

- [ ] Sem `config/deployment.yaml`, o binário sai com código ≠ 0 e mensagem clara (R-MODE-01)
- [ ] Lock órfão só é reivindicado após 30 s sem heartbeat **e** PID morto (R-LCK-02)
- [ ] `data_dir` de um perfil não é acessível por outro SID (teste com ACL)
- [ ] Toda linha de log tem os três campos de correlação
- [ ] Teste de concorrência: 10 threads tentando o mesmo lock, exatamente 1 vence
- [ ] `SingletonLock` do Chromium detectado e recusado

---

## 7. Prompt

```text
Implemente o SP-01 — Fundação.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seções 1.5 (modos), 3 (arquitetura)
e 9 (antifalhas, F01 e F02). Leia docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
Implementar as quatro invariantes que todo o resto do sistema assume.

ENTREGÁVEIS
- crates/core/mode.rs
  * enum DeploymentMode { Direct, Proxied }
  * leitura de config/deployment.yaml
  * se o arquivo não existir ou o modo for inválido: erro fatal, exit code != 0,
    mensagem explícita. O sistema NÃO sobe sem modo (R-MODE-01).
  * o modo é lido uma vez, no boot. Não é relido em runtime (R-MODE-02).
- crates/core/lock.rs
  * lock por heartbeat com TTL de 30 s
  * reivindicação de lock órfão exige TTL expirado E PID morto (R-LCK-02)
  * verificação de SingletonLock do Chromium no data_dir (R-LCK-03)
  * liberação no encerramento, inclusive em crash do supervisor (R-LCK-04)
  * teste de concorrência: 10 threads, exatamente 1 vence
- crates/core/profile.rs
  * alocação de data_dir por perfil
  * ACL restrita ao SID do serviço (Windows), usando windows-rs
  * teste que verifica que outro SID recebe acesso negado
- crates/core/telemetry.rs
  * log estruturado JSON com profile_id, run_id, build_id em toda linha
  * integração com tracing

RESTRIÇÕES
- Não implemente spawn de processo. Isso é SP-02.
- Não crie tabelas. Isso é SP-03.
- Não use unwrap()/expect() fora de teste.
- A ACL é Windows-only: use cfg(windows) e deixe o caminho não-Windows
  retornando erro explícito "unsupported platform".
- Não use std::fs::canonicalize para comparar caminhos de data_dir: no Windows
  ele resolve para \\?\ e quebra a comparação. Normalize você mesmo.

CRITÉRIO DE ACEITAÇÃO
- Sem config/deployment.yaml o binário sai com código != 0
- Lock órfão só é reivindicado após 30 s E PID morto
- data_dir de um perfil não é acessível por outro SID
- Toda linha de log tem os três campos de correlação
- Teste de concorrência do lock passa
- SingletonLock do Chromium é detectado e recusado

Ao terminar, rode cargo test -p core e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-00-BOOTSTRAP.md`](SP-00-BOOTSTRAP.md) |
| Próximo | [`SP-02-SUPERVISOR.md`](SP-02-SUPERVISOR.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP01` v1.0*
