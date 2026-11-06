# SP-14 — Operação: snapshot, backup, desligamento, caos

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP14` |
| Versão | 1.0 |
| Fase | 3 — Operação |
| Depende de | SP-03, SP-04 |
| Bloqueia | — |
| Tarefas | T-043, T-044, T-045, T-054 |
| Requisitos | R-RES-01…08, R-SNP-01…05 |
| Marco | M4 |

---

## 1. Objetivo

O sistema precisa sobreviver a si mesmo: snapshot consistente, backup restaurável, desligamento gracioso e suíte de caos.

Backup que nunca foi restaurado não é backup. Este sub-plano existe para que a primeira restauração não seja durante um incidente.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-03 concluído | Tabelas e partições prontas |
| SP-04 concluído | API e auditoria ancorada |
| Chave de backup separada | R-SEC-14 exige chave distinta da de dados |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/core/snapshot.rs` | Snapshot só com perfil fechado + manifesto |
| `crates/vault/backup.rs` | Backup cifrado com chave separada |
| `services/agent/shutdown.rs` | Encerramento gracioso 15 min antes da janela |
| `tests/chaos/` | Suíte de caos com SLO |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-SNP-01 | Snapshot de diretório vivo é rejeitado |
| R-SNP-02 | Snapshot tem manifesto com checksum por arquivo |
| R-SEC-14 | Backup é ilegível sem a chave de backup |
| R-RES-07 | Desligamento gracioso encerra todos os perfis em 15 min |
| R-RES-08 | Restore verificado por checksum |

---

## 5. Restrições

- Não implemente backup incremental. Só completo, com manifesto.
- A chave de backup é **separada** da chave de dados. Nunca a mesma.
- Não use `tar`/`zip` sem cifra. Use `age` ou equivalente.
- A suíte de caos não pode rodar em produção. Guard por variável de ambiente.
- Não faça snapshot de perfil aberto "com cuidado". Rejeite. A §9 explica por quê.
- Não considere restore bem-sucedido sem verificar checksum do manifesto.

---

## 6. Critério de aceitação

- [ ] Snapshot de diretório vivo é rejeitado (R-SNP-01)
- [ ] Backup é ilegível sem a chave de backup (R-SEC-14)
- [ ] Restore testado e verificado por checksum
- [ ] Desligamento gracioso encerra todos os perfis em 15 min
- [ ] Suíte de caos: matar processo, cortar rede, encher disco — recuperação dentro do SLO
- [ ] Suíte de caos recusa rodar sem a variável de ambiente de habilitação

---

## 7. Prompt

```text
Implemente o SP-14 — Operação.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 9 (antifalhas), seção 12
(segurança, backup) e o Apêndice C (runbooks). Leia as tarefas T-043, T-044,
T-045, T-054. Leia docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
O sistema precisa sobreviver a si mesmo: snapshot consistente, backup
restaurável, desligamento gracioso e suíte de caos.

ENTREGÁVEIS
- crates/core/snapshot.rs — snapshot só com perfil fechado + manifesto
- crates/vault/backup.rs — backup cifrado com chave separada
- services/agent/shutdown.rs — encerramento gracioso 15 min antes da janela
- tests/chaos/ — suíte de caos com SLO

REQUISITOS CRÍTICOS
- R-SNP-01: snapshot de diretório vivo é rejeitado
- R-SNP-02: snapshot tem manifesto com checksum por arquivo
- R-SEC-14: backup ilegível sem a chave de backup
- R-RES-07: desligamento gracioso encerra todos os perfis em 15 min
- R-RES-08: restore verificado por checksum
- Caos: matar processo, cortar rede, encher disco — recuperação dentro do SLO

RESTRIÇÕES
- Não implemente backup incremental. Só completo, com manifesto.
- A chave de backup é SEPARADA da chave de dados. Nunca a mesma.
- Não use tar/zip sem cifra. Use age ou equivalente.
- A suíte de caos não pode rodar em produção. Guard por variável de ambiente.
- Não faça snapshot de perfil aberto "com cuidado". Rejeite. A seção 9 explica.
- Não considere restore bem-sucedido sem verificar checksum do manifesto.

CRITÉRIO DE ACEITAÇÃO
- Snapshot de diretório vivo rejeitado
- Backup ilegível sem a chave
- Restore verificado por checksum
- Desligamento em 15 min
- Caos recupera dentro do SLO
- Caos recusa rodar sem a variável de habilitação

Ao terminar, rode cargo test -p core e cargo test -p vault e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-13-PROXY.md`](SP-13-PROXY.md) |
| Próximo | [`SP-15-AUTOMACAO.md`](SP-15-AUTOMACAO.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP14` v1.0*
