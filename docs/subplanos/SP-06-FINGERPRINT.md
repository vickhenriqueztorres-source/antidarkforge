# SP-06 — Fingerprint: gerador, validador, drift, vault

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP06` |
| Versão | 1.0 |
| Fase | 1 — Identidade |
| Depende de | SP-05 |
| Bloqueia | SP-10 |
| Tarefas | T-030, T-031, T-034, T-035, T-036 |
| Requisitos | R-FP-01…19, R-DRV-01…03 |
| Marco | M2 |

---

## 1. Objetivo

O coração da identidade. Gerar fingerprint determinístico por seed, validar coerência pelo grafo `C`, planejar drift e cifrar a seed.

Este é o sub-plano com maior densidade de requisitos do projeto — 22 no total. Ele também é o mais fácil de "passar nos testes e estar errado", porque a coerência é uma propriedade do conjunto, não de cada campo.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-05 concluído | Cohort e build definidos |
| Grafo `C` da §7 | As 3 regras de coerência estão lá, não invente |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/fingerprint/generate.rs` | Gerador determinístico por seed |
| `crates/fingerprint/validate.rs` | Grafo `C` versionado com as 3 regras |
| `crates/fingerprint/drift.rs` | `drift_plan` com janela e evento |
| `crates/vault/` | Envelope encryption da seed e do payload |
| `tests/fingerprint-regression/` | Dissimilaridade `L_inter` e `L_intra` |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-FP-01 | Mesma seed ⇒ mesmo checksum, em 100 execuções |
| R-FP-03 | Só sinais variáveis são gerados. Constantes vêm do cohort |
| R-FP-10 | 100% dos perfis aprovados em pré-voo pelo validador |
| R-FP-11 | Mudança de fingerprint sem evento registrado é incidente (F11) |
| R-DRV-01 | Drift tem janela e evento associado |
| R-DRV-02 | Drift não pode alterar sinal constante |
| R-SEC-05 | Seed nunca em claro no banco, no log ou na API |

---

## 5. Restrições

- Não implemente o patch do Chromium. Isso é T-032, fora deste sub-plano.
- Não invente regra de coerência. As 3 regras estão na §7.
- A seed **nunca** sai do vault em claro. A API devolve só o checksum.
- Não use `rand::thread_rng` para geração determinística. Use ChaCha20 semeado.
- Não valide campo a campo. A validação é sobre o grafo — um campo válido isolado pode ser incoerente no conjunto.
- Não guarde a seed em `data_dir` do perfil. Ela vive no vault.

---

## 6. Critério de aceitação

- [ ] Mesma seed ⇒ mesmo checksum, em 100 execuções (R-FP-01)
- [ ] 100% dos perfis aprovados em pré-voo pelo validador (R-FP-10)
- [ ] Mudança de fingerprint sem evento registrado é incidente (F11)
- [ ] Seed nunca aparece em claro no banco, no log ou na API (R-SEC-05)
- [ ] `L_inter` e `L_intra` respeitados no teste de dissimilaridade
- [ ] Nenhum sinal constante é gerado — só os variáveis (R-FP-03)
- [ ] Drift não altera sinal constante (R-DRV-02)

---

## 7. Prompt

```text
Implemente o SP-06 — Fingerprint.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 7 (Camada de fingerprint)
INTEIRA. Ela define o grafo C, as 3 regras de coerência, os sinais variáveis e
os constantes. Leia as tarefas T-030, T-031, T-034, T-035, T-036. Leia
docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
Gerar fingerprint determinístico por seed, validar coerência, planejar drift e
cifrar a seed.

ENTREGÁVEIS
- crates/fingerprint/generate.rs — gerador determinístico por seed
- crates/fingerprint/validate.rs — grafo C versionado com as 3 regras
- crates/fingerprint/drift.rs — drift_plan com janela e evento
- crates/vault/ — envelope encryption da seed e do payload
- tests/fingerprint-regression/ — dissimilaridade L_inter e L_intra

REQUISITOS CRÍTICOS
- R-FP-01: mesma seed => mesmo checksum, em 100 execuções
- R-FP-03: só sinais variáveis são gerados. Sinais constantes vêm do cohort
- R-FP-10: 100% dos perfis aprovados em pré-voo pelo validador
- R-FP-11 / F11: mudança de fingerprint sem evento registrado é incidente
- R-DRV-01: drift tem janela e evento associado
- R-DRV-02: drift não pode alterar sinal constante
- R-SEC-05: seed nunca em claro no banco, no log ou na API
- L_inter e L_intra respeitados no teste de dissimilaridade

RESTRIÇÕES
- Não implemente o patch do Chromium. Isso é T-032, fora deste sub-plano.
- Não invente regra de coerência. As 3 regras estão na seção 7.
- A seed NUNCA sai do vault em claro. A API devolve só o checksum.
- Não use rand::thread_rng para geração determinística. Use ChaCha20 semeado.
- Não valide campo a campo. A validação é sobre o grafo — um campo válido
  isolado pode ser incoerente no conjunto.
- Não guarde a seed em data_dir do perfil. Ela vive no vault.

CRITÉRIO DE ACEITAÇÃO
- Mesma seed => mesmo checksum em 100 execuções
- 100% dos perfis aprovados em pré-voo
- Drift sem evento é detectado como incidente
- Drift não altera sinal constante
- Seed não aparece em claro em nenhum artefato
- Teste de dissimilaridade passa nos dois limiares

Ao terminar, rode cargo test -p fingerprint e cargo test -p vault e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-05-COHORT-BUILD.md`](SP-05-COHORT-BUILD.md) |
| Próximo | [`SP-07-REDE-BASE.md`](SP-07-REDE-BASE.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP06` v1.0*
