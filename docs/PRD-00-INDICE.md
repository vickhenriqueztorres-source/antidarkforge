# PRD — Índice

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-00` |
| Versão | 1.0 |
| Data | 06/11/2026 |
| Fonte normativa | `docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md` v3.1 |
| Executor | IDE de código com agente (Cursor, Windsurf, Claude Code, Copilot Workspace) |
| Distribuição | Interna — não comercial |

---

## 1. O que é este conjunto

O plano de execução da arquitetura, dividido em documentos separados. A arquitetura diz *o que* o sistema é e *por que*; este conjunto diz *em que ordem* construir e *o que pedir ao agente* em cada etapa.

Ele existe porque a arquitetura tem 2.222 linhas e 200+ requisitos. Pedir "implemente a arquitetura" a um agente produz código plausível e errado. Pedir um sub-plano por vez produz código verificável.

| Documento | Responde |
|---|---|
| `ARQUITETURA-ANTIDETECT-YOUTUBE.md` | O que é, por que, quais requisitos |
| `PRD-00-INDICE.md` (este) | Por onde começar, quais regras valem sempre |
| `PRD-01-PLANO-GERAL.md` | Fases, dependências, marcos, riscos |
| `subplanos/SP-XX-*.md` | O que construir agora, e o prompt para pedir |

---

## 2. Mapa de documentos

### 2.1 Plano

| Documento | Conteúdo |
|---|---|
| [`PRD-01-PLANO-GERAL.md`](PRD-01-PLANO-GERAL.md) | Visão do produto, 6 fases, grafo de dependências, 6 marcos, definição de pronto, riscos, checklist final |

### 2.2 Sub-planos

| # | Documento | Fase | Depende de | Marco |
|---|---|---|---|---|
| 00 | [`SP-00-BOOTSTRAP.md`](subplanos/SP-00-BOOTSTRAP.md) | 0 | — | M1 |
| 01 | [`SP-01-FUNDACAO.md`](subplanos/SP-01-FUNDACAO.md) | 0 | SP-00 | M1 |
| 02 | [`SP-02-SUPERVISOR.md`](subplanos/SP-02-SUPERVISOR.md) | 0 | SP-01 | M1 |
| 03 | [`SP-03-DADOS.md`](subplanos/SP-03-DADOS.md) | 0 | SP-00 | M1 |
| 04 | [`SP-04-CONTROL-PLANE.md`](subplanos/SP-04-CONTROL-PLANE.md) | 3 | SP-03 | M4 |
| 05 | [`SP-05-COHORT-BUILD.md`](subplanos/SP-05-COHORT-BUILD.md) | 1 | SP-04 | M2 |
| 06 | [`SP-06-FINGERPRINT.md`](subplanos/SP-06-FINGERPRINT.md) | 1 | SP-05 | M2 |
| 07 | [`SP-07-REDE-BASE.md`](subplanos/SP-07-REDE-BASE.md) | 2 | SP-04 | M3 |
| 08 | [`SP-08-REDE-POLITICA.md`](subplanos/SP-08-REDE-POLITICA.md) | 2 | SP-07 | M3 |
| 09 | [`SP-09-REDE-AUDITORIA.md`](subplanos/SP-09-REDE-AUDITORIA.md) | 2 | SP-08 | M3 |
| 10 | [`SP-10-SESSAO.md`](subplanos/SP-10-SESSAO.md) | 4 | SP-06, SP-07 | M5 |
| 11 | [`SP-11-DESKTOP.md`](subplanos/SP-11-DESKTOP.md) | 3 | SP-04, SP-07 | M4 |
| 12 | [`SP-12-CONSOLE.md`](subplanos/SP-12-CONSOLE.md) | 3 | SP-04, SP-09 | M4 |
| 13 | [`SP-13-PROXY.md`](subplanos/SP-13-PROXY.md) | 5 | SP-07 | M6 |
| 14 | [`SP-14-OPERACAO.md`](subplanos/SP-14-OPERACAO.md) | 3 | SP-03, SP-04 | M4 |
| 15 | [`SP-15-AUTOMACAO.md`](subplanos/SP-15-AUTOMACAO.md) | 4 | SP-11, SP-12 | M5 |

---

## 3. Ordem de execução

```
SP-00 ──► SP-01 ──► SP-02
  │         │
  │         └──► SP-03 ──► SP-04 ──┬──► SP-05 ──► SP-06 ──┐
  │                                │                      │
  │                                ├──► SP-07 ──► SP-08 ──┼──► SP-09 ──┐
  │                                │                      │            │
  │                                ├──► SP-11 ────────────┘            │
  │                                ├──► SP-12 ◄────────────────────────┘
  │                                └──► SP-14
  │
  └──► SP-10 (após SP-06 e SP-07)
       SP-13 (opcional, após SP-07)
       SP-15 (após SP-11 e SP-12)
```

**Caminho crítico:** SP-00 → SP-01 → SP-03 → SP-04 → SP-07 → SP-08 → SP-09 → SP-12.

**Regra de sequenciamento.** Não pule para um sub-plano cujo "depende de" não está pronto. A arquitetura é explícita: identidade sem isolamento confiável produz vazamento; isolamento sem rede confiável produz exposição de IP.

---

## 4. Regras que valem em todos os sub-planos

Cada sub-plano repete o essencial no próprio prompt. Esta seção é a referência completa.

### 4.1 Linguagem e estrutura

| Regra | Detalhe |
|---|---|
| Rust | Edition 2021, workspace com crates separados por domínio |
| Erros | `thiserror` em bibliotecas, `anyhow` só em binários. **Nunca** `unwrap()` ou `expect()` em caminho de produção |
| SQL | `sqlx` com `query!` verificado em tempo de compilação. Nenhuma query em string concatenada |
| TypeScript | `strict: true`, sem `any`, sem `as` para silenciar erro |
| Nomes | Identificadores em inglês; comentários e mensagens de erro em português |

### 4.2 Disciplina de escopo

| Regra | Detalhe |
|---|---|
| Um sub-plano por sessão | Não peça dois sub-planos no mesmo prompt |
| Não antecipe | Se precisar de algo de um sub-plano futuro, crie a interface e deixe `// TODO(SP-XX):` explícito |
| Não invente requisito | Se algo não está nos documentos, **pergunte** antes de implementar |
| Não refatore fora do escopo | Se encontrar código ruim de outro sub-plano, registre e siga |

### 4.3 Testes

| Regra | Detalhe |
|---|---|
| Unitário | `#[cfg(test)]` em cada módulo com lógica |
| Integração | `tests/` na raiz do crate |
| Contrato | `tests/contract/` para as interfaces entre crates |
| Cobertura | Não é meta numérica. É meta de comportamento: todo requisito `R-*` citado no sub-plano tem teste |

### 4.4 Commits e segredos

Conventional Commits, um commit por entregável. Exemplo: `feat(network): add NetworkProvider trait with Direct and Proxied impls`.

Nenhum segredo em código, em log ou em teste. Tudo via variável de ambiente ou Vault. Se um teste precisa de segredo, use fixture cifrada.

---

## 5. Prompt mestre

Cole isto **uma vez**, no início do projeto, antes do primeiro sub-plano. Ele estabelece o contrato de trabalho. Depois disso, cada sub-plano tem o próprio prompt.

```text
Você vai construir o sistema descrito nos documentos deste repositório:

1. docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md (v3.1) — fonte normativa. Define o que
   o sistema é, os requisitos R-*, o modelo de dados, a camada de rede e os limites.
2. docs/PRD-00-INDICE.md — mapa dos documentos e regras gerais.
3. docs/PRD-01-PLANO-GERAL.md — fases, dependências e marcos.
4. docs/subplanos/SP-XX-*.md — o sub-plano que eu vou indicar.

ANTES DE ESCREVER QUALQUER CÓDIGO:
- Leia a arquitetura inteira. Não pule seções. Ela é a fonte da verdade.
- Leia a seção 4 do PRD-00-INDICE.md (regras gerais).
- Leia o sub-plano indicado, inteiro, incluindo o critério de aceitação.

CONTRATO DE TRABALHO:
- Implemente APENAS o sub-plano indicado. Nada além.
- Se precisar de algo de um sub-plano futuro, crie a interface e deixe
  // TODO(SP-XX): <o que falta> — não implemente.
- Se um requisito estiver ambíguo ou ausente nos documentos, PARE e pergunte.
  Não escolha por conta própria em decisão que afeta segurança ou identidade.
- Todo requisito R-* que o sub-plano cita precisa de teste. Sem teste, não está pronto.
- Nunca use unwrap()/expect() em caminho de produção.
- Nunca coloque segredo em código, log ou teste.

AO TERMINAR CADA SUB-PLANO:
- Rode o comando de verificação indicado no sub-plano.
- Reporte: o que implementou, o que testou, o que ficou como TODO, e o que
  descobriu que contradiz os documentos.

Comece confirmando que leu os documentos e listando, em 5 linhas, o que
entendeu do escopo do projeto. Não escreva código ainda.
```

---

## 6. Como conduzir uma sessão

1. **Abra o sub-plano** e leia o critério de aceitação antes de qualquer coisa.
2. **Cole o prompt** do sub-plano. Se for a primeira sessão, cole o prompt mestre antes.
3. **Deixe o agente terminar** e rodar a verificação. Não interrompa no meio.
4. **Confira o critério de aceitação** item por item. Não aceite "deve funcionar" — exija a saída do comando.
5. **Registre os `// TODO(SP-XX):`** que ficaram. Eles são a dívida real do projeto.
6. **Faça o commit** antes de abrir o próximo sub-plano.

**Sinal de que algo deu errado:** o agente implementou algo que não estava nos entregáveis. Pare, reverta e reforce a restrição de escopo. Código fora de escopo é pior que código ausente, porque parece pronto.

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-00` v1.0*
