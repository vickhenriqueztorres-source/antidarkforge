# SP-15 — Automação: CDP gateway, Playwright, release train

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP15` |
| Versão | 1.0 |
| Fase | 4 — Escala |
| Depende de | SP-11, SP-12 |
| Bloqueia | — |
| Tarefas | T-050…T-053 |
| Requisitos | R-CAP-01…04, R-COST-01…02 |
| Marco | M5 |

---

## 1. Objetivo

Automação controlada e escala. Token efêmero no CDP, integração com Playwright e release train com rollout progressivo.

O ponto crítico é o token. Um CDP aberto é um navegador controlável por qualquer processo local — inclusive por um perfil vizinho. O gateway existe para que isso não aconteça.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-11 concluído | App desktop funcional |
| SP-12 concluído | Console com sessão e RBAC |
| SP-04 concluído | Emissão de token |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `services/cdp-gateway/` | Proxy autenticado do CDP com token efêmero |
| `apps/console/lib/automation.ts` | Integração Playwright/Puppeteer |
| `services/agent/pull.rs` | Agente remoto com pull de tarefas |
| `services/control-plane/release.rs` | Release train com rollout 10/50/100 |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-SEC-15 | Sem token, sem controle do CDP; token expira ao fim do `run` |
| R-SEC-08 | Nenhuma porta de entrada exposta no agente |
| R-CAP-01 | Sessão abre, executa e encerra via Playwright |
| R-CAP-02 | Lag máximo de 1 release |
| R-CAP-03 | Rollout 10/50/100 respeitado |
| R-COST-01 | Custo por perfil medido, não estimado |

---

## 5. Restrições

- O agente faz **pull**. Nunca escuta porta. Isso é R-SEC-08.
- O token do CDP é efêmero e de uso único. Não reutilize.
- Não implemente automação de comportamento humano. Só controle do navegador.
- Não exponha o CDP diretamente. Sempre pelo gateway.
- Não use token de longa duração "para simplificar". R-SEC-15 proíbe.
- Não faça rollout 100% direto. O 10/50/100 existe para conter regressão.

---

## 6. Critério de aceitação

- [ ] Sem token, sem controle do CDP (R-SEC-15)
- [ ] Token expira ao fim do `run`
- [ ] Nenhuma porta de entrada exposta no agente (R-SEC-08)
- [ ] Sessão abre, executa e encerra via Playwright
- [ ] Lag máximo de 1 release; rollout 10/50/100 respeitado
- [ ] `netstat` no host do agente não mostra porta de escuta do agente

---

## 7. Prompt

```text
Implemente o SP-15 — Automação.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 12 (Segurança, token efêmero),
seção 13 (Capacidade e custo) e seção 5 (release train). Leia as tarefas T-050
a T-053. Leia docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
Automação controlada e escala: token efêmero no CDP, integração com Playwright
e release train com rollout progressivo.

ENTREGÁVEIS
- services/cdp-gateway/ — proxy autenticado do CDP com token efêmero
- apps/console/lib/automation.ts — integração Playwright/Puppeteer
- services/agent/pull.rs — agente remoto com pull de tarefas
- services/control-plane/release.rs — release train com rollout 10/50/100

REQUISITOS CRÍTICOS
- R-SEC-15: sem token, sem controle do CDP; token expira ao fim do run
- R-SEC-08: nenhuma porta de entrada exposta no agente
- R-CAP-01: sessão abre, executa e encerra via Playwright
- R-CAP-02: lag máximo de 1 release
- R-CAP-03: rollout 10/50/100 respeitado
- R-COST-01: custo por perfil medido, não estimado

RESTRIÇÕES
- O agente faz PULL. Nunca escuta porta. Isso é R-SEC-08.
- O token do CDP é efêmero e de uso único. Não reutilize.
- Não implemente automação de comportamento humano. Só controle do navegador.
- Não exponha o CDP diretamente. Sempre pelo gateway.
- Não use token de longa duração "para simplificar". R-SEC-15 proíbe.
- Não faça rollout 100% direto. O 10/50/100 existe para conter regressão.

CRITÉRIO DE ACEITAÇÃO
- Sem token, CDP inacessível
- Token expira no fim do run
- Agente sem porta aberta (verificar com netstat)
- Playwright abre, executa e encerra
- Rollout 10/50/100 respeitado
- Custo por perfil medido

Ao terminar, rode cargo test -p cdp-gateway e pnpm --filter console build e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-14-OPERACAO.md`](SP-14-OPERACAO.md) |
| Próximo | — |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP15` v1.0*
