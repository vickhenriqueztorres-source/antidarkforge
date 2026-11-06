# SP-12 — Console web (Next.js)

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP12` |
| Versão | 1.0 |
| Fase | 3 — Operação |
| Depende de | SP-04, SP-09 |
| Bloqueia | SP-15 |
| Tarefas | T-042 |
| Requisitos | R-SEC-01…19 |
| Marco | M4 |

---

## 1. Objetivo

Administração remota: dashboard, perfis, hosts, auditoria de rede e verificação de integridade da auditoria.

A tela mais importante não é o dashboard — é a de verificação de auditoria. É ela que prova que o registro não foi adulterado, comparando com a âncora externa. Sem essa tela, a auditoria é uma promessa.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-04 concluído | API, RBAC e auditoria ancorada |
| SP-09 concluído | `network_events` populado |
| SP-00 concluído | Next.js configurado |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `apps/console/app/(dashboard)/page.tsx` | Visão geral: perfis, hosts, alertas |
| `apps/console/app/(dashboard)/profiles/` | Lista e detalhe |
| `apps/console/app/(dashboard)/network/` | Auditoria de conexões, allowlist, bypass |
| `apps/console/app/(dashboard)/audit/` | Verificação de hash e âncora |
| `apps/console/lib/api.ts` | Cliente tipado do control plane |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-SEC-12 | Verificação de auditoria compara com a âncora externa e mostra o resultado |
| R-SEC-16 | Nenhum domínio de `network_events` aparece em log do servidor |
| R-SEC-10 | `viewer` não vê ações de escrita |
| R-SEC-17 | Rotas protegidas por sessão |

---

## 5. Restrições

- Não use `localStorage` para dados de perfil.
- Não faça `fetch` em `useEffect`. Use Server Components ou SWR.
- Não renderize domínio de `network_events` em HTML que vá para log de erro.
- Não use emoji como ícone.
- Não mostre a tela de auditoria como "verificado" se a âncora externa não respondeu. Indisponível ≠ íntegro.

---

## 6. Critério de aceitação

- [ ] Dashboard mostra perfis ativos, hosts e alertas abertos
- [ ] Auditoria de rede filtra por perfil, domínio, decisão e período
- [ ] Verificação de auditoria compara com a âncora externa e mostra o resultado
- [ ] Nenhum domínio de `network_events` aparece em log do servidor (R-SEC-16)
- [ ] Rotas protegidas por sessão; `viewer` não vê ações de escrita
- [ ] Âncora indisponível aparece como "não verificado", não como "íntegro"

---

## 7. Prompt

```text
Implemente o SP-12 — Console web (Next.js).

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 12 (Segurança) e seção 6.8
(auditoria de conexões). Leia a tarefa T-042. Leia docs/PRD-00-INDICE.md seção 4
(regras gerais).

OBJETIVO
Administração remota: dashboard, perfis, hosts, auditoria de rede e verificação
de integridade da auditoria.

ENTREGÁVEIS
- apps/console/app/(dashboard)/page.tsx — visão geral
- apps/console/app/(dashboard)/profiles/ — lista e detalhe
- apps/console/app/(dashboard)/network/ — auditoria de conexões, allowlist, bypass
- apps/console/app/(dashboard)/audit/ — verificação de hash e âncora
- apps/console/lib/api.ts — cliente tipado

REQUISITOS
- Dashboard mostra perfis ativos, hosts e alertas abertos
- Auditoria de rede filtra por perfil, domínio, decisão e período
- R-SEC-12: verificação de auditoria compara com a âncora externa e mostra o resultado
- R-SEC-16: nenhum domínio de network_events em log do servidor
- R-SEC-10: viewer não vê ações de escrita
- R-SEC-17: rotas protegidas por sessão

RESTRIÇÕES
- Não use localStorage para dados de perfil.
- Não faça fetch em useEffect. Use Server Components ou SWR.
- Não renderize domínio de network_events em HTML que vá para log de erro.
- Não use emoji como ícone.
- Não mostre a tela de auditoria como "verificado" se a âncora externa não
  respondeu. Indisponível != íntegro.

CRITÉRIO DE ACEITAÇÃO
- Dashboard com dados reais
- Filtros de auditoria funcionam
- Verificação de âncora mostra resultado
- viewer não vê ação de escrita
- Âncora indisponível aparece como "não verificado"
- pnpm --filter console build passa

Ao terminar, rode pnpm --filter console build e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-11-DESKTOP.md`](SP-11-DESKTOP.md) |
| Próximo | [`SP-13-PROXY.md`](SP-13-PROXY.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP12` v1.0*
