# SP-11 — App desktop (Tauri)

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP11` |
| Versão | 1.0 |
| Fase | 3 — Operação |
| Depende de | SP-04, SP-07 |
| Bloqueia | SP-15 |
| Tarefas | T-042 |
| Requisitos | R-SCP-01, R-SHT-01…06 |
| Marco | M4 |

---

## 1. Objetivo

O operador não usa CLI. Listar, abrir, encerrar e ver saúde — com o estado de rede visível.

A parte difícil não é a tela. É mostrar o estado de rede de forma que o operador perceba quando algo está errado antes de abrir o perfil. Um perfil com interface sem link precisa parecer diferente de um perfil saudável, não igual.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-04 concluído | API e RBAC prontos |
| SP-07 concluído | Estado de rede disponível |
| SP-00 concluído | Tauri configurado |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `apps/desktop/src/routes/` | Perfis, hosts, saúde |
| `apps/desktop/src/components/ProfileCard.tsx` | Estado, interface, allowlist, alertas |
| `apps/desktop/src/components/NetworkStatus.tsx` | Modo, interface, IP de saída, conexões |
| `apps/desktop/src/lib/api.ts` | Cliente do control plane |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-SCP-01 | Operador lista, abre e encerra perfil sem CLI |
| R-SHT-01 | Estado de rede visível: modo, interface, IP de saída |
| R-SHT-02 | Alerta de bypass aparece na UI em ≤ 5 s |
| R-SHT-03 | Nenhuma ação destrutiva sem confirmação |
| R-SHT-04 | Acessível por teclado; contraste WCAG AA |

---

## 5. Restrições

- Não implemente lógica de negócio no frontend. Tudo vem da API.
- Não use `localStorage` para estado de perfil. O estado vive no banco.
- Não crie componente de UI do zero se o projeto já tem design system.
- Não use emoji como ícone.
- Não mostre "saudável" quando o health probe não respondeu. Ausência de dado não é dado bom.

---

## 6. Critério de aceitação

- [ ] Operador lista, abre e encerra perfil sem CLI
- [ ] Estado de rede visível: modo, interface, IP de saída
- [ ] Alerta de bypass aparece na UI em ≤ 5 s
- [ ] Nenhuma ação destrutiva sem confirmação
- [ ] Acessível por teclado; contraste conforme WCAG AA
- [ ] Perfil com interface sem link aparece como não-saudável

---

## 7. Prompt

```text
Implemente o SP-11 — App desktop (Tauri).

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 3 (arquitetura), seção 6.0
(modos de rede) e a tarefa T-042. Leia docs/PRD-00-INDICE.md seção 4 (regras
gerais).

OBJETIVO
O operador não usa CLI. Listar, abrir, encerrar e ver saúde, com o estado de
rede visível.

ENTREGÁVEIS
- apps/desktop/src/routes/ — perfis, hosts, saúde
- apps/desktop/src/components/ProfileCard.tsx — estado, interface, allowlist, alertas
- apps/desktop/src/components/NetworkStatus.tsx — modo, interface, IP de saída, conexões
- apps/desktop/src/lib/api.ts — cliente do control plane

REQUISITOS
- R-SCP-01: operador lista, abre e encerra perfil sem CLI
- R-SHT-01: estado de rede visível: modo, interface, IP de saída
- R-SHT-02: alerta de bypass aparece na UI em até 5 s
- R-SHT-03: nenhuma ação destrutiva sem confirmação explícita
- R-SHT-04: acessível por teclado; contraste WCAG AA

RESTRIÇÕES
- Não implemente lógica de negócio no frontend. Tudo vem da API.
- Não use localStorage para estado de perfil. O estado vive no banco.
- Não crie componente de UI do zero se o projeto já tem design system.
- Não use emoji como ícone.
- Não mostre "saudável" quando o health probe não respondeu. Ausência de dado
  não é dado bom.

CRITÉRIO DE ACEITAÇÃO
- Abrir e encerrar perfil pela UI funciona
- Estado de rede visível e correto
- Alerta de bypass aparece em até 5 s
- Ação destrutiva pede confirmação
- Navegação por teclado funciona
- Perfil com interface sem link aparece como não-saudável

Ao terminar, rode pnpm --filter desktop build e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-10-SESSAO.md`](SP-10-SESSAO.md) |
| Próximo | [`SP-12-CONSOLE.md`](SP-12-CONSOLE.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP11` v1.0*
