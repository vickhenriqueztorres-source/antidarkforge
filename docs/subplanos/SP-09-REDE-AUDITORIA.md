# SP-09 — Rede: auditoria, bypass e tráfego

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP09` |
| Versão | 1.0 |
| Fase | 2 — Rede |
| Depende de | SP-08 |
| Bloqueia | SP-12 |
| Tarefas | T-025, T-026, T-028 |
| Requisitos | R-RN-20…29, R-RN-33…35 |
| Marco | M3 |

---

## 1. Objetivo

Dar visibilidade. Sem esta camada, você não sabe o que o navegador fez — só o que deveria ter feito.

A diferença entre "a política está configurada" e "a política está funcionando" é exatamente este sub-plano. Ele é o que transforma configuração em evidência.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-08 concluído | Políticas aplicadas |
| Tabelas `network_events`, `traffic_daily` | Criadas no SP-03 |
| Buffer em disco | ETW perde evento em pico sem ele |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/network/etw.rs` | Sessão ETW: `TCPIP`, `DNS-Client`, `Kernel-Network` |
| `crates/network/bypass.rs` | Cruzamento ETW × tabela `runs` |
| `crates/network/traffic.rs` | Contabilidade e limite de conexões |
| `services/control-plane/network.rs` | Ingestão de `network_events` e `traffic_daily` |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-RN-20 | Toda conexão de saída é atribuída a um `run_id` |
| R-RN-21 | Conexão sem `run_id` abre alerta de severidade alta |
| R-RN-22 | O registro guarda domínio resolvido, não apenas IP |
| R-RN-23 | Retenção de 30 dias para `allowed`, 1 ano para `blocked` e `observed` |
| R-RN-25 | Alerta em desvio de 5× a mediana do cohort |
| R-RN-27 | Alerta acima de 200 conexões por perfil |
| R-RN-35 | Bypass confirmado coloca o perfil em quarentena |

---

## 5. Restrições

- Não use interceptação de socket. Use ETW, como a §6.8 determina.
- Não logue `network_events.domain` em log de aplicação (R-SEC-16). Só no banco.
- Não implemente a UI de auditoria. Isso é SP-12.
- Buffer em disco obrigatório: não perca evento em pico.
- Não atribua conexão por heurística de porta. A atribuição é por SID + `run_id`.
- Não descarte evento por falha de escrita. Enfileire e retente.

---

## 6. Critério de aceitação

- [ ] Toda conexão de saída é atribuída a um `run_id` (R-RN-20)
- [ ] Conexão sem `run_id` abre alerta de severidade alta (R-RN-21)
- [ ] O registro guarda domínio resolvido, não apenas IP (R-RN-22)
- [ ] Bypass confirmado coloca o perfil em quarentena (R-RN-35)
- [ ] Alerta em desvio de 5× a mediana do cohort (R-RN-25)
- [ ] Alerta acima de 200 conexões por perfil (R-RN-27)
- [ ] Teste: abrir processo fora do `run` e verificar bloqueio + alerta
- [ ] Nenhum domínio aparece em log de aplicação

---

## 7. Prompt

```text
Implemente o SP-09 — Rede: auditoria, bypass e tráfego.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seções 6.8 (auditoria), 6.9
(contabilidade), 6.10 (limite de conexões), 6.12 (detecção de bypass) e 6.15.2
(ETW). Leia as tarefas T-025, T-026, T-028. Leia docs/PRD-00-INDICE.md seção 4
(regras gerais).

OBJETIVO
Dar visibilidade à camada de rede. Sem isso, você não sabe o que o navegador
fez — só o que deveria ter feito.

ENTREGÁVEIS
- crates/network/etw.rs — sessão ETW com os três provedores da seção 6.15.2
- crates/network/bypass.rs — cruzamento ETW x tabela runs
- crates/network/traffic.rs — contabilidade e limite de conexões
- services/control-plane/network.rs — ingestão de network_events e traffic_daily

REQUISITOS CRÍTICOS
- R-RN-20: toda conexão de saída atribuída a um run_id
- R-RN-21: conexão sem run_id abre alerta de severidade alta
- R-RN-22: o registro guarda domínio resolvido, não apenas IP
- R-RN-23: retenção de 30 dias para allowed, 1 ano para blocked e observed
- R-RN-25: alerta em desvio de 5x a mediana do cohort
- R-RN-27: alerta acima de 200 conexões por perfil
- R-RN-35: bypass confirmado coloca o perfil em quarentena

RESTRIÇÕES
- Não use interceptação de socket. Use ETW, como a seção 6.8 determina.
- Não logue network_events.domain em log de aplicação (R-SEC-16). Só no banco.
- Não implemente a UI de auditoria. Isso é SP-12.
- Buffer em disco obrigatório: não perca evento em pico.
- Não atribua conexão por heurística de porta. A atribuição é por SID + run_id.
- Não descarte evento por falha de escrita. Enfileire e retente.

CRITÉRIO DE ACEITAÇÃO
- Toda conexão atribuída a um run_id
- Conexão sem run_id abre alerta alto
- Domínio resolvido é gravado
- Bypass confirmado coloca em quarentena
- Alerta de 5x e de 200 conexões funcionam
- Teste: processo fora do run é bloqueado e alertado
- Nenhum domínio em log de aplicação

Ao terminar, rode cargo test -p network e cargo test -p control-plane e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-08-REDE-POLITICA.md`](SP-08-REDE-POLITICA.md) |
| Próximo | [`SP-10-SESSAO.md`](SP-10-SESSAO.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP09` v1.0*
