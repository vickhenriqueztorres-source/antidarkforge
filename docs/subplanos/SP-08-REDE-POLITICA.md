# SP-08 — Rede: política (WebRTC, DNS, allowlist, IPv6, QoS)

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP08` |
| Versão | 1.0 |
| Fase | 2 — Rede |
| Depende de | SP-07 |
| Bloqueia | SP-09 |
| Tarefas | T-021, T-022, T-023, T-024, T-029 |
| Requisitos | R-RN-06…19, R-RN-30…39 |
| Marco | M3 |

---

## 1. Objetivo

As políticas que decidem o que o perfil **pode** fazer na rede. É o melhor retorno por esforço de toda a fase.

O bloqueio de WebRTC sozinho elimina a maior fonte de vazamento de IP privado, e custa uma flag. A allowlist é o que impede o perfil de falar com domínio que não deveria — mas é também o que mais quebra o produto se for agressiva demais.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-07 concluído | `NetworkProvider` e WFP por SID prontos |
| **D-04 decidida** | Resolvedor DNS no modo `Direct` |
| **D-05 decidida** | Quais domínios o YouTube usa — exige 2 semanas de observação |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/network/webrtc.rs` | Política derivada do modo |
| `crates/network/dns.rs` | Política por cohort + bloqueio UDP/53 |
| `crates/network/allowlist.rs` | Allowlist com modo observação e enforce |
| `crates/network/ipv6.rs` | Bloqueio por SID, desligado no modo `Direct` |
| `crates/network/qos.rs` | Limite de banda por perfil |
| `crates/network/rtt.rs` | Baseline de latência por host |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-RN-10 | Modo `Direct` ⇒ `default_public_interface_only` |
| R-RN-11 | Modo `Proxied` ⇒ `disable_non_proxied_udp` |
| R-RN-12 | Nenhum candidato ICE contém IP privado |
| R-RN-06 | Resolvedor declarado por cohort, não por perfil |
| R-RN-07 | UDP/53 e TCP/53 bloqueados por SID, exceto o resolvedor declarado |
| R-RN-09 | Domínio canário confirma o caminho de resolução |
| R-RN-16…18 | Allowlist em `observe` registra sem bloquear; `enforce` bloqueia e registra |
| R-RN-14 | IPv6 desligado no `Direct`, ativado automaticamente no `Proxied` |
| R-RN-30 | Limite de banda por perfil, padrão 20 Mbps |

---

## 5. Restrições

- Não implemente ETW nem auditoria de conexão. Isso é SP-09.
- Não implemente proxy. Isso é SP-13.
- A política de WebRTC **nunca** é configurável por perfil. Só por modo (R-RN-11).
- Allowlist começa **sempre** em `observe`. Ativar `enforce` exige `approved_by` (R-RN-19).
- Não desative IPv6 no adaptador. Só por SID, via WFP.
- Não use QoS por `AppPathNameMatchCondition` sem ler a §6.11 — ele atinge todos os perfis que usam o mesmo binário.

---

## 6. Critério de aceitação

- [ ] Nenhum candidato ICE contém IP privado (R-RN-12)
- [ ] Política de WebRTC é derivada do modo, nunca configurada à mão (R-RN-11)
- [ ] Domínio canário confirma que a resolução passa pelo caminho esperado (R-RN-09)
- [ ] UDP/53 e TCP/53 bloqueados por SID, exceto para o resolvedor declarado (R-RN-07)
- [ ] Allowlist em `observe` registra sem bloquear; em `enforce` bloqueia e registra (R-RN-16…18)
- [ ] IPv6 desligado no modo `Direct`, ativado automaticamente no `Proxied` (R-RN-14)
- [ ] Um perfil não consome mais de 20 Mbps (R-RN-30)

---

## 7. Prompt

```text
Implemente o SP-08 — Rede: política.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seções 6.3 (DNS), 6.4 (WebRTC),
6.5 (IPv6), 6.7 (allowlist), 6.11 (QoS) e 6.13 (baseline de RTT). Leia as
tarefas T-021, T-022, T-023, T-024, T-029. Leia docs/PRD-00-INDICE.md seção 4
(regras gerais).

OBJETIVO
As políticas que decidem o que o perfil PODE fazer na rede. É o melhor retorno
por esforço de toda a fase de rede.

ENTREGÁVEIS
- crates/network/webrtc.rs — política derivada do modo
- crates/network/dns.rs — política por cohort + bloqueio UDP/53 por SID
- crates/network/allowlist.rs — allowlist com modo observe e enforce
- crates/network/ipv6.rs — bloqueio por SID, desligado no modo Direct
- crates/network/qos.rs — limite de banda por perfil
- crates/network/rtt.rs — baseline de latência por host

REQUISITOS CRÍTICOS
- R-RN-10: modo Direct => default_public_interface_only
- R-RN-11: modo Proxied => disable_non_proxied_udp
- R-RN-12: nenhum candidato ICE contém IP privado (teste canário obrigatório)
- R-RN-06: resolvedor declarado por cohort, não por perfil
- R-RN-07: UDP/53 e TCP/53 bloqueados por SID, exceto o resolvedor declarado
- R-RN-09: domínio canário confirma o caminho de resolução
- R-RN-16..18: allowlist em observe registra sem bloquear; enforce bloqueia e registra
- R-RN-19: ativar enforce exige approved_by não nulo
- R-RN-14: IPv6 desligado no Direct, ativado automaticamente no Proxied
- R-RN-30: limite de banda por perfil, padrão 20 Mbps

RESTRIÇÕES
- Não implemente ETW nem auditoria de conexão. Isso é SP-09.
- Não implemente proxy. Isso é SP-13.
- A política de WebRTC NUNCA é configurável por perfil. Só por modo (R-RN-11).
- Allowlist começa SEMPRE em observe. Ativar enforce exige approved_by (R-RN-19).
- Não desative IPv6 no adaptador. Só por SID, via WFP.
- Não use QoS por AppPathNameMatchCondition sem ler a seção 6.11 — ele atinge
  todos os perfis que usam o mesmo binário.

CRITÉRIO DE ACEITAÇÃO
- Nenhum candidato ICE com IP privado
- Política de WebRTC derivada do modo
- Domínio canário confirma o caminho
- UDP/53 bloqueado fora do resolvedor declarado
- Allowlist observe não bloqueia; enforce bloqueia e registra
- IPv6 desligado no Direct e ativado no Proxied
- Limite de 20 Mbps por perfil respeitado

Ao terminar, rode cargo test -p network e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-07-REDE-BASE.md`](SP-07-REDE-BASE.md) |
| Próximo | [`SP-09-REDE-AUDITORIA.md`](SP-09-REDE-AUDITORIA.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP08` v1.0*
