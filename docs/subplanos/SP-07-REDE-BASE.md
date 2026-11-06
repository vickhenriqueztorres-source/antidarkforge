# SP-07 — Rede: NetworkProvider, Direct e vinculação de interface

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP07` |
| Versão | 1.0 |
| Fase | 2 — Rede |
| Depende de | SP-04 |
| Bloqueia | SP-08, SP-09, SP-10, SP-11, SP-13 |
| Tarefas | T-020, T-027 |
| Requisitos | R-RN-01…05, R-RN-40…43 |
| Marco | M3 |

---

## 1. Objetivo

A fundação da camada de rede: a abstração que permite os dois modos, e a única capacidade que muda o IP sem proxy.

Este sub-plano decide a arquitetura de metade do backlog. Se a trait `NetworkProvider` estiver errada, o SP-13 vai forçar uma refatoração que atravessa tudo. Se estiver certa, o modo `Proxied` é configuração.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-04 concluído | API pronta |
| SP-02 concluído | O WFP precisa do SID do processo |
| **D-01 decidida** | `Direct` ou `Proxied` — define o que é obrigatório |
| **D-03 decidida** | Quantas linhas de internet o host terá |
| Privilégio de `SYSTEM` | WFP exige. Verificar antes de começar |

**Atenção a D-03.** Duas interfaces na mesma linha saem pelo mesmo IP público. O que separa é a linha, não a interface. Sem segunda linha, este sub-plano entrega controle, não separação.

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/network/provider.rs` | Trait `NetworkProvider` + `NetworkPlan` + `HealthReport` |
| `crates/network/direct.rs` | `DirectProvider` completo |
| `crates/network/proxied.rs` | `ProxiedProvider` com `todo!()` e testes de contrato |
| `crates/network/interface.rs` | Vinculação de interface via WFP |
| `crates/network/wfp.rs` | Camada base de filtros por SID |
| `tests/contract/network.rs` | Testes de contrato que os dois providers passam |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-RN-40 | Toda lógica de rede passa por `NetworkProvider` |
| R-RN-41 | `ProxiedProvider` passa nos testes de contrato mesmo desligado |
| R-RN-42 | Troca de provider é configuração, não código |
| R-RN-01 | `interface_id` obrigatório quando o host tem >1 interface ativa |
| R-RN-02 | Filtro WFP por SID de processo, não por porta nem por IP de destino |
| R-RN-03 | Health probe verifica que o IP de saída corresponde à interface |
| R-RN-04 | Interface sem link ou sem IP ⇒ perfil não abre (fail-closed) |

---

## 5. Restrições

- Não implemente allowlist, DNS, WebRTC nem IPv6. Isso é SP-08.
- Não implemente ETW nem auditoria. Isso é SP-09.
- Não implemente proxy de verdade. `ProxiedProvider` fica com `todo!()`.
- WFP exige privilégio de `SYSTEM`. Se o serviço não tiver, retorne erro explícito — **não degrade silenciosamente**.
- Não filtre por IP de destino. O filtro é por SID, senão o perfil escapa por qualquer destino novo.
- Não use `netsh` nem `New-NetFirewallRule`. É WFP direto, via `windows-rs`.

---

## 6. Critério de aceitação

- [ ] Trocar de provider é configuração, não código (R-RN-42)
- [ ] `ProxiedProvider` passa nos testes de contrato mesmo desligado (R-RN-41)
- [ ] Perfil só abre conexão pela interface atribuída (R-RN-02)
- [ ] Interface sem link ou sem IP ⇒ perfil não abre (R-RN-04)
- [ ] Health probe verifica que o IP de saída corresponde à interface (R-RN-03)
- [ ] Teste: forçar saída pela interface errada é bloqueado no kernel
- [ ] Sem privilégio de `SYSTEM`, o serviço retorna erro explícito

---

## 7. Prompt

```text
Implemente o SP-07 — Rede: NetworkProvider, Direct e vinculação de interface.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 6.0 (dois modos e a abstração),
seção 6.1 (vinculação de interface) e seção 6.15.1 (WFP por SID). Leia as
tarefas T-020 e T-027. Leia docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
A fundação da camada de rede: a abstração dos dois modos, e a vinculação de
interface — a única capacidade que muda o IP sem proxy.

ENTREGÁVEIS
- crates/network/provider.rs
  * trait NetworkProvider com os métodos da seção 6.0.1
  * structs NetworkPlan e HealthReport
- crates/network/direct.rs — DirectProvider completo
- crates/network/proxied.rs — ProxiedProvider com todo!() nos métodos e
  testes de contrato que ele TAMBÉM precisa passar (R-RN-41)
- crates/network/interface.rs — vinculação de interface via WFP
- crates/network/wfp.rs — camada base de filtros por SID
- tests/contract/network.rs — testes de contrato comuns aos dois providers

REQUISITOS CRÍTICOS
- R-RN-40: toda lógica de rede passa por NetworkProvider
- R-RN-41: ProxiedProvider passa nos testes de contrato mesmo desligado
- R-RN-42: troca de provider é configuração, não código
- R-RN-01: interface_id obrigatório quando o host tem >1 interface ativa
- R-RN-02: filtro WFP por SID de processo, não por porta nem por IP de destino
- R-RN-03: health probe verifica que o IP de saída corresponde à interface
- R-RN-04: interface sem link ou sem IP => perfil não abre (fail-closed)

RESTRIÇÕES
- Não implemente allowlist, DNS, WebRTC nem IPv6. Isso é SP-08.
- Não implemente ETW nem auditoria. Isso é SP-09.
- Não implemente proxy de verdade. ProxiedProvider fica com todo!().
- WFP exige privilégio de SYSTEM. Se o serviço não tiver, retorne erro
  explícito, não degrade silenciosamente.
- Não filtre por IP de destino. O filtro é por SID, senão o perfil escapa por
  qualquer destino novo.
- Não use netsh nem New-NetFirewallRule. É WFP direto, via windows-rs.

CRITÉRIO DE ACEITAÇÃO
- Trocar de provider é configuração
- ProxiedProvider passa nos testes de contrato
- Perfil só abre conexão pela interface atribuída
- Interface sem link => perfil não abre
- Health probe confirma o IP de saída
- Forçar a interface errada é bloqueado no kernel
- Sem privilégio de SYSTEM, o serviço retorna erro explícito

Ao terminar, rode cargo test -p network e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-06-FINGERPRINT.md`](SP-06-FINGERPRINT.md) |
| Próximo | [`SP-08-REDE-POLITICA.md`](SP-08-REDE-POLITICA.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP07` v1.0*
