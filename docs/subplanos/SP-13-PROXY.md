# SP-13 — Proxy e kill switch (opcional)

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP13` |
| Versão | 1.0 |
| Fase | 5 — Proxy (opcional) |
| Depende de | SP-07 |
| Bloqueia | — |
| Tarefas | T-060…T-066 |
| Requisitos | R-NET-01…29 |
| Marco | M6 |

---

## 1. Objetivo

Ativar o modo `Proxied`. Só faz sentido se houver orçamento de proxy e se o caso exigir separação de rede.

Este sub-plano é **opcional**. O MVP termina no M4, sem ele. Ele existe porque a arquitetura já previu a abstração no SP-07 — se a trait estiver certa, este sub-plano é implementação, não refatoração.

---

## 2. Pré-requisitos

| Item | Por quê |
|---|---|
| SP-07 concluído | `NetworkProvider` e `ProxiedProvider` com `todo!()` |
| Orçamento de proxy aprovado | Sem proxy, não há o que ativar |
| `mode: proxied` em `config/deployment.yaml` | O modo é decisão de implantação |

---

## 3. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/network/proxied.rs` | Implementação real, substituindo os `todo!()` |
| `crates/network/health.rs` | JA3/JA4 vs baseline |
| `crates/network/killswitch.rs` | WFP + reset de conexões |
| `crates/network/probe.rs` | Probe atravessando o túnel |
| `crates/network/breaker.rs` | Circuit breaker por proxy |
| `services/control-plane/bandwidth.rs` | Banda por perfil/mês |

---

## 4. Requisitos críticos

| Requisito | O que exige |
|---|---|
| R-NET-02 | Nenhum proxy compartilhado entre perfis |
| R-NET-10 | Proxy que altera handshake é rejeitado (F17) |
| R-NET-15 | Queda de proxy não deixa nenhuma conexão direta (F16) |
| R-NET-20 | `containment_ms` p95 ≤ 3 s sob 15 perfis |
| R-NET-22 | Probe do host é impossível por construção |
| R-NET-25 | 3 falhas ⇒ quarentena de 15 min |
| R-NET-28 | Orçamento de banda excedido bloqueia upload (F20) |

---

## 5. Restrições

- Não altere o `DirectProvider`. Ele continua funcionando.
- Não mude a trait `NetworkProvider`. Se precisar, é sinal de que a abstração do SP-07 está errada — **pare e reporte**.
- O kill switch precisa resetar conexões estabelecidas, não só bloquear pacotes novos. A §6.6 explica por quê.
- Nenhuma credencial de proxy em código ou log.
- Não use proxy residencial rotativo compartilhado. R-NET-02 proíbe.
- Não confie no `CONNECT` do proxy para o kill switch. A contenção é local, via WFP.

---

## 6. Critério de aceitação

- [ ] Nenhum proxy compartilhado entre perfis (R-NET-02)
- [ ] Proxy que altera handshake é rejeitado (F17)
- [ ] Queda de proxy não deixa nenhuma conexão direta (F16)
- [ ] `containment_ms` p95 ≤ 3 s sob 15 perfis
- [ ] Probe do host é impossível por construção (R-NET-22)
- [ ] 3 falhas ⇒ quarentena de 15 min
- [ ] Orçamento de banda excedido bloqueia upload (F20)
- [ ] `DirectProvider` continua passando nos testes

---

## 7. Prompt

```text
Implemente o SP-13 — Proxy e kill switch.

Leia docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md seção 6.2 (proxy), 6.6 (kill switch),
6.14 (banda) e 6.15.3 (flags por modo). Leia as tarefas T-060 a T-066. Leia
docs/PRD-00-INDICE.md seção 4 (regras gerais).

OBJETIVO
Ativar o modo Proxied, substituindo os todo!() do ProxiedProvider por
implementação real.

ENTREGÁVEIS
- crates/network/proxied.rs — implementação real
- crates/network/health.rs — JA3/JA4 vs baseline
- crates/network/killswitch.rs — WFP + reset de conexões
- crates/network/probe.rs — probe atravessando o túnel
- crates/network/breaker.rs — circuit breaker por proxy
- services/control-plane/bandwidth.rs — banda por perfil/mês

REQUISITOS CRÍTICOS
- R-NET-02: nenhum proxy compartilhado entre perfis
- R-NET-10 / F17: proxy que altera handshake é rejeitado
- R-NET-15 / F16: queda de proxy não deixa nenhuma conexão direta
- R-NET-20: containment_ms p95 <= 3 s sob 15 perfis
- R-NET-22: probe do host é impossível por construção
- R-NET-25: 3 falhas => quarentena de 15 min
- R-NET-28 / F20: orçamento de banda excedido bloqueia upload

RESTRIÇÕES
- Não altere o DirectProvider. Ele continua funcionando.
- Não mude a trait NetworkProvider. Se precisar, é sinal de que a abstração
  do SP-07 está errada — pare e reporte.
- O kill switch precisa resetar conexões estabelecidas, não só bloquear
  pacotes novos. A seção 6.6 explica por quê.
- Nenhuma credencial de proxy em código ou log.
- Não use proxy residencial rotativo compartilhado. R-NET-02 proíbe.
- Não confie no CONNECT do proxy para o kill switch. A contenção é local, via WFP.

CRITÉRIO DE ACEITAÇÃO
- Nenhum proxy compartilhado
- Proxy com handshake alterado é rejeitado
- Queda de proxy sem conexão direta
- Contenção p95 <= 3 s
- Probe do host impossível
- Quarentena após 3 falhas
- Orçamento de banda bloqueia upload
- DirectProvider continua passando nos testes

Ao terminar, rode cargo test -p network e reporte.
```

---

## 8. Navegação

| | |
|---|---|
| Anterior | [`SP-12-CONSOLE.md`](SP-12-CONSOLE.md) |
| Próximo | [`SP-14-OPERACAO.md`](SP-14-OPERACAO.md) |
| Índice | [`../PRD-00-INDICE.md`](../PRD-00-INDICE.md) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP13` v1.0*
