# PRD — Plano geral

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-01` |
| Versão | 1.0 |
| Data | 06/11/2026 |
| Fonte normativa | `docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md` v3.1 |
| Índice | `docs/PRD-00-INDICE.md` |
| Distribuição | Interna — não comercial |

---

## 1. Visão do produto

### 1.1 O que o sistema é

Uma plataforma de operação de perfis de navegador isolados, com fingerprint coerente, camada de rede controlada e auditoria completa. Roda em hosts Windows, com control plane central e dois clientes: app desktop (operador local) e console web (administração remota).

O produto resolve três problemas, nesta ordem de importância:

| # | Problema | Camada |
|---|---|---|
| 1 | Perfis vazam entre si por estado compartilhado | Isolamento (§3) |
| 2 | Perfis se contradizem em fingerprint | Identidade (§7) |
| 3 | Perfis fazem coisas que não deveriam na rede | Rede (§6) |

### 1.2 O que o sistema não é

| Não é | Por quê |
|---|---|
| Ferramenta de anonimato | Não promete ocultar quem opera. Promete isolamento entre perfis |
| Sistema de burla de detecção | A §2 da arquitetura é explícita: não há oráculo. O sistema reduz sinais, não os elimina |
| Produto para terceiros | Distribuição interna. A §17 trata dos limites de conformidade |
| Solução de escala infinita | 30 perfis em 2 hosts é o alvo. Acima disso, o modelo de rede muda |

### 1.3 Modos de rede

Decisão que afeta metade do backlog. Precisa ser tomada **antes** do SP-07.

| Modo | O que entrega | O que custa |
|---|---|---|
| `Direct` | Controle de rede: allowlist, auditoria, detecção de bypass, vinculação de interface | IP compartilhado entre perfis. Sem separação de rede |
| `Proxied` | Separação de rede: IP, ASN e geolocalização por perfil | Orçamento de proxy, mais superfície de falha |

O sistema suporta os dois atrás da mesma interface (`NetworkProvider`). O modo `Direct` é obrigatório; o `Proxied` é opcional e pode ser adiado.

### 1.4 Escopo do MVP

O MVP é o **modo `Direct`** com identidade e isolamento completos. Ele termina no marco M4.

| Incluído no MVP | Fora do MVP |
|---|---|
| Isolamento por Job Object e `data_dir` | Proxy e kill switch (SP-13) |
| Fingerprint gerado, validado e com drift | Automação via CDP (SP-15) |
| Rede com allowlist, auditoria e bypass | Release train automatizado |
| App desktop e console web | Suíte de caos completa |
| Auditoria ancorada e backup | Multi-tenant |

### 1.5 Fora de escopo, permanentemente

Nada no backlog constrói estas capacidades, e nenhum sub-plano deve tentar:

- Ocultar o IP público sem proxy ou segunda linha
- Alterar ASN, geolocalização ou fingerprint de pilha TCP
- Burlar detecção por comportamento humano simulado em escala
- Operar em macOS ou Linux (o núcleo é Windows: WFP, ETW, Job Object, DPAPI)

---

## 2. As 6 fases

| Fase | Nome | Sub-planos | Marco |
|---|---|---|---|
| 0 | Fundação | SP-00, SP-01, SP-02, SP-03 | **M1** — esqueleto que abre e fecha um perfil |
| 1 | Identidade | SP-05, SP-06 | **M2** — perfil com fingerprint coerente e validado |
| 2 | Rede | SP-07, SP-08, SP-09 | **M3** — modo `Direct` com política, auditoria e bypass |
| 3 | Operação | SP-04, SP-11, SP-12, SP-14 | **M4** — operador abre pela UI, auditoria ancorada |
| 4 | Escala | SP-10, SP-15 | **M5** — 30 perfis em 2 hosts com SLO |
| 5 | Proxy (opcional) | SP-13 | **M6** — modo `Proxied` funcional |

**Por que esta ordem.** A §15 da arquitetura é explícita: identidade sem isolamento confiável produz vazamento; isolamento sem rede confiável produz exposição de IP. A ordem segue essa dependência, não a facilidade de implementação.

**Por que SP-04 está na fase 3 mas é executado antes.** O control plane é pré-requisito de SP-05, SP-07, SP-11 e SP-12. Ele aparece na fase 3 porque é lá que a operação começa a usá-lo, mas precisa estar pronto antes.

---

## 3. Grafo de dependências

```
SP-00 Bootstrap
  │
  ├─► SP-01 Fundação ──► SP-02 Supervisor
  │        │
  │        └─► SP-03 Dados ──► SP-04 Control plane
  │                                   │
  │                                   ├─► SP-05 Cohort e build
  │                                   ├─► SP-06 Fingerprint
  │                                   └─► SP-07 Rede base
  │                                             │
  │                                             ├─► SP-08 Rede política
  │                                             └─► SP-09 Rede auditoria
  │
  ├─► SP-10 Sessão e comportamento   (depende de SP-06, SP-07)
  ├─► SP-11 Desktop                  (depende de SP-04, SP-07)
  ├─► SP-12 Console                  (depende de SP-04, SP-09)
  ├─► SP-13 Proxy — opcional         (depende de SP-07)
  ├─► SP-14 Operação                 (depende de SP-03, SP-04)
  └─► SP-15 Automação                (depende de SP-11, SP-12)
```

**Caminho crítico:** SP-00 → SP-01 → SP-03 → SP-04 → SP-07 → SP-08 → SP-09 → SP-12.

**Paralelizável:** SP-05 e SP-07 podem rodar em paralelo depois de SP-04. SP-11 e SP-14 também.

---

## 4. Marcos e critério de aceitação

| Marco | Sub-planos | Critério de aceitação |
|---|---|---|
| **M1** | SP-00…SP-03 | Um perfil abre, navega e fecha sem órfão. Estado consistente no banco após 8 h de ciclo |
| **M2** | SP-05, SP-06 | Perfil com fingerprint gerado por seed, validado pelo grafo `C`, com drift planejado. Zero incoerência em 100 perfis |
| **M3** | SP-07…SP-09 | Modo `Direct`: nenhum candidato ICE com IP privado; allowlist bloqueia e registra; toda conexão atribuída a um `run_id`; bypass abre alerta |
| **M4** | SP-04, SP-11, SP-12, SP-14 | Operador abre e encerra pela UI. Auditoria ancorada verificável. Backup restaurável |
| **M5** | SP-10, SP-15 | 30 perfis em 2 hosts, SLO de contenção cumprido, automação via CDP com token efêmero |
| **M6** | SP-13 | Modo `Proxied`: queda de proxy sem conexão direta; JA3 conforme; contenção p95 ≤ 3 s |

**O que um marco não significa.** M3 não significa "rede pronta para produção" — significa "rede com política e visibilidade". A validação de release (§16 da arquitetura) é outro gate, mais exigente.

---

## 5. Definição de pronto

Um sub-plano está pronto quando **todos** os itens são verdadeiros:

- [ ] Compila sem warning (`cargo clippy -- -D warnings`, `tsc --noEmit`)
- [ ] Testes do sub-plano passam
- [ ] Testes dos sub-planos anteriores continuam passando
- [ ] Todo requisito `R-*` citado tem teste que falha se o requisito for violado
- [ ] Nenhum `unwrap()`/`expect()` novo em caminho de produção
- [ ] Nenhum segredo em código, log ou teste
- [ ] `// TODO(SP-XX):` registrados e listados no relatório final
- [ ] Commit feito com mensagem Conventional Commits

**O item mais importante é o quarto.** Um teste que passa quando o requisito é violado não é teste — é decoração. Se não for possível escrever um teste que falhe, o requisito provavelmente está mal especificado: volte à arquitetura.

---

## 6. Mapa sub-plano → tarefas → requisitos

| Sub-plano | Tarefas da §15 | Requisitos principais |
|---|---|---|
| SP-00 | — (pré-requisito) | R-MODE-01 |
| SP-01 | T-001, T-003, T-004, T-005 | R-MODE-01…05, R-LCK-01…05 |
| SP-02 | T-002, T-006 | R-RES-01…08 |
| SP-03 | — (§10) | §10 (DDL completo), R-SEC-01…15 |
| SP-04 | T-040, T-041 | R-SEC-01…19, R-INT-01…03 |
| SP-05 | T-010…T-015 | R-COH-01…06, R-BLD-01…04, R-CAN-01…02 |
| SP-06 | T-030, T-031, T-034, T-035, T-036 | R-FP-01…19, R-DRV-01…03 |
| SP-07 | T-020, T-027 | R-RN-01…05, R-RN-40…43 |
| SP-08 | T-021…T-024, T-029 | R-RN-06…19, R-RN-30…39 |
| SP-09 | T-025, T-026, T-028 | R-RN-20…29, R-RN-33…35 |
| SP-10 | — (§8) | R-BEH-01…12, R-EPI-01…05 |
| SP-11 | T-042 | R-SCP-01, R-SHT-01…06 |
| SP-12 | T-042 | R-SEC-01…19 |
| SP-13 | T-060…T-066 | R-NET-01…29 |
| SP-14 | T-043, T-044, T-045, T-054 | R-RES-01…08, R-SNP-01…05 |
| SP-15 | T-050…T-053 | R-CAP-01…04, R-COST-01…02 |

---

## 7. Decisões abertas

Precisam ser tomadas antes do sub-plano que bloqueiam.

| # | Decisão | Bloqueia | Opções |
|---|---|---|---|
| **D-01** | Modo de rede: `Direct` ou `Proxied` | SP-07 | `Direct` (MVP) ou `Proxied` (exige orçamento) |
| **D-02** | Modo de implantação: fork próprio ou produto de terceiro | SP-05 | Fork de 2 módulos (modo A) ou terceiro (modo B) |
| **D-03** | Quantas linhas de internet o host terá | SP-07 | 1 linha (sem separação) ou 2+ (separação real) |
| **D-04** | Resolvedor DNS no modo `Direct` | SP-08 | ISP (recomendado) ou público |
| **D-05** | Quais domínios o YouTube realmente usa | SP-08 | Modo observação por 2 semanas antes de `enforce` |

**D-03 é a mais subestimada.** Duas interfaces na mesma linha saem pelo mesmo IP público. O que separa é a linha, não a interface. Sem segunda linha, a vinculação de interface do SP-07 não entrega separação nenhuma — entrega apenas controle.

---

## 8. Riscos técnicos

| # | Risco | Mitigação |
|---|---|---|
| R-01 | WFP exige privilégio de `SYSTEM`; o serviço pode não ter | Verificar no SP-07. Se não tiver, é bloqueio de arquitetura, não de código |
| R-02 | ETW perde evento em pico | Buffer em disco obrigatório (SP-09) |
| R-03 | Allowlist agressiva quebra o produto | Modo observação obrigatório por 2 semanas (SP-08) |
| R-04 | QoS por `AppPathNameMatchCondition` atinge todos os perfis | Documentado na §6.11; exige binário por canal ou Job Object |
| R-05 | Fingerprint gerado pode ser incoerente de formas não previstas | Grafo `C` versionado + teste de dissimilaridade (SP-06) |
| R-06 | Agente implementa fora do escopo e o código parece pronto | Reforçar restrição no prompt; revisar entregáveis item por item |

---

## 9. O que este plano não resolve

| Item | Por quê |
|---|---|
| Correlação de rede no modo `Direct` | O IP é único. Nenhum sub-plano muda isso |
| Detecção por comportamento em escala | Fora de escopo permanente (§1.5) |
| Build do Chromium | É trabalho de CI e C++, não de agente de código. O SP-05 só registra e valida |
| Conformidade legal | §17 da arquitetura. Não é tarefa de implementação |

---

## 10. Checklist final

Antes de considerar o sistema pronto para operação:

**Isolamento**
- [ ] 15 perfis abrem e fecham sem órfão em teste de 8 h
- [ ] Crash do supervisor não afeta outros perfis
- [ ] `data_dir` inacessível por outro SID

**Identidade**
- [ ] Mesma seed ⇒ mesmo checksum
- [ ] 100% dos perfis aprovados em pré-voo
- [ ] Zero deriva não planejada
- [ ] Seed nunca em claro

**Rede**
- [ ] Nenhum candidato ICE com IP privado
- [ ] Allowlist bloqueia e registra
- [ ] Toda conexão atribuída a um `run_id`
- [ ] Bypass abre alerta e coloca em quarentena
- [ ] Interface atribuída respeitada no kernel

**Operação**
- [ ] Operador abre e encerra pela UI
- [ ] Auditoria ancorada verificável
- [ ] Backup restaurável
- [ ] Desligamento gracioso em 15 min

**Validação**
- [ ] Os 4 testes que invalidam a release passam (§16.3 da arquitetura)
- [ ] CI verde
- [ ] Nenhum `unwrap()` em caminho de produção
- [ ] Nenhum segredo em código, log ou teste

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-01` v1.0*
