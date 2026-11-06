# Navegador Chrome Antidetect — Arquitetura de Referência (Alvo: YouTube)

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-003` |
| Versão | 3.1 |
| Data | 06/11/2026 |
| Substitui | `ARQ-ANTIDETECT-YT-002` v2.0 |
| Resolve | `ARQ-ANTIDETECT-YT-002-QB` v1.0 (38 quebras) |
| Alvo | YouTube / YouTube Studio (web) |
| Plataforma | Windows 10/11 x64 · Chromium próprio ou delegado |
| Consumo | Agente de código (Antigravity / IDE agêntica) e engenharia humana |
| Distribuição | Interna — não comercial |

---

## 0. Como usar este documento

### 0.1 Regras de leitura

Este arquivo é uma **especificação executável**, escrita para ser lida por um agente de código.

1. **§0.2** é a matriz de rastreabilidade. Toda quebra do documento `-QB` tem uma linha aqui dizendo onde foi resolvida. Se uma quebra não estiver resolvida, ela está declarada como aceita ou fora de escopo — nunca esquecida.
2. **§1–3** definem o problema, os modos de implantação e a unidade de isolamento. Leia antes de escrever código.
3. **§4–8** são a especificação por camada, com requisitos numerados (`R-xx`) e critério de aceitação.
4. **§9** é o contrato antifalhas.
5. **§15** é o backlog. É por aqui que a implementação começa.
6. **§16** define como provar que funciona — e o que a prova **não** significa.
7. **§17** define os limites. Leia antes de prometer qualquer coisa.

Convenções: `DEVE` = obrigatório · `NÃO DEVE` = proibição · `PODE` = opcional. Todo requisito tem ID estável.

### 0.2 Matriz de rastreabilidade — as 38 quebras e onde foram resolvidas

Legenda: **R** = resolvido por mudança de desenho · **M** = mitigado, com resíduo documentado · **A** = aceito, resíduo declarado · **F** = fora de escopo, premissa externa.

| Q | Quebra | Sev. | Tipo | Resolução | Onde |
|---|---|---|---|---|---|
| Q-01 | Monocultura de versão | S1 | **R** | Frota de 3 canais de build + canal de referência; perfil recebe canal na criação | §5.1 |
| Q-02 | Ponto único de comprometimento | S1 | **M** | Superfície de patch reduzida de 10 para 2 módulos; conjuntos heterogêneos por canal; canário permanente | §5.2, §5.5 |
| Q-03 | Fork é passivo crescente | S2 | **R** | Dois modos de implantação; no modo fork a superfície cai a 2 módulos (≈0,5 FTE, não 2) | §1.5, §5 |
| Q-04 | Mesmo host não isola máquina | S2 | **R** | **Host cohort**: dissimilaridade vem de cohorts, não de falsificação dentro do host | §3.1, §4 |
| Q-05 | Determinismo × plausibilidade | S2 | **R** | Invariante I2 reescrita: estabilidade **com deriva programada** | §2.5, §7.8 |
| Q-06 | Banco é o mapa da identidade | S2 | **R** | `seed` e `payload` cifrados; chave fora do banco; leitura só pelo serviço | §12.2 |
| Q-07 | Ciclo de release | S2 | **R** | Release train com lag máximo de 1 versão e gate automático | §5.4 |
| Q-08 | Client Hints em movimento | S2 | **R** | Hints **não são patchados** — derivam do build real; teste de conformidade por release | §7.7 |
| Q-09 | PO Token / integridade | S1 | **M** | Orçamento de integridade: patches de risco alto proibidos; build de referência para consumo | §5.3 |
| Q-10 | Widevine ausente | S3 | **A** | Build patchado é Studio-only; consumo usa build de referência | §1.5, §17.2 |
| Q-11 | Fontes | S2 | **R** | Fontes **reais** por cohort; falsificação proibida por requisito | §7.4 |
| Q-12 | Ruído vira assinatura | S2 | **R** | Orçamento de ruído = **zero**; GPU real; coerência `toDataURL`/`getImageData` testada | §7.3, §7.5 |
| Q-13 | Fuso no processo | S2 | **R** | Fuso é propriedade do **cohort**, não do perfil; nenhum patch necessário | §7.6 |
| Q-14 | Proxy com inspeção | S2 | **R** | JA3/JA4 medido por proxy no health check; proxy que altera handshake é rejeitado | §6.1 |
| Q-15 | DNS: caminhos de volta | S2 | **R** | Probe obrigatoriamente pelo túnel; `socks5h` verificado no handshake; bloqueio no firewall | §6.2 |
| Q-16 | Kill switch não derruba conexão | S3 | **R** | SLO reescrito como contenção **medida** + reset forçado de conexões | §6.4 |
| Q-17 | WFP × EDR | S3 | **M** | Pré-requisito de implantação: assinatura de código e allowlist negociada | §1.6 |
| Q-18 | CDP sem auth | S3 | **R** | `cdp-gateway` com token; fronteira real declarada como a conta do Windows | §12.4 |
| Q-19 | Snapshot de dir vivo | S3 | **R** | Snapshot **somente** com perfil fechado, com manifesto e verificação | §11.3 |
| Q-20 | Job Object por agente | S4 | **R** | Um Job Object por perfil; watchdog em processo separado | §9.5 |
| Q-21 | Proxy é o elo frágil | S2 | **M** | Exclusividade contratual, reserva por perfil, quarentena, verificação de reputação | §6.1 |
| Q-22 | Custo de banda do upload | S2 | **R** | Modelo de banda obrigatório; política de plano por volume; custo entra na §13.3 | §6.5, §13.3 |
| Q-23 | Lock por TTL | S3 | **R** | Lock por **heartbeat** + verificação de PID + `SingletonLock` como segunda barreira | §9.4 |
| Q-24 | Capacidade subestimada | S3 | **R** | Capacidade medida sob carga de upload; uploads serializados por host | §13.1 |
| Q-25 | Backup = credenciais | S2 | **R** | Backup cifrado com chave separada, retenção curta, tratado como segredo | §12.5 |
| Q-26 | Auditoria não imutável | S3 | **R** | Ancoragem externa do hash de topo; assinatura com chave fora do host | §12.6 |
| Q-27 | Windows Update | S3 | **R** | Procedimento de desligamento e janela de manutenção | §11.6 |
| Q-28 | AV quarentena | S3 | **M** | Assinatura de código + allowlist (mesmo pré-requisito de Q-17) | §1.6 |
| Q-29 | Curva de N | S2 | **R** | N alvo declarado: 30 perfis / 2 hosts na v1, com tabela de escala | §1.1, §13.2 |
| Q-30 | Custo por perfil | S3 | **R** | Modelo de custo completo, com o item dominante identificado por faixa de N | §13.3 |
| Q-31 | Não existe oráculo | S1 | **A** | Disciplina epistêmica: "medimos" separado de "queremos"; registro de hipóteses | §2.4 |
| Q-32 | Overfitting ao detector próprio | S2 | **M** | Métrica declarada como proxy, com peso explícito e revisão | §2.4 |
| Q-33 | Falha correlacionada | S1 | **M** | Canário permanente + heterogeneidade de patch + rollout escalonado | §5.5 |
| Q-34 | Métrica cega | S3 | **M** | Lista explícita de sinais não controlados anexada à métrica | §2.4 |
| Q-35 | Grafo de contas | S1 | **F** | Fora de escopo; checklist operacional, não técnico | §17.3 |
| Q-36 | Conteúdo | S1 | **F** | Fora de escopo; declarado como sinal de maior peso | §17.3 |
| Q-37 | Reputação de IP | S2 | **M** | Exclusividade + verificação de reputação antes da alocação | §6.1 |
| Q-38 | Política da plataforma | S1 | **F** | Fora de escopo; gestão de mudança declarada | §17.4 |

**Placar:** 24 resolvidas por desenho · 9 mitigadas com resíduo · 2 aceitas · 3 fora de escopo. Nenhuma quebra S1 ficou sem tratamento explícito.

### 0.3 O que mudou da v2.0 para a v3.0

Quatro mudanças estruturais. O resto é consequência delas.

| # | Mudança | Por quê |
|---|---|---|
| 1 | **Host cohort** substitui "N perfis num host" | Falsificar GPU, fontes e fuso é caro e detectável. Um host com um único template de SO torna esses sinais **reais** e elimina três superfícies de patch de uma vez |
| 2 | **Superfície de patch cai de 10 para 2 módulos** | Só `navigator.*` e `screen.*` continuam sendo patch. Canvas, WebGL, áudio, fontes, fuso e Client Hints passam a ser reais. Isso derruba o custo do fork e o risco de artefato |
| 3 | **Frota de builds** substitui binário único | Monocultura de versão é um cluster. Três canais + referência quebram o cluster e distribuem o risco de artefato |
| 4 | **Dois modos de implantação** | Se não há equipe para sustentar o fork, o modo delegado é a resposta correta — não um fork abandonado |

### 0.4 O que mudou da v3.0 para a v3.1

Uma mudança estrutural: **a camada de rede passa a cobrir dois modos**, não um.

| # | Mudança | Por quê |
|---|---|---|
| 1 | **§6 reescrita para dois modos de rede** (`Direct` e `Proxied`) atrás de uma interface única | A v3.0 assumia proxy em toda a §6. Sem proxy, a camada não desaparece — muda de objetivo, de separação para controle |
| 2 | **Capacidades de rede que faltavam, especificadas** — vinculação de interface, WebRTC, IPv6, allowlist, auditoria ETW, contabilidade, limite de conexões, QoS, detecção de bypass, baseline de RTT | Eram implementáveis e não estavam no documento. A camada de rede é a única com oráculo: dá para provar o que um perfil fez |
| 3 | **43 requisitos `R-RN`** somados aos 29 `R-NET` | Separam o que vale nos dois modos do que só vale com proxy |
| 4 | **Fase 2 do backlog dividida em 2A (comum) e 2B (só `Proxied`)** | Permite entregar a camada de rede inteira sem orçamento de proxy |
| 5 | **`WebRtcIPHandlingPolicy` passa a ser derivada do modo** | `disable_non_proxied_udp` sem proxy produz cliente sem candidato ICE — anômalo. `default_public_interface_only` oculta o IP local e mantém o WebRTC |
| 6 | **Modelo de dados ganha `host_interfaces`, `network_events`, `traffic_daily`, `rtt_samples`, `allowlist_entries`** | Sem auditoria de conexão, a camada de rede não tem como provar nada |

**O que não mudou:** o perímetro. IP público, ASN, geolocalização, pilha TCP e relógio continuam fora do alcance no modo `Direct` (§6.16).

---

## 1. Objetivo, escopo e limites

### 1.1 Objetivo e N alvo

Construir um sistema multi-perfil que execute canais do YouTube simultaneamente, garantindo que cada perfil se apresente como um **ambiente técnico distinto, internamente coerente e estavelmente plausível ao longo do tempo**.

**N alvo declarado (v1):** 30 perfis ativos em 2 hosts (15 por host), 3 canais de build, 1 cohort por host.

Sem N declarado, cada decisão de arquitetura é uma aposta. A §13.2 dá a tabela de escala e o ponto em que o modelo cede.

Objetivo mensurável — quatro propriedades, todas verificáveis internamente:

| Propriedade | Definição operacional |
|---|---|
| **Coerência** | Nenhum par de sinais contraditórios segundo o grafo `C` |
| **Estabilidade plausível** | Sinais mudam apenas em eventos de deriva planejados e auditados |
| **Dissimilaridade** | Distância entre cohorts e dentro de cohort acima dos limiares de §2.5 |
| **Confiabilidade** | Falha leva a parada, não a navegação errada |

> **O que não é objetivo:** "não ser detectado". Não é mensurável (§2.4) e não é atingível (§17.3). Um documento que prometa isso está prometendo o que a engenharia não controla.

### 1.2 Escopo

| # | Dentro do escopo |
|---|---|
| E1 | Isolamento total de estado por perfil (`user-data-dir`, cookies, storage, cache) |
| E2 | Fingerprint coerente, estável com deriva planejada, validado antes de cada abertura |
| E3 | Vínculo rígido perfil ↔ proxy, com contenção de vazamento (DNS, WebRTC, kill switch) |
| E4 | Frota de builds com canais e rollout escalonado |
| E5 | Supervisão de processos, recuperação e quarentena |
| E6 | Agendamento com jitter e limites por identidade |
| E7 | Auditoria ancorada externamente |
| E8 | API de automação via `cdp-gateway` |

### 1.3 Fora de escopo

| # | Fora de escopo | Por quê |
|---|---|---|
| N1 | Anonimato de rede | Depende da qualidade e exclusividade do proxy |
| N2 | Grafo de contas (e-mail, telefone, pagamento, AdSense) | Registrado no servidor; não controlável por navegador (§17.3) |
| N3 | Conteúdo e metadados | Sinal de maior peso e o menos técnico (§17.3) |
| N4 | Criação de contas, upload em massa, engajamento artificial | Viola termos de uso e legislação (§17.5) |
| N5 | macOS, Linux, Android | Portável; alvo da v1 é Windows |
| N6 | Reprodução de conteúdo protegido no build patchado | Widevine não é licenciável para build próprio (§17.2) |

### 1.4 Premissas revisadas

| Premissa | Consequência arquitetural |
|---|---|
| **Um host = um cohort = um template de SO** | GPU, fontes, fuso e Client Hints são reais. Dissimilaridade vem de cohorts, não de falsificação (§3.1) |
| Um binário por canal de build, compartilhado pelos perfis daquele canal | Isolamento vem de `user-data-dir`; heterogeneidade vem de canais (§5) |
| Sem usuários do Windows por perfil | Políticas em `HKLM`; segregação em nível de aplicação + ACL |
| Proxies de terceiros | Dependência externa instável: health check, quarentena, reserva e exclusividade são obrigatórios (§6.1) |
| Operação manual e automatizada coexistem | Dois caminhos de entrada, mesma política de lock |

### 1.5 Modos de implantação

Decisão a ser tomada **antes** do primeiro commit. Resolve Q-03 e Q-10.

| Modo | Quando usar | Superfície de patch | FTE | Consumo de conteúdo |
|---|---|---|---|---|
| **A · Fork próprio** | Há ≥ 0,5 FTE permanente e o caso de uso é Studio | 2 módulos (`navigator.*`, `screen.*`) | 0,5–0,75 | Build de referência (não patchado) |
| **B · Delegado** | Não há equipe dedicada, ou o caso exige reprodução | Nenhuma (produto de terceiro) | 0,1 | Nativo do produto |

> **R-MODE-01** — O modo DEVE ser declarado em `config/deployment.yaml` e o sistema DEVE recusar iniciar sem ele.
> **R-MODE-02** — No modo A, o build patchado NÃO DEVE ser usado para consumo de conteúdo. Consumo usa o canal `reference` (§5.1).
> **R-MODE-03** — No modo B, os componentes §5 (frota de builds) e §7.2–7.5 (patch) são substituídos pelo produto escolhido; §6, §9, §11, §12 e §13 continuam válidos integralmente.

O modo A é viável porque a §7 reduz a superfície de patch a dois módulos de baixo risco. Na v2.0, com 10 superfícies, o custo era 1,5–2 FTE e o modo A era uma decisão ruim para quase todo mundo.

#### 1.5.1 Variante: rede única, sem proxy

Existe uma terceira decisão, ortogonal ao modo: **operar todos os perfis na mesma rede, sem proxy, sem 4G e sem VPN.**

| Aspecto | Consequência |
|---|---|
| Camada 1 (rede) | Deixa de ser **separável**; permanece **controlável** (política, allowlist, auditoria) |
| Camadas 2–5 | Permanecem controláveis |
| Independência de rede | **Não é atingível** — exceto por vinculação de interface com segunda linha (§6.1) |
| Valor restante do sistema | Isolamento de estado, auditoria, recuperação, agendamento, controle de rede |

> **R-MODE-04** — Se a variante de rede única for adotada, o modo de rede DEVE ser `Direct`. A §6.2 (proxy, JA3, reserva, exclusividade), a §6.6 (kill switch) e a §6.14 (banda de upload) saem do escopo. As demais seções da §6 permanecem e passam a ser o principal controle de rede disponível.
> **R-MODE-05** — Nenhum material interno pode afirmar que a variante de rede única reduz a correlação entre perfis. Ela reduz correlação de fingerprint e **não** de rede.

A análise do mecanismo — IPv6, CGNAT, o teto alcançável e a tabela de decisão — está em `docs/REDE-UNICA-SEM-PROXY.md`. A camada de rede dessa variante está especificada na **§6 (modo `Direct`)**: 12 capacidades implementáveis, mecanismos WFP/ETW e o backlog da Fase 2A.

### 1.6 Pré-requisitos de implantação

Resolve Q-17 e Q-28. Sem estes, o sistema não opera em máquina com AV/EDR corporativo.

| # | Pré-requisito | Verificação |
|---|---|---|
| P1 | Certificado de assinatura de código para o agente e o binário | `signtool verify /pa` |
| P2 | Allowlist do binário e do filtro WFP junto ao time de segurança | Documento assinado; exclusão aplicada |
| P3 | Conta de serviço com privilégio de instalação de filtro WFP | Teste de instalação em máquina limpa |
| P4 | BitLocker ativo no volume de perfis | `manage-bde -status` |
| P5 | Janela de manutenção acordada para Windows Update | Calendário registrado (§11.6) |

---

## 2. Modelo de detecção e disciplina epistêmica

### 2.1 Princípio central

O YouTube não vê o computador. Recebe dezenas de sinais por requisição e calcula **coerência entre camadas independentes**. A inconsistência é o sinal; a raridade isolada é secundária.

Consequência que inverte a intuição: **não se maximiza a aleatoriedade de cada campo — minimiza-se a contradição entre campos.** Um perfil entediante e coerente vale mais que um perfil exótico e contraditório.

### 2.2 As sete camadas

| # | Camada | Sinais | Quem controla | Peso |
|---|---|---|---|---|
| 1 | Rede | IP, ASN, tipo de rede, geo, rDNS | Network Manager | Alto |
| 2 | TLS / HTTP | Versão, ciphers, extensões, HTTP/2 settings, ordem de headers | Build real | Alto |
| 3 | Fingerprint | Canvas, WebGL, áudio, fontes, tela, hardware | Cohort + patch mínimo | Alto |
| 4 | Dispositivo / UA | UA, Client Hints, plataforma, versão | Build real | Alto |
| 5 | Comportamento | Horários, cadência, sequência, concorrência | Scheduler | Médio-alto |
| 6 | Grafo de contas | E-mail, telefone, pagamento, AdSense | **Fora de escopo** | Muito alto |
| 7 | Conteúdo | Títulos, thumbnails, roteiro, voz, edição | **Fora de escopo** | Muito alto |

### 2.3 O que o sistema controla

Camadas 1–5. E, dentro delas, com uma distinção que a v2.0 não fazia:

| Controle | Como | Custo |
|---|---|---|
| **Real** (preferido) | O sinal é genuinamente o do ambiente: GPU, fontes, fuso, UA, TLS | Um host por cohort |
| **Derivado** (aceitável) | O sinal é calculado a partir de outro real: Client Hints do UA | Nenhum |
| **Falsificado** (evitado) | O sinal é inventado: GPU declarada ≠ real, métricas de fonte alteradas | Alto e detectável |

> **R-FP-00** ��� O sistema DEVE preferir sinal real, aceitar sinal derivado e **evitar** sinal falsificado. Toda exceção exige justificativa registrada em `docs/adr/`.

Esta é a mudança de fundo da v3.0. A v2.0 tentava falsificar tudo; a v3.0 compra sinais reais com hosts e falsifica apenas o que é barato e seguro.

### 2.4 Disciplina epistêmica

Resolve Q-31, Q-32 e Q-34. Esta seção existe porque o sistema **não tem oráculo**: o YouTube não informa que detectou. Você descobre quando os canais caem, sem conseguir atribuir causa.

Consequência: toda métrica interna mede **consistência**, não **eficácia**. Consistência é condição necessária e não é evidência de eficácia. Um sistema perfeitamente coerente e perfeitamente detectável passa em todos os testes da §16.

| # | Regra |
|---|---|
| **R-EPI-01** | Todo relatório DEVE separar "o que medimos" de "o que queremos". Nenhuma métrica interna pode ser apresentada como evidência de eficácia |
| **R-EPI-02** | A métrica de dissimilaridade DEVE ser declarada como **proxy**, com os sinais que inclui e os que não inclui |
| **R-EPI-03** | O sistema DEVE manter um **registro de hipóteses** (`docs/hipoteses.md`): hipótese, sinal, como seria refutada, data, resultado observado |
| **R-EPI-04** | Sinais não controlados DEVEM ser listados junto à métrica, não em nota de rodapé (§2.4.1) |
| **R-EPI-05** | Nenhum roadmap pode prometer "melhorar a detecção" sem definir como mediria a melhora |

#### 2.4.1 Sinais não controlados (anexo obrigatório da métrica)

Estes sinais **não entram** na métrica de dissimilaridade porque o sistema não os controla. A métrica é cega para eles, e eles pesam mais que os que ela mede.

| Sinal | Por que está fora |
|---|---|
| Grafo de contas | Registrado no servidor (§17.3) |
| Conteúdo e metadados | Análise semântica (§17.3) |
| Reputação histórica do IP | Invisível ao comprador (§6.1) |
| Histórico anterior do perfil | Anterior à adoção do sistema |
| Microarquitetura de CPU e timing | Compartilhado por host (§3.1) |
| Mecanismos de integridade do cliente | Não documentados publicamente (§5.3) |

> Anexar esta tabela a todo relatório de dissimilaridade é o que impede a equipe de confundir "nossa métrica melhorou" com "estamos mais seguros".

### 2.5 Invariantes

| ID | Invariante | Verificação |
|---|---|---|
| **I1** | **Coerência** — para todo perfil `p`, `S(p)` não contém pares contraditórios segundo o grafo `C` | Validador pré-voo; falha ⇒ abertura bloqueada |
| **I2'** | **Estabilidade plausível** — sinais mudam apenas em eventos de deriva planejados, registrados em `fingerprint_drift_plan` | Comparação de snapshot entre sessões; mudança não planejada ⇒ incidente |
| **I3** | **Dissimilaridade** — entre cohorts: `dist ≥ L_inter`; dentro de cohort: `dist ≥ L_intra` | Teste em lote; `L_inter > L_intra` por construção |
| **I4** | **Integridade** — nenhum perfil opera com patch fora do orçamento de integridade (§5.3) | Gate de build; perfil com patch proibido não abre |

**I2' substitui a I2 da v2.0.** A I2 exigia fingerprint idêntico entre sessões, o que é correto no início e anômalo depois: dispositivos reais derivam. A I2' exige que a mudança seja **planejada e auditada**, não que não exista.

**I3 ganhou dois limiares.** A v2.0 tinha um limiar único, o que tratava como equivalentes duas coisas diferentes: perfis em hosts distintos (devem ser bem diferentes) e perfis no mesmo host (só podem diferir no que é seguro variar). `L_inter` é alto; `L_intra` é modesto e honesto.

---

## 3. Arquitetura

### 3.1 Host cohort — a unidade de isolamento

Resolve Q-04, Q-11, Q-12 e Q-13. É a mudança estrutural mais importante da v3.0.

**Definição.** Um *host cohort* é um conjunto de perfis que compartilham uma máquina física e, portanto, um único template de ambiente:

| Propriedade do cohort | Fixa no cohort | Consequência |
|---|---|---|
| Template de SO | Windows 11 23H2 (build específico) | Client Hints de plataforma reais |
| GPU e driver | Intel UHD 630, driver X | `WEBGL_debug_renderer_info` real; rasterização real |
| Conjunto de fontes | Fontes do Windows 11 | Métricas de fonte reais |
| Fuso horário | `America/Sao_Paulo` | `Date`, `Intl` e headers reais, **sem patch** |
| Canal de build | `stable-N` | UA e versão reais |
| Escala do Windows | 100% ou 125% | `devicePixelRatio` base real |

**O que varia entre perfis do mesmo cohort** (e é seguro variar):

| Sinal | Faixa permitida | Como |
|---|---|---|
| Resolução de janela | Modos suportados pela GPU do cohort | `--window-size` + patch de `screen.*` |
| `devicePixelRatio` | Escalas reais do Windows (1.0, 1.25, 1.5) | Patch de `screen.*` |
| `hardwareConcurrency` | 4–16, coerente com a CPU do host | Patch de `navigator.*` |
| `deviceMemory` | 4, 8, 16 | Patch de `navigator.*` |
| IP / ASN | Proxy dedicado | Network Manager |
| Estado, cookies, histórico | Isolado | `user-data-dir` |

**O que a arquitetura deixa de tentar:** falsificar GPU, fontes, fuso, canvas, WebGL e áudio. Esses sinais passam a ser **verdadeiros**, porque o ambiente é verdadeiro.

**O preço, declarado sem eufemismo:** perfis no mesmo cohort compartilham microarquitetura de CPU, driver de GPU, pilha de áudio e relógio. Eles são correlacionáveis por construção. A dissimilaridade real vem de **ter mais cohorts**, ou seja, mais máquinas. Não existe caminho que dê dissimilaridade de hardware sem custo de hardware.

> **R-COH-01** — Todo perfil DEVE pertencer a exatamente um cohort. Perfil sem cohort não abre.
> **R-COH-02** — Um cohort DEVE ter um único template de SO, uma GPU, um conjunto de fontes, um fuso e um canal de build.
> **R-COH-03** — Perfis que precisam ser dissimilares entre si DEVEM estar em cohorts distintos. O sistema DEVE recusar criar dois perfis "dissimilares" no mesmo cohort.
> **R-COH-04** — O número máximo de perfis por cohort DEVE ser configurável e respeitado (padrão: 15).

### 3.2 Camadas

```
┌───────────────────────────────────────────────────────────────────────────────┐
│ CAMADA 6 · EXPERIÊNCIA      App Desktop (Tauri)  ·  Console Web  ·  CLI      │
├───────────────────────────────────────────────────────────────────────────────┤
│ CAMADA 5 · CONTROL PLANE    API · Scheduler · Policy · Audit · RBAC          │
├───────────────────────────────────────────────────────────────────────────────┤
│ CAMADA 4 · SERVIÇOS         Profile · Fingerprint Engine · Build Registry    │
│                             Vault · Cohort Registry                          │
├───────────────────────────────────────────────────────────────────────────────┤
│ CAMADA 3 · SUPERVISÃO       Launcher · Watchdog · Health Probe · Recovery    │
├───────────────────────────────────────────────────────────────────────────────┤
│ CAMADA 2 · REDE             Proxy Manager · DNS · Kill Switch · CDP Gateway  │
├───────────────────────────────────────────────────────────────────────────────┤
│ CAMADA 1 · NAVEGADOR        Build do canal · user-data-dir · CDP endpoint    │
├───────────────────────────────────────────────────────────────────────────────┤
│ CAMADA 0 · HOST             Windows · NTFS+ACL · BitLocker · DPAPI · WFP     │
└───────────────────────────────────────────────────────────────────────────────┘
```

### 3.3 Componentes

| Componente | Responsabilidade única | Modo de falha aceitável |
|---|---|---|
| **Cohort Registry** | Define e valida cohorts; garante R-COH-02 | Recusa criar perfil em cohort inválido |
| **Build Registry** | Catálogo de builds por canal, com checksum e orçamento de integridade | Recusa abrir perfil cujo build não está no catálogo |
| **Profile Service** | Ciclo de vida: criação, lock, snapshot, migração, descarte | Recusa abrir (fail-closed) e reporta motivo |
| **Fingerprint Engine** | Gera e valida sinais; determinístico por seed; guarda a seed | Bloqueia abertura se a coerência falhar |
| **Network Manager** | Proxy dedicado, DNS/WebRTC pelo túnel, contenção | Sem túnel, sem tráfego |
| **CDP Gateway** | Proxy local autenticado na frente do CDP | Sem token, sem controle |
| **Supervisor** | Sobe, observa, encerra; detecta órfãos | Restart com backoff; quarentena |
| **Scheduler** | Distribui aberturas com jitter e limites | Adia em vez de sobrepor |
| **Session Vault** | Cifra credenciais e seeds | Nunca em log, nunca em `argv` |
| **Audit Anchor** | Ancora hash de topo fora do host | Alerta; não bloqueia operação |

### 3.4 Fluxo de abertura

```
[UI/API] --open--> [Control Plane] --idempotency--> [Profile Service]
                                                        │
                                    acquire lock (heartbeat, nonce)
                                                        │
                              [Cohort Registry] Validate(cohort) --fail--> 409
                                                        │
                              [Build Registry] Check(build, integrity) --fail--> 409
                                                        │
                              [Fingerprint Engine] Validate(fp) --fail--> 409
                                                        │
                              [Network Manager] Check(proxy, JA3) --fail--> 503
                                                        │
                              [Supervisor] spawn em Job Object próprio
                                                        │
                              attach CDP via gateway (timeout 15s) --fail--> kill + retry
                                                        │
                              health probe: IP de saída + DNS + fingerprint observado
                                                        │
                              [Audit] run.start + fingerprint_checksum + build_id
                                                        │
                                                     READY
```

---

## 4. Host cohort e templates

### 4.1 Estrutura do cohort

```json
{
  "id": "cohort-br-sp-w11-intel-01",
  "host_id": "host-01",
  "os_template": "win11-23h2",
  "gpu": { "vendor": "Google Inc. (Intel)", "renderer": "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)" },
  "fonts_profile": "win11-base",
  "timezone": "America/Sao_Paulo",
  "locale": "pt-BR",
  "languages": ["pt-BR", "pt", "en-US", "en"],
  "build_channel": "stable-N",
  "display_scale": 1.25,
  "max_profiles": 15,
  "status": "active"
}
```

### 4.2 Cohorts de referência (v1)

| Cohort | Host | SO | GPU | Fuso | Canal | Perfis |
|---|---|---|---|---|---|---|
| `cohort-br-sp-w11-intel-01` | host-01 | Win 11 23H2 | Intel UHD 630 | America/Sao_Paulo | stable-N | 15 |
| `cohort-br-rec-w11-amd-01` | host-02 | Win 11 23H2 | AMD RX 6600 | America/Recife | stable-N-1 | 15 |

Dois cohorts, dois hosts, 30 perfis. É o N alvo da v1 (§1.1).

### 4.3 Perfil dentro do cohort

```json
{
  "id": "prof-0001",
  "cohort_id": "cohort-br-sp-w11-intel-01",
  "seed": "<cifrada no Vault>",
  "varying": {
    "screen": { "width": 1920, "height": 1080, "avail_height": 1032, "pixel_ratio": 1.25 },
    "hardware_concurrency": 8,
    "device_memory": 8
  },
  "proxy_id": "proxy-0142",
  "data_dir": "D:\\profiles\\prof-0001",
  "status": "created"
}
```

O perfil **não** contém GPU, fontes, fuso, UA ou Client Hints. Esses vêm do cohort. Isso é o que torna a coerência estrutural em vez de uma checagem que pode falhar.

### 4.4 Grafo de coerência

Com a v3.0, o grafo fica muito menor — porque a maior parte das contradições possíveis deixou de ser representável.

| Sinal A | Sinal B | Contradição | Ainda possível? |
|---|---|---|---|
| `platform = Win32` | `userAgentData.platform = macOS` | UA e hints discordam | **Não** — ambos vêm do build real |
| `timezone` | IP geolocalizado | Região inconsistente | **Sim** — validado no pré-voo |
| `webgl.renderer` | `platform` | GPU de Mac em Windows | **Não** — GPU é do cohort |
| Fontes de macOS | `platform = Win32` | Conjunto incompatível | **Não** — fontes são do cohort |
| `screen` | `devicePixelRatio` | Combinação de VM | **Sim** — validado |
| `hardware_concurrency` | `device_memory` | Razão improvável | **Sim** — validado |
| `ua_full_version` | `chromium_version` | Versão declarada ≠ real | **Não** — UA vem do build |

> **R-FP-02** — O grafo `C` DEVE ser tabela versionada, não código espalhado. Adicionar regra não pode exigir recompilar o núcleo.

Sobraram três regras. Na v2.0 eram sete, e cinco delas existiam só porque o sistema tentava falsificar o que agora é real.

---

## 5. Frota de builds

Resolve Q-01, Q-02, Q-07 e Q-33.

### 5.1 Canais de build

| Canal | Versão | Patch | Uso |
|---|---|---|---|
| `stable-N` | Última estável | Sim (2 módulos) | Maioria dos perfis |
| `stable-N-1` | Uma release atrás | Sim (2 módulos) | Parte dos perfis; quebra monocultura |
| `stable-N-2` | Duas releases atrás | Sim (2 módulos) | Minoria; quebra monocultura |
| `reference` | Última estável | **Não** | Consumo de conteúdo; baseline de conformidade |

> **R-BLD-01** — Todo perfil DEVE referenciar um `build_id` do catálogo. Build fora do catálogo não abre.
> **R-BLD-02** — A distribuição de perfis entre canais DEVE ser configurável e não uniforme (padrão: 60% N, 30% N-1, 10% N-2).
> **R-BLD-03** — O canal `reference` NÃO DEVE ser usado para operação de canal; serve para consumo e como baseline de teste.

**Por que isso resolve Q-01.** A população real tem distribuição de versões. Três canais com distribuição não uniforme produzem um conjunto que não é um cluster de versão única. Não é a distribuição real da internet — é uma distribuição plausível, e plausível é o que se pode obter.

### 5.2 Superfície de patch

A v2.0 tinha 10 superfícies. A v3.0 tem 2.

| Superfície | v2.0 | v3.0 | Por quê |
|---|---|---|---|
| `navigator.hardwareConcurrency`, `deviceMemory` | Patch | **Patch** | Varia por perfil; baixo risco |
| `screen.*`, `devicePixelRatio` | Patch | **Patch** | Varia por perfil; baixo risco |
| `navigator.userAgent`, `platform` | Patch | **Real** | Vem do build |
| Client Hints | Patch | **Real** | Derivado do build |
| Canvas | Patch (ruído) | **Real** | Ruído é assinatura (§7.3) |
| WebGL | Patch | **Real** | GPU do cohort (§7.5) |
| Áudio | Patch (ruído) | **Real** | Ruído é assinatura |
| Fontes | Patch | **Real** | Fontes do cohort (§7.4) |
| Fuso / locale | Patch | **Real** | Fuso do cohort (§7.6) |
| TLS / HTTP2 | Não alterar | **Não alterar** | Nativo |

> **R-BLD-04** — A superfície de patch DEVE ser exatamente a da tabela acima. Adicionar superfície exige ADR aprovado e reavaliação do orçamento de integridade.

**Efeito no custo.** Duas superfícies de baixo risco, em módulos estáveis (`navigator`, `screen`), com regressão automatizada: 0,5–0,75 FTE em vez de 1,5–2. É o que torna o modo A (§1.5) defensável.

**Efeito no risco de artefato (Q-02).** Cada superfície removida elimina uma classe inteira de artefato detectável. Duas superfícies triviais são muito mais fáceis de manter sem artefato que dez, incluindo canvas e fontes — que são justamente onde artefatos aparecem.

### 5.3 Orçamento de integridade

Resolve Q-09. O YouTube exige, em vários fluxos, um token de prova de origem gerado no cliente, vinculado à sessão e ao contexto de execução. A geração depende de o cliente se comportar como íntegro. Um patch em superfície JS-visível pode interferir.

| Risco | Superfícies | Política |
|---|---|---|
| **Baixo** | `navigator.hardwareConcurrency`, `deviceMemory`, `screen.*`, `devicePixelRatio` | Permitido. São valores de leitura, sem participação em geração de token |
| **Médio** | Canvas, WebGL, áudio | **Proibido.** Já removidos por §7.3/§7.5 |
| **Alto** | TLS, HTTP/2, headers, `Intl`, timezone | **Proibido.** Já removidos por §7.6 |

> **R-INT-01** — Nenhum patch de risco médio ou alto pode entrar no build. O gate de CI DEVE falhar se detectar alteração fora da lista de baixo risco.
> **R-INT-02** — O canal `reference` DEVE ser mantido e testado como baseline: se um fluxo funciona em `reference` e falha em `stable-N`, a diferença é atribuída ao patch.
> **R-INT-03** — Testes de reprodução e de Studio DEVEM ser executados separadamente, com critérios separados, em cada release.

**Resíduo declarado.** Você não controla o que o gerador de token considera íntegro, e ele pode mudar sem aviso. A v3.0 reduz a probabilidade de interferência de "alta" para "baixa" ao remover as superfícies de risco — mas não a elimina, porque a lista de superfícies que participam da geração não é pública. Este é o ponto em que "patchar o navegador" e "ser bem-vindo na plataforma" podem entrar em conflito, e o conflito não é resolvível do lado do cliente.

### 5.4 Release train

Resolve Q-07. O risco real não é "deriva após update" (F11 da v2.0) — é **deriva por não atualizar**. Um perfil que declara Chrome 141 rodando engine 138 tem uma contradição que nenhum patch conserta.

| # | Regra |
|---|---|
| **R-REL-01** | Lag máximo de **1 release** em relação à estável. Acima disso, o canal é marcado `stale` e os perfis dele não abrem |
| **R-REL-02** | Toda release passa por: build → regressão de fingerprint → conformidade de hints → teste de integridade → canário 48 h → rollout |
| **R-REL-03** | Rollout escalonado: 10% → 50% → 100%, com gate manual entre etapas |
| **R-REL-04** | Versão anterior disponível por 30 dias para rollback |
| **R-REL-05** | O canal `reference` é atualizado primeiro e serve de baseline de comparação |

### 5.5 Canário e heterogeneidade

Resolve Q-33. A falha que importa não é a de um perfil — é a que atinge todos ao mesmo tempo.

| Mecanismo | O que faz |
|---|---|
| **Canário permanente** | 1 perfil por cohort em canal diferente do resto, sempre aberto, com health check a cada 5 min. Se o canário degrada e o resto não, o problema é do build. Se todos degradam juntos, o problema é compartilhado |
| **Heterogeneidade de patch** | Canais N-1 e N-2 podem carregar subconjuntos diferentes de patch, de modo que um artefato em um patch não atinja 100% da frota |
| **Rollout escalonado** | Um build defeituoso atinge 10% antes de atingir 100% |
| **Cohorts distintos** | Um artefato de ambiente (driver, fonte) atinge um cohort, não todos |

> **R-CAN-01** — O canário DEVE estar em canal de build diferente da maioria do seu cohort.
> **R-CAN-02** — Degradação do canário DEVE abrir incidente automaticamente, com o build como primeiro suspeito.

**Resíduo.** O canário reduz o tempo de diagnóstico; não previne a falha. E ele é um perfil a mais com as mesmas características gerais.

---

## 6. Camada de rede

Resolve Q-14, Q-15, Q-16, Q-21, Q-22 e Q-37. Esta seção cobre **os dois modos de rede** e é a maior do documento, porque é a camada onde o sistema tem oráculo: dá para provar o que um perfil fez na rede.

### 6.0 Dois modos de rede

A camada de rede tem duas implementações, atrás de uma interface única. A escolha é configuração, não código.

| Aspecto | Modo `Proxied` | Modo `Direct` |
|---|---|---|
| Objetivo | **Separar identidades** | **Aplicar política e evitar vazamento** |
| O IP muda por perfil | Sim | Não — o IP é o mesmo para todos |
| Controles de separação | Proxy, JA3, reserva, exclusividade | Vinculação de interface (§6.1) |
| Controles de política | Kill switch, allowlist, auditoria | Idem, com mais peso |
| Correlação de rede entre perfis | Reduzida | **Total** |
| Quando usar | Há orçamento de proxy e o caso exige independência | Restrição de rede única (§1.5.1) |

> **A frase que resume o modo `Direct`:** a camada de rede deixa de ser um mecanismo de sigilo e passa a ser um mecanismo de **controle**. Controle é implementável, testável e útil. Sigilo não é.

#### 6.0.1 A abstração obrigatória

| ID | Requisito |
|---|---|
| **R-RN-40** | Toda lógica de rede DEVE passar por `NetworkProvider`; nenhum componente DEVE assumir ausência de proxy |
| **R-RN-41** | `ProxiedProvider` DEVE existir e passar nos testes de contrato, mesmo desligado |
| **R-RN-42** | A troca de provider DEVE ser configuração, não alteração de código |
| **R-RN-43** | O health probe DEVE ser idêntico nos dois modos, mudando apenas a origem da verificação |

```rust
pub trait NetworkProvider {
    fn prepare(&self, profile: &Profile) -> Result<NetworkPlan>;
    fn health_check(&self, plan: &NetworkPlan) -> Result<HealthReport>;
    fn egress_ip(&self, plan: &NetworkPlan) -> Result<IpAddr>;
    fn webrtc_policy(&self) -> WebRtcPolicy;
    fn dns_policy(&self) -> DnsPolicy;
    fn ipv6_policy(&self) -> Ipv6Policy;
    fn teardown(&self, plan: &NetworkPlan);
}

pub struct DirectProvider;   // ativo no modo Direct
pub struct ProxiedProvider;  // implementado, ativo no modo Proxied
```

**Por que isso é obrigatório e não opcional.** Se o código for escrito assumindo "não há proxy", adicionar proxy depois exige refatorar health check, kill switch, DNS, WebRTC, auditoria e contabilidade. Com a interface, ativar proxy é trocar uma implementação. Custo: uma interface e duas implementações. Benefício: o modo `Direct` deixa de ser um beco sem saída.

#### 6.0.2 As 14 capacidades e onde cada uma está

| # | Capacidade | Muda o IP? | Modo | Seção |
|---|---|---|---|---|
| 1 | Vinculação de interface por perfil | **Sim** | Ambos | §6.1 |
| 2 | Proxy dedicado com JA3 | Sim | `Proxied` | §6.2 |
| 3 | Política de DNS | Não | Ambos | §6.3 |
| 4 | Controle de WebRTC | Não | Ambos | §6.4 |
| 5 | Controle de IPv6 | Não | Ambos | §6.5 |
| 6 | Kill switch e contenção | Não | `Proxied` | §6.6 |
| 7 | Política de destino (allowlist) | Não | Ambos | §6.7 |
| 8 | Auditoria de conexões | Não | Ambos | §6.8 |
| 9 | Contabilidade de tráfego | Não | Ambos | §6.9 |
| 10 | Limite de conexões concorrentes | Não | Ambos | §6.10 |
| 11 | QoS por perfil | Não | Ambos | §6.11 |
| 12 | Detecção de bypass | Não | Ambos | §6.12 |
| 13 | Baseline de latência | Não | Ambos | §6.13 |
| 14 | Banda e upload | Não | `Proxied` | §6.14 |

**Apenas duas capacidades mudam o IP:** vinculação de interface e proxy. As outras doze não mudam a correlação de rede — mas resolvem problemas reais de operação e preparam o sistema para receber proxy sem refatorar.

### 6.1 Vinculação de interface por perfil

**A única capacidade que muda o IP sem proxy.** É a mais valiosa do modo `Direct` e a que justifica o esforço.

**O que faz.** Cada perfil é vinculado a uma interface de rede específica do host. Se o host tem duas linhas, os perfis saem por caminhos diferentes.

```
Host
├── Interface 1 (Wi-Fi, linha A, IP público X)   →  Perfis 1–15
└── Interface 2 (Ethernet, linha B, IP público Y) →  Perfis 16–30
```

**Como implementar no Windows.** Não é por `bind` de socket — o Chromium abre conexões demais para isso ser confiável. O mecanismo correto é **WFP por SID de processo**:

| Passo | Mecanismo |
|---|---|
| 1 | Criar filtro em `FWPM_LAYER_ALE_AUTH_CONNECT_V4` |
| 2 | Condição: `FWPM_CONDITION_ALE_USER_ID` = SID do processo do perfil |
| 3 | Condição: `FWPS_FIELD_ALE_AUTH_CONNECT_V4_INTERFACE_INDEX` ≠ interface atribuída |
| 4 | Ação: `FWP_ACTION_BLOCK` |
| 5 | Repetir em `ALE_AUTH_CONNECT_V6` se IPv6 estiver ativo |

Resultado: o processo do perfil só abre conexão pela interface atribuída. Qualquer tentativa por outra interface é bloqueada no kernel, antes de sair.

| ID | Requisito |
|---|---|
| **R-RN-01** | O perfil DEVE ter `interface_id` obrigatório quando o host tem mais de uma interface ativa |
| **R-RN-02** | O filtro WFP DEVE ser aplicado por SID de processo, não por porta nem por IP de destino |
| **R-RN-03** | O health probe DEVE verificar que o IP de saída corresponde à interface atribuída |
| **R-RN-04** | Interface sem link ou sem IP válido ⇒ perfil não abre (fail-closed) |
| **R-RN-05** | A atribuição de interface DEVE ser auditada; troca exige reinício do perfil |

**O que resolve.** Separação de rede real, sem proxy, sem 4G, sem VPN. Com duas linhas, dois ambientes genuinamente independentes — dois ASNs, dois IPs, duas geolocalizações.

**O que não resolve.** Escala. Duas linhas dão dois ambientes, não trinta.

> **O ponto mais importante desta seção:** duas interfaces na **mesma linha** não separam nada — Wi-Fi e Ethernet do mesmo roteador saem pelo mesmo IP público. O que separa é a **linha**, não a interface. A interface é apenas o mecanismo de vinculação.

### 6.2 Proxy

Modo `Proxied`. Resolve Q-14, Q-21 e Q-37.

| Requisito | Descrição |
|---|---|
| **R-NET-01** | Um proxy dedicado e fixo por perfil (1:1). Compartilhar proxy entre perfis ativos é proibido |
| **R-NET-02** | Verificação antes de cada abertura: TCP + handshake + eco de IP **pelo túnel** |
| **R-NET-03** | Tipo de rede coerente com o perfil: residencial/móvel para operação; datacenter só para laboratório |
| **R-NET-04** | ASN e geolocalização compatíveis com o fuso e locale do **cohort** |
| **R-NET-05** | Credenciais nunca em `argv`; injeção em memória via Vault |
| **R-NET-17** | **JA3/JA4 medido por proxy** no health check, comparado ao baseline do canal de build. Divergência ⇒ proxy rejeitado |
| **R-NET-18** | Proxy com inspeção TLS, cache de borda ou reescrita de header NÃO DEVE ser usado |
| **R-NET-19** | Exclusividade contratual documentada; o provedor não pode revender o IP |
| **R-NET-20** | Verificação de reputação do IP antes da alocação; IP com histórico de abuso é rejeitado |
| **R-NET-21** | Reserva de 1 proxy compatível por perfil, para troca em falha sem mudar de região |

**Por que JA3/JA4 no health check (Q-14).** Um proxy que termina TLS ou reescreve headers faz o tráfego deixar de parecer Chromium — e o sintoma parece ser do patch. Medir o handshake por proxy transforma um diagnóstico de dias em uma rejeição automática.

**Resíduo (Q-21, Q-37).** Você não controla disponibilidade, reputação nem se o pool é realmente exclusivo. A qualidade do sistema é limitada pela qualidade do proxy, e o proxy está fora do seu controle. Nenhum patch compensa um IP ruim.

### 6.3 DNS

Resolve Q-15. Vale nos dois modos, com objetivos diferentes.

| Modo | Objetivo do controle de DNS |
|---|---|
| `Proxied` | Impedir que a resolução saia local e revele a rede real |
| `Direct` | Consistência, anti-vazamento e prontidão para o modo `Proxied` |

**Por que importa no modo `Direct`.** O IP já identifica a rede, então DNS não separa nada. O valor é outro, e é real:

| Valor | Explicação |
|---|---|
| Consistência | Todos os perfis resolvem pelo mesmo caminho previsível, sem um cair em DoH e outro no resolver do ISP |
| Anti-vazamento | Impede que DoH concorrente contorne a política |
| Prontidão | Quando o proxy entrar, o DNS já está sob controle |
| Diagnóstico | Saber qual resolvedor respondeu explica latência e falha de resolução |

| Requisito | Descrição |
|---|---|
| **R-NET-06** | Resolução DEVE ocorrer pelo túnel. `socks5h` verificado explicitamente no handshake — `socks5` comum resolve local e vaza em silêncio |
| **R-NET-07** | UDP/53 do processo bloqueado no firewall, não apenas na configuração |
| **R-NET-08** | DoH concorrente desligado (`DnsOverHttpsMode=off`) |
| **R-NET-09** | Domínio canário confirma que a resolução não sai local |
| **R-NET-22** | **O health probe DEVE atravessar o túnel.** Probe rodando do host revela o IP real ao alvo — e o alvo pode ser o próprio YouTube |
| **R-NET-23** | Preconnect e prefetch DEVEM ser desabilitados durante o probe, para não disparar resolução por caminho não verificado |
| **R-RN-06** | O resolvedor DEVE ser declarado por cohort, não por perfil — perfis do mesmo cohort resolvem igual |
| **R-RN-07** | UDP/53 e TCP/53 DEVEM ser bloqueados por SID, exceto para o resolvedor declarado |
| **R-RN-08** | DoH concorrente DEVE estar desligado por política |
| **R-RN-09** | Um domínio canário DEVE confirmar que a resolução passa pelo caminho esperado |

**Por que R-NET-22 é crítico.** O mecanismo de verificação é, ele mesmo, um vetor. Um probe que "confirma o IP" a partir do host confirma o IP errado e o expõe. Este era um buraco silencioso na v2.0.

**Decisão de resolvedor no modo `Direct`.**

| Opção | Prós | Contras |
|---|---|---|
| Resolver do ISP | Comportamento residencial esperado | Registra o histórico de resolução |
| Resolver público | Não registra no ISP | Menos comum em residencial; pode ser mais lento |
| DoH próprio | — | Anômalo sem proxy |

Recomendação: **resolver do ISP** no modo `Direct`. A privacidade de DNS não é o problema deste projeto — o IP já é conhecido.

### 6.4 WebRTC

**A capacidade de maior efeito imediato e a mais mal configurada na prática.** A política correta depende do modo.

**O problema no modo `Direct`.** Sem proxy, o WebRTC expõe o **IP local** (`192.168.x.x`) em candidatos ICE. Todos os perfis do mesmo host expõem o **mesmo IP local** — um sinal de correlação direto e gratuito para quem observa.

| Política | IP local | IP público | WebRTC funciona | Veredito |
|---|---|---|---|---|
| `default_public_and_private_interfaces` | **Expõe** | Expõe | Sim | **Nunca** — correlaciona todos os perfis |
| `default_public_interface_only` | **Oculta** | Expõe | Sim | **Correto** no modo `Direct` |
| `disable_non_proxied_udp` | Oculta | Oculta | **Não** | **Correto** no modo `Proxied` |

**Por que `default_public_interface_only` no modo `Direct`.** O IP público já é conhecido por todos os outros meios, então expô-lo não acrescenta nada. O IP local, ao contrário, é um sinal novo — e compartilhado por todos os perfis. Ocultá-lo remove uma correlação sem quebrar o WebRTC.

`disable_non_proxied_udp` no modo `Direct` produziria um cliente sem nenhum candidato ICE, o que é anômalo e desnecessário.

| Requisito | Descrição |
|---|---|
| **R-NET-10** | No modo `Proxied`: `WebRtcIPHandlingPolicy = disable_non_proxied_udp` |
| **R-NET-11** | STUN/TURN fora do túnel bloqueado |
| **R-NET-12** | Coleta ICE canário confirma ausência de candidato com IP real |
| **R-RN-10** | No modo `Direct`: a política DEVE ser `default_public_interface_only` |
| **R-RN-11** | A política DEVE ser derivada do modo de rede, nunca configurada à mão por perfil |
| **R-RN-12** | Um teste canário DEVE confirmar que nenhum candidato ICE contém IP privado |

**Este é o item de melhor relação custo/benefício de toda a camada de rede.** Uma linha de política, e você remove um sinal de correlação que hoje está sendo emitido por todos os perfis.

### 6.5 IPv6

**A resposta honesta: no modo `Direct` não serve para nada, e no modo `Proxied` é obrigatório.**

**Por que não serve no modo `Direct`.** O prefixo /64 IPv6 correlaciona a rede — todos os dispositivos da casa o compartilham, e ele é estável e não compartilhado com vizinhos. Mas o IPv4 **já correlaciona**: todos os perfis saem pelo mesmo IP público. Bloquear IPv6 não reduz uma correlação que o IPv4 já entrega, e paga com uma anomalia (cliente IPv4-only numa rede que oferece IPv6).

**Por que é obrigatório no modo `Proxied`.** No momento em que um proxy entra, IPv6 vira vazamento total: o proxy cobre IPv4, o IPv6 continua saindo direto pela rede real, e o site vê a rede verdadeira. É o erro clássico e silencioso.

| ID | Requisito |
|---|---|
| **R-RN-13** | A capacidade de bloquear IPv6 por SID DEVE existir no código, mesmo desligada |
| **R-RN-14** | Ao ativar o modo `Proxied`, o bloqueio de IPv6 DEVE ser ativado automaticamente e verificado |
| **R-RN-15** | O health probe DEVE reportar se houve conexão IPv6 fora da política |

**Implementação.** Filtro WFP em `FWPM_LAYER_ALE_AUTH_CONNECT_V6` com condição de SID e ação `BLOCK`. Não desative IPv6 no adaptador — isso afeta o host inteiro e é visível para outros processos.

### 6.6 Kill switch e contenção

Modo `Proxied`. Resolve Q-16. A v2.0 prometia "tráfego zero em ≤ 2 s". Bloquear pacotes não é derrubar conexões: WFP bloqueia pacotes novos, mas conexões TCP estabelecidas ficam penduradas e buffers já abertos continuam drenando.

| Requisito | Descrição |
|---|---|
| **R-NET-13** | Regra WFP por SID do processo: bloqueia todo tráfego exceto o endpoint do proxy |
| **R-NET-14** | Queda do túnel ⇒ bloqueio **e reset forçado** das conexões do processo |
| **R-NET-15** | Página de bloqueio local; sessão aberta, sem tráfego |
| **R-NET-16** | Nunca existe fallback silencioso para conexão direta |
| **R-NET-24** | O SLO de contenção DEVE ser **medido** em teste de caos, não declarado. Alvo: p95 ≤ 3 s, medido sob carga de 15 perfis |
| **R-NET-25** | A métrica `containment_ms` DEVE ser registrada em todo evento de kill switch |

**Mudança de postura.** O SLO deixa de ser uma promessa e passa a ser uma medição. "Tráfego zero" é inatingível; "contenção em ≤ 3 s p95, medida" é verificável e honesto.

### 6.7 Política de destino (allowlist)

Vale nos dois modos. No modo `Direct`, é o principal controle disponível.

**O que muda em relação ao kill switch.** O kill switch (§6.6) protege contra queda do túnel. A allowlist protege contra **destino indevido** — e continua útil quando não há túnel.

| Alvo bloqueado | Por que |
|---|---|
| Atualizador do Chromium | Baixa versão fora do release train (§5.4) |
| Telemetria do navegador | Tráfego não auditado, e um sinal a mais |
| Extensões com rede | Superfície não controlada |
| Serviços de background | `--disable-background-networking` cobre parte, não tudo |
| Qualquer destino fora da lista | É o ponto: o que não está na lista, não sai |

| ID | Requisito |
|---|---|
| **R-RN-16** | O perfil DEVE operar com allowlist de destino, não com blocklist |
| **R-RN-17** | A allowlist DEVE ser derivada do cohort e revisada a cada release |
| **R-RN-18** | Toda tentativa bloqueada DEVE ser registrada com domínio, IP e horário |
| **R-RN-19** | O modo "allowlist desligada" DEVE existir apenas para laboratório, com aviso explícito |

**Cuidado operacional.** Allowlist agressiva quebra o produto: o YouTube carrega de dezenas de domínios, e a lista muda. Comece em **modo observação** (registra, não bloqueia) por duas semanas, monte a lista a partir do observado, e só então ative o bloqueio.

### 6.8 Auditoria de conexões

**O controle que mais pega falha real.** Sem ele, você não sabe o que o navegador fez — só o que deveria ter feito.

**O que registra.** Toda conexão de saída por perfil: domínio, IP, porta, protocolo, bytes, duração, processo de origem.

**Como implementar.** ETW, não interceptação de socket.

| Provedor ETW | O que dá |
|---|---|
| `Microsoft-Windows-TCPIP` | Conexões TCP/UDP por PID |
| `Microsoft-Windows-DNS-Client` | Consultas de resolução por PID |
| `Microsoft-Windows-Kernel-Network` | Contadores por conexão |

Correlacione por PID → `run_id` → `profile_id`. O resultado é uma linha do tempo de rede por perfil.

| ID | Requisito |
|---|---|
| **R-RN-20** | Toda conexão de saída DEVE ser atribuída a um `run_id` |
| **R-RN-21** | Conexão sem `run_id` correspondente DEVE abrir alerta — é processo órfão ou bypass |
| **R-RN-22** | O registro DEVE guardar domínio resolvido, não apenas IP |
| **R-RN-23** | Retenção mínima de 30 dias, com exportação para análise |

**O que isso responde.** "Este perfil falou com algum domínio que os outros não falaram?" — pergunta impossível de responder sem auditoria, e que costuma ser a causa de comportamento divergente entre perfis.

### 6.9 Contabilidade de tráfego

| ID | Requisito |
|---|---|
| **R-RN-24** | Bytes de entrada e saída DEVEM ser registrados por perfil e por dia |
| **R-RN-25** | O sistema DEVE calcular a mediana do cohort e alertar em desvio acima de 5× |
| **R-RN-26** | A contabilidade DEVE sobreviver a reinício do agente |

**Por que importa no modo `Direct`.** Sem proxy não há cobrança por GB, então o custo não é o motivador. O motivador é **detecção de anomalia**:

| Anomalia | O que sugere |
|---|---|
| Perfil com 10× o tráfego dos pares | Automação descontrolada, ou conteúdo inesperado |
| Tráfego em horário em que o perfil não estava aberto | Processo órfão ou bypass |
| Upload muito acima do padrão | Falha de fluxo, ou repetição de tentativa |
| Tráfego zero com sessão aberta | Página em erro silencioso |

### 6.10 Limite de conexões concorrentes

| ID | Requisito |
|---|---|
| **R-RN-27** | O limite DEVE ser configurável por cohort (padrão: 200 conexões por perfil) |
| **R-RN-28** | Ultrapassar o limite DEVE gerar alerta, não encerramento imediato |
| **R-RN-29** | O total por host DEVE ser limitado para não esgotar a tabela de NAT do roteador |

**Por que.** Um perfil com 400 conexões abertas satura a tabela de NAT do roteador e degrada todos os outros. Além disso, um número muito acima do padrão de um navegador humano é, ele mesmo, um sinal.

### 6.11 QoS por perfil

| ID | Requisito |
|---|---|
| **R-RN-30** | Cada perfil DEVE ter limite de banda configurável (padrão: 20 Mbps) |
| **R-RN-31** | O limite DEVE ser aplicado por processo, não por interface |
| **R-RN-32** | Upload DEVE ter limite separado e mais restritivo que download |

```powershell
New-NetQosPolicy -Name "antidetect-prof-0001" `
  -AppPathNameMatchCondition "chrome.exe" `
  -ThrottleRateActionBitsPerSecond 20MB
```

**Limitação.** `AppPathNameMatchCondition` atinge todos os processos com aquele nome. Se todos os perfis usam o mesmo `chrome.exe`, a política é compartilhada. Para separar por perfil, é preciso um binário por canal de build, ou aplicar o limite no nível do Job Object com `JOBOBJECT_CPU_RATE_CONTROL_INFORMATION` combinado com monitoramento de I/O.

### 6.12 Detecção de bypass

**O controle mais barato e o que mais pega falha real.**

**O que detecta.** Qualquer conexão que não passou pela política: processo filho do Chromium falando direto, updater rodando fora do Job Object, extensão com socket próprio, serviço do sistema em nome do perfil.

| Fonte | O que revela |
|---|---|
| ETW `TCPIP` | Toda conexão, com PID |
| Tabela de `runs` | Quais PIDs pertencem a qual perfil |
| Filtros WFP | O que foi bloqueado |

Conexão com PID que não está em nenhum `run` ativo, ou conexão bloqueada por WFP, é bypass.

| ID | Requisito |
|---|---|
| **R-RN-33** | Conexão de processo não rastreado DEVE abrir alerta de severidade alta |
| **R-RN-34** | O alerta DEVE incluir o caminho do executável e o domínio de destino |
| **R-RN-35** | Bypass confirmado DEVE colocar o perfil em quarentena |

### 6.13 Baseline de latência

| ID | Requisito |
|---|---|
| **R-RN-36** | RTT DEVE ser medido para 3 destinos fixos a cada 5 minutos |
| **R-RN-37** | Desvio acima de 3× a mediana de 24 h DEVE gerar alerta |
| **R-RN-38** | A série DEVE ser mantida por 30 dias |
| **R-RN-39** | O baseline DEVE ser por host, não por perfil — a latência é do link |

**Valor.** Diagnóstico. Quando um perfil fica lento, você sabe se é o link, o proxy, o DNS ou o site. Sem baseline, toda lentidão vira investigação do zero.

### 6.14 Banda e upload

Modo `Proxied`. Resolve Q-22. Esta seção não existia na v2.0, e a ausência dela era a contradição econômica central do documento.

**O problema.** A arquitetura manda todo o tráfego pelo túnel (R-NET-16). Para o Studio, isso inclui upload de vídeo. Proxy residencial é cobrado por GB, tipicamente US$ 3–8/GB.

| Cenário | Banda/mês | Custo de banda/mês |
|---|---|---|
| 1 canal, 4 vídeos de 500 MB | 2 GB | US$ 6–16 |
| 1 canal, 20 vídeos de 500 MB | 10 GB | US$ 30–80 |
| 30 canais, 20 vídeos cada | 300 GB | US$ 900–2.400 |

Isso não aparece em nenhum lugar da §12 da v2.0, que só falava de RAM e disco. Em operações pequenas, é o maior custo recorrente do projeto — acima de engenharia.

**As três saídas, e por que duas são ruins:**

| Saída | Problema |
|---|---|
| Pagar banda medida | Custo escala com volume; pode inviabilizar o caso de uso |
| Proxy de datacenter só para upload | Mistura dois tipos de rede na mesma identidade — incoerência de camada 1, pior que o custo |
| Upload direto | Expõe o IP real e anula o sistema |

**A resposta correta:**

| Requisito | Descrição |
|---|---|
| **R-NET-26** | O plano de proxy DEVE ser escolhido por volume de upload, não por preço de navegação. Planos **não medidos** (residencial ilimitado, móvel ilimitado, ISP dedicado) são obrigatórios acima de 5 GB/mês por perfil |
| **R-NET-27** | O sistema DEVE registrar `bytes_uploaded` por perfil e por mês, e alertar ao ultrapassar o orçamento |
| **R-NET-28** | O modelo de custo da §13.3 DEVE ser preenchido antes do primeiro upload. Sem ele, o perfil não é liberado para upload |
| **R-NET-29** | Uploads DEVEM ser serializados por host (máximo 2 simultâneos), para não saturar o link nem a fila de I/O |

**Resíduo.** Não há solução limpa. A identidade exige o túnel, e o túnel é precificado para navegação. A escolha é entre pagar plano não medido (mais caro por perfil, mais barato por GB) ou limitar volume. O que a v3.0 faz é **tornar a escolha explícita e obrigatória**, em vez de descobri-la na fatura.

### 6.15 Mecanismos no Windows

#### 6.15.1 WFP por SID de processo

O mecanismo central dos dois modos. Um filtro por perfil, aplicado no kernel, antes de o pacote sair.

| Camada WFP | Uso |
|---|---|
| `FWPM_LAYER_ALE_AUTH_CONNECT_V4` | Autorizar/bloquear conexão IPv4 por SID |
| `FWPM_LAYER_ALE_AUTH_CONNECT_V6` | Idem para IPv6 |
| `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` | Bloquear entrada não solicitada |
| `FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4` | Contagem de bytes por fluxo |

| Condição | Uso |
|---|---|
| `FWPM_CONDITION_ALE_USER_ID` | SID do processo do perfil |
| `FWPM_CONDITION_IP_REMOTE_ADDRESS` | Allowlist de destino (§6.7) |
| `FWPM_CONDITION_IP_PROTOCOL` | Bloquear UDP/53 fora da política (§6.3) |
| `FWPS_FIELD_ALE_AUTH_CONNECT_V4_INTERFACE_INDEX` | Vinculação de interface (§6.1) |

**Pré-requisito.** Serviço rodando como `SYSTEM` ou com privilégio de instalação de filtro. Sem isso, nada nesta seção funciona — está na §1.6 como P3.

#### 6.15.2 ETW para auditoria

| Provedor | Eventos | Uso |
|---|---|---|
| `Microsoft-Windows-TCPIP` | `TcpConnectionAttempt`, `TcpConnectionEstablished` | Conexões por PID |
| `Microsoft-Windows-DNS-Client` | `DnsQuery` | Resolução por PID |
| `Microsoft-Windows-Kernel-Network` | Contadores | Bytes por conexão |

Consumo via sessão ETW em tempo real, com buffer em disco para não perder evento em pico.

#### 6.15.3 Flags e políticas do Chromium por modo

| Item | `Direct` | `Proxied` | Motivo |
|---|---|---|---|
| `WebRtcIPHandlingPolicy` | `default_public_interface_only` | `disable_non_proxied_udp` | §6.4 |
| `DnsOverHttpsMode` | `off` | `off` | §6.3 |
| `--disable-background-networking` | Ativo | Ativo | Reduz tráfego fora do perfil |
| `--disable-component-update` | Ativo | Ativo | Impede update fora do release train |
| `--no-pings` | Ativo | Ativo | Desativa hyperlink auditing |
| `--proxy-server` | **Ausente** | Presente | — |
| `--host-resolver-rules` | Não usar | Usar | Sem proxy, não há o que mapear |
| `--remote-debugging-port=0` | Ativo | Ativo | Porta dinâmica, acesso via gateway |

#### 6.15.4 Tabela de mecanismos

| Capacidade | Mecanismo | Camada |
|---|---|---|
| Vinculação de interface | WFP + `INTERFACE_INDEX` | Kernel |
| Proxy | `--proxy-server` + Vault | App |
| Política de DNS | WFP + política do Chromium | Kernel + app |
| Controle de WebRTC | Política do Chromium | App |
| Controle de IPv6 | WFP `ALE_AUTH_CONNECT_V6` | Kernel |
| Kill switch | WFP por SID | Kernel |
| Allowlist de destino | WFP allowlist | Kernel |
| Auditoria de conexões | ETW | Kernel |
| Contabilidade de tráfego | ETW + WFP flow | Kernel |
| Limite de conexões | ETW + monitor | Kernel |
| QoS | `New-NetQosPolicy` | SO |
| Detecção de bypass | ETW × tabela `runs` | App |
| Baseline de RTT | Sonda ativa | App |

### 6.16 O que a camada de rede não resolve

**Vale nos dois modos:**

- **TLS continua sendo o do cliente.** Proxy altera IP de origem, não handshake. JA3/JA4 permanece o do Chromium — aceitável justamente porque o cliente **é** um Chromium real.
- **Proxy com inspeção quebra o disfarce.** Regra: túnel transparente, stack TLS nativa, nenhuma reescrita (R-NET-18).
- **Proxy queimado anula fingerprint perfeito.** Reputação de IP é sinal de primeira classe (R-NET-20).
- **Histórico já existe.** Sinais acumulados antes da adoção do sistema continuam no servidor.

**Específico do modo `Direct` — o perímetro que nenhum esforço de engenharia altera:**

| Sinal | Controlável? | Por quê |
|---|---|---|
| IP público | Não (exceto §6.1) | Atribuído ao roteador |
| Prefixo IPv6 /64 | Não | Do link |
| ASN / operadora | Não | Do link |
| Geolocalização | Não | Do IP |
| Fingerprint de pilha TCP (p0f) | Não | Do SO |
| Relógio / NTP | Não | Do host |
| Perfil de latência do link | Não | Do link |
| Separar 30 perfis em 30 redes | Não | Exige 30 origens de rede |
| Esconder que os perfis estão na mesma rede | Não | O IP é único e estável |

**A consequência.** No modo `Direct`, a camada de rede entrega controle e visibilidade, não separação. Um perfil comprometido continua comprometendo os outros pela camada de rede, e nenhum requisito desta seção muda isso. A separação de identidade no modo `Direct` depende inteiramente das camadas de fingerprint (§7) e comportamento (§8) — e essas duas não têm oráculo.

---

## 7. Camada de fingerprint

### 7.1 Princípio: não falsificar o que não se consegue

Resolve Q-11 e Q-12 na raiz. A v2.0 tentava falsificar GPU, fontes, canvas, WebGL, áudio e fuso. Cada uma dessas tentativas custa caro e produz um artefato. A v3.0 compra esses sinais com hosts.

| Sinal | v2.0 | v3.0 | Ganho |
|---|---|---|---|
| GPU | Falsificada | **Real** (cohort) | Elimina incoerência renderizado × declarado |
| Fontes | Falsificadas | **Reais** (cohort) | Elimina incoerência métrica × enumeração |
| Fuso | Patch de processo | **Real** (cohort) | Elimina patch caro e regressão de `Intl` |
| Canvas | Ruído por seed | **Sem ruído** | Elimina assinatura de ruído |
| Áudio | Ruído por seed | **Sem ruído** | Idem |
| UA / Hints | Patch | **Real** (build) | Elimina divergência UA × hints |

### 7.2 Matriz de sinais

| Sinal | Origem | Tratamento | Risco |
|---|---|---|---|
| User-Agent | Build | Real | Nenhum |
| Client Hints | Build | Real, derivado | Nenhum |
| Plataforma | Build | Real | Nenhum |
| GPU / WebGL | Cohort | Real | Nenhum |
| Fontes | Cohort | Real | Nenhum |
| Fuso | Cohort | Real | Nenhum |
| Idioma | Cohort | Real | Nenhum |
| Núcleos | Perfil | Patch (baixo risco) | Baixo |
| Memória | Perfil | Patch (baixo risco) | Baixo |
| Tela / DPR | Perfil | Patch (baixo risco) | Baixo |
| Canvas | Ambiente | **Sem ruído** | Nenhum |
| Áudio | Ambiente | **Sem ruído** | Nenhum |
| Plugins | Build | Real | Nenhum |
| Permissões | Perfil | Estado isolado | Baixo |
| Media devices | Cohort | Real | Nenhum |
| TLS / HTTP2 | Build | Real, nunca intermediado | Crítico se houver MITM |

### 7.3 Orçamento de ruído = zero

Resolve Q-12.

**Por que zero.** Ruído determinístico é ruído com estrutura. Se o mesmo seed produz o mesmo desvio, e o desvio tem distribuição não natural, ele é detectável como padrão. Pior: ruído aplicado em `toDataURL` e não em `getImageData` cria divergência interna — e a divergência é o sinal.

**O que substitui o ruído.** Nada. O canvas é o real do ambiente. A dissimilaridade vem de cohorts distintos, onde o ambiente é genuinamente diferente.

| Requisito | Descrição |
|---|---|
| **R-FP-03** | Nenhum ruído DEVE ser aplicado a Canvas ou Áudio. Orçamento de ruído = 0 |
| **R-FP-04** | Se um dia for necessário reintroduzir ruído, ele DEVE ser aplicado no nível de pixel/amostra, com coerência obrigatória entre `toDataURL` e `getImageData`, e com teste de distribuição |
| **R-FP-05** | `WEBGL_debug_renderer_info` NÃO DEVE ser removido nem alterado — o valor é o real do cohort |
| **R-FP-06** | Teste de coerência DEVE comparar hash de canvas com o de um Chrome não modificado no mesmo cohort. Divergência ⇒ falha de build |

### 7.4 Fontes: reais

Resolve Q-11.

**Por que não falsificar.** Detecção de fontes não olha nomes — olha **métricas de rasterização**: largura de texto, altura de linha, kerning, presença de glifos. Esconder nomes deixa o conjunto pequeno e uniforme demais, o que é detectável. Alterar métricas quebra o layout e cria inconsistência entre `measureText` e o renderizado. Falsificar fontes custa mais que declarar as reais.

| Requisito | Descrição |
|---|---|
| **R-FP-07** | O conjunto de fontes DEVE ser o real do SO do cohort. Nenhuma fonte DEVE ser ocultada ou adicionada |
| **R-FP-08** | O host DEVE ter exatamente o conjunto de fontes do template de SO do cohort, verificado por inventário no provisionamento |
| **R-FP-09** | Fontes de outros SOs NÃO DEVEM estar instaladas no host |

**Custo.** Um host por template de SO. É o preço de Q-04, e é o preço correto: a alternativa é falsificação detectável.

### 7.5 GPU: real

Resolve Q-12, item 3 — o mais grave e o menos discutido.

**Por que não falsificar.** Declarar Intel UHD 630 enquanto a GPU real é NVIDIA produz **saída de shader diferente**. Detectores sofisticados comparam a saída renderizada com o renderer declarado. Falsificar renderização de GPU é inviável.

| Requisito | Descrição |
|---|---|
| **R-FP-10** | O renderer DEVE ser o real da GPU do cohort |
| **R-FP-11** | O host DEVE ter o driver na versão registrada no cohort; atualização de driver é evento de deriva (§7.8) |
| **R-FP-12** | Teste de conformidade DEVE comparar a saída de um shader de referência com a de um Chrome não modificado no mesmo host |

### 7.6 Fuso: por cohort

Resolve Q-13. No Windows não existe flag para fuso por processo: `TZ` não é respeitado de forma confiável, alterar o fuso do sistema é global, e patchar a camada de timezone/ICU afeta `Intl`, formatação de data e ordenação — superfície de risco alto (§5.3).

| Requisito | Descrição |
|---|---|
| **R-FP-13** | O fuso DEVE ser propriedade do cohort, configurado no SO do host |
| **R-FP-14** | `Accept-Language` DEVE derivar do locale do cohort |
| **R-FP-15** | `--lang` DEVE coincidir com o locale do cohort |
| **R-FP-16** | O fuso do cohort DEVE ser compatível com a geolocalização dos proxies dos seus perfis (validado no pré-voo) |

**Consequência aceita.** Um cohort = um fuso. Para ter quatro fusos, são necessários quatro cohorts, ou seja, quatro hosts. Isso é mais caro que a v2.0 prometia — e é a única forma de ter fuso real sem patch de risco alto.

### 7.7 Client Hints: conformidade, não patch

Resolve Q-08.

| Requisito | Descrição |
|---|---|
| **R-FP-17** | Client Hints NÃO DEVEM ser patchados. Derivam do build real |
| **R-FP-18** | Teste de conformidade por release DEVE comparar o conjunto de hints emitidos com o de um Chrome não modificado da mesma versão, incluindo valores de grease e ordem |
| **R-FP-19** | `ua_full_version` DEVE coincidir com a versão real do binário — garantido por construção, já que não há patch |

**Por que isso é melhor que a v2.0.** A v2.0 patchava hints e precisava manter o patch sincronizado com cada mudança de formato do Chrome. A v3.0 não patcha: os hints são os do build real, e o único trabalho é **verificar** que continuam corretos. Verificação é mais barata e mais confiável que patch.

### 7.8 Deriva programada

Resolve Q-05. A invariante I2' exige que mudanças sejam planejadas, não que não existam.

**Por que deriva é necessária.** Dispositivos reais derivam: o usuário atualiza o Chrome, troca o monitor, instala fontes, muda a escala, viaja. Um perfil bit a bit idêntico por dois anos é **mais** anômalo que um que deriva devagar. A estabilidade perfeita é uma assinatura.

| Evento de deriva | Gatilho | Escopo | Auditoria |
|---|---|---|---|
| Atualização de build | Release train (§5.4) | Todos os perfis do canal | Automática |
| Atualização de driver de GPU | Ciclo do cohort | Todos os perfis do cohort | Automática |
| Mudança de escala do Windows | Planejada, a cada 6–12 meses | Subconjunto do cohort | Manual, registrada |
| Mudança de resolução | Planejada, a cada 6–12 meses | Perfil individual | Manual, registrada |
| Re-imagem do host | Ciclo de vida do host | Todos os perfis do cohort | Automática |

> **R-DRV-01** — Toda mudança de sinal DEVE corresponder a um evento em `fingerprint_drift_plan`. Mudança sem evento é incidente, não deriva.
> **R-DRV-02** — A deriva DEVE ser monotônica e plausível: um perfil não volta a uma configuração anterior sem evento que justifique.
> **R-DRV-03** — A cadência DEVE ser irregular entre perfis. Deriva simultânea de todos os perfis do cohort é, ela mesma, um padrão.

**Resíduo.** Deriva programada é um padrão — só que mais lento e mais plausível que a alternativa. Não existe estabilidade realista e determinística ao mesmo tempo; a v3.0 escolhe plausibilidade e a torna auditável.

---

## 8. Camada comportamental

| Requisito | Descrição |
|---|---|
| **R-BEH-01** | Nenhum perfil abre duas vezes na mesma janela; o scheduler consulta o lock antes de emitir comando |
| **R-BEH-02** | Aberturas distribuídas com jitter, nunca em rajada |
| **R-BEH-03** | Limite de sessões simultâneas por identidade, configurável |
| **R-BEH-04** | Horários de operação dentro de janela plausível para o fuso do cohort |
| **R-BEH-05** | Intervalos entre ações com distribuição não uniforme (log-normal), nunca `sleep` fixo |
| **R-BEH-06** | Sequências de navegação não idênticas entre perfis |
| **R-BEH-07** | Automação com pausas e caminhos alternativos |
| **R-BEH-08** | Sequência de upload varia entre perfis (ordem de metadados, tempo entre etapas) |
| **R-BEH-09** | Uploads de perfis distintos não na mesma janela curta |
| **R-BEH-10** | Linha do tempo de ações registrada por perfil, para auditoria de padrão |
| **R-BEH-11** | Aberturas simultâneas no mesmo host limitadas a 8, para reduzir correlação de contenção de CPU (§3.1) |

> **Nota.** Esta camada reduz regularidade técnica. Ela **não** resolve similaridade de conteúdo — sinal de maior peso e fora de escopo (§17.3).

---

## 9. Antifalhas

### 9.1 Premissa

O sistema é julgado pelo que faz quando algo falha. As falhas silenciosas mais graves:

| Falha silenciosa | Aparência | Consequência real |
|---|---|---|
| Vazamento de IP real | Página carrega | Perfil se apresenta com IP que não é o do proxy |
| Deriva de fingerprint | Navegador abre | Perfil muda de identidade entre sessões |
| Perfil compartilhado | Dois operadores trabalham | Dois processos no mesmo `user-data-dir`; corrupção |
| Artefato de patch | Tudo funciona | Frota inteira comprometida ao mesmo tempo |
| Bypass de rede | Página carrega | Processo fora do perfil fala direto com a rede, sem auditoria |

### 9.2 Catálogo F01–F25

| ID | Falha | Detecção | Mitigação | Fallback | Sev. |
|---|---|---|---|---|---|
| F01 | Proxy indisponível | Pré-voo: TCP + handshake + eco pelo túnel | 2 tentativas; proxy `degraded` | Não abre | Alta |
| F02 | Túnel cai em runtime | Probe 20 s | Kill switch + reset de conexões | Página de bloqueio | **Crítica** |
| F03 | Vazamento de DNS | Domínio canário | Resolver remoto; bloquear UDP/53 | Encerrar sessão | **Crítica** |
| F04 | Vazamento de WebRTC | Coleta ICE canário | Política por modo (§6.4) + bloqueio STUN | Desabilitar WebRTC | **Crítica** |
| F05 | Lock órfão | Heartbeat ausente + PID inexistente | Reivindicar com nonce novo | Quarentena se houver dúvida | Média |
| F06 | Corrupção do `user-data-dir` | Verificação de arquivos-chave | Restaurar snapshot válido | Recriar perfil | Alta |
| F07 | Crash de renderer | Desconexão CDP | Recarregar aba; senão reiniciar | Quarentena | Média |
| F08 | Crash do processo principal | Heartbeat 30 s | Restart com backoff | Quarentena após 3 | Alta |
| F09 | OOM | RSS acima do limite | Encerrar perfis ociosos (LRU) | Recusar aberturas | Alta |
| F10 | Fingerprint incoerente | Validador pré-voo | Bloquear abertura | Regenerar seed (só antes do 1º uso) | Alta |
| F11 | Deriva não planejada | Comparação com `drift_plan` | Bloquear; abrir incidente | Congelar perfil | **Crítica** |
| F12 | Fuso/relógio divergente do proxy | Geo × timezone do cohort | Corrigir alocação de proxy | Bloquear abertura | Média |
| F13 | Disco cheio | Monitor de espaço | Pausar; limpar caches | Somente leitura | Alta |
| F14 | Corrupção do banco | Integrity check | Restaurar backup / PITR | Modo degradado | **Crítica** |
| F15 | Execução duplicada | Lock + idempotency + índice único | Rejeitar segundo comando (409) | — | Alta |
| F16 | Bypass de rede (updater, DoH, extensão) | Auditoria de conexões fora da política | Política + WFP | Encerrar sessão | **Crítica** |
| **F17** | **Proxy altera handshake TLS** | JA3/JA4 ≠ baseline | Rejeitar proxy; quarentena | Não abre | **Crítica** |
| **F18** | **Build fora do orçamento de integridade** | Gate de CI + catálogo | Bloquear build | Perfis do canal não abrem | **Crítica** |
| **F19** | **Cohort inválido** (SO/GPU/fonte/fuso divergente) | Inventário no provisionamento | Marcar cohort `invalid` | Perfis do cohort não abrem | Alta |
| **F20** | **Orçamento de banda excedido** | `bytes_uploaded` por perfil/mês | Alertar; bloquear upload | Upload adiado | Média |
| **F21** | **Interface atribuída sem link ou sem IP** | Health probe da interface | Perfil não abre (R-RN-04) | Não abre | Alta |
| **F22** | **Conexão fora da allowlist** | WFP + ETW | Bloquear e registrar (R-RN-18) | Sessão continua, alerta | Média |
| **F23** | **Conexão de processo não rastreado** | ETW × tabela `runs` | Quarentena do perfil (R-RN-35) | Encerrar sessão | **Crítica** |
| **F24** | **IPv6 fora da política** (só `Proxied`) | Health probe | Bloquear por SID; ativar bloqueio (R-RN-14) | Encerrar sessão | **Crítica** |
| **F25** | **Tráfego anômalo** (5× a mediana do cohort) | `traffic_daily` | Alertar; investigar (R-RN-25) | Sessão continua | Média |

### 9.3 Matriz fail-closed / fail-open

Regra: **o que afeta identidade ou rede falha fechado; o que afeta conveniência falha aberto.**

| Operação | Condição | Decisão | Justificativa |
|---|---|---|---|
| Abrir perfil | Proxy não verificado | **Fechar** | Abrir sem túnel cria sessão com IP real |
| Abrir perfil | JA3 divergente | **Fechar** | Tráfego deixa de parecer Chromium |
| Abrir perfil | Fingerprint incoerente | **Fechar** | Identidade contraditória é pior que ausência de sessão |
| Abrir perfil | Cohort inválido | **Fechar** | Sinais "reais" deixam de ser reais |
| Abrir perfil | Build fora do orçamento | **Fechar** | Risco de integridade não é negociável |
| Abrir perfil | Interface atribuída sem link | **Fechar** | Sair por outra interface expõe a rede errada |
| Abrir perfil | Allowlist em `enforce` sem aprovação | **Fechar** | Bloqueio não revisado quebra o produto |
| Abrir perfil | Telemetria indisponível | Abrir | Observabilidade não altera identidade |
| Navegar | Túnel caiu | **Fechar** | Vazamento é irreversível |
| Navegar | Health probe lento | Abrir com alerta | Latência não implica vazamento |
| Navegar | Conexão bloqueada pela allowlist | Abrir com alerta | Bloqueio é política, não vazamento |
| Navegar | Bypass confirmado (PID não rastreado) | **Fechar** | Processo fora do controle invalida a sessão |
| Navegar | IPv6 fora da política (modo `Proxied`) | **Fechar** | Vazamento é irreversível |
| Upload | Orçamento de banda excedido | **Fechar** | Custo descontrolado é falha de gestão |
| Salvar metadados | Banco indisponível | **Fechar** | Sem metadados não há auditoria nem lock |
| Salvar snapshot | Storage indisponível | Abrir com alerta | Snapshot é proteção, não pré-requisito |
| Automação | CDP não responde 15 s | **Fechar** | Sessão sem controle é órfã |
| Encerrar perfil | Processo não responde | Forçar término | Processo vivo bloqueia o perfil |
| Atualizar build | Regressão de fingerprint | **Fechar** | Versão com deriva contamina o canal |

### 9.4 Lock por heartbeat

Resolve Q-23. TTL puro cria uma janela em que o lock é liberado enquanto o processo ainda escreve.

| Requisito | Descrição |
|---|---|
| **R-LCK-01** | O lock DEVE ser renovado por heartbeat a cada 10 s enquanto o processo responder |
| **R-LCK-02** | A reivindicação de lock órfão DEVE verificar que o PID não existe **e** que o heartbeat parou há ≥ 30 s |
| **R-LCK-03** | O `SingletonLock` do próprio Chromium DEVE ser verificado como segunda barreira antes do spawn |
| **R-LCK-04** | Suspensão da máquina DEVE ser detectada (salto de relógio) e tratada como perda de heartbeat |
| **R-LCK-05** | Toda reivindicação de lock órfão DEVE ser auditada com o motivo |

**Resíduo.** Sempre existe uma janela entre "processo morreu" e "lock liberado". A correção é torná-la pequena e auditada, não zero.

### 9.5 Supervisão de processo

Resolve Q-20.

| Requisito | Descrição |
|---|---|
| **R-RES-01** | **Um Job Object por perfil**, não por agente. Crash do supervisor não pode derrubar todos os perfis |
| **R-RES-02** | `KILL_ON_JOB_CLOSE` por Job de perfil |
| **R-RES-03** | Watchdog em processo separado do que hospeda os Jobs |
| **R-RES-04** | Heartbeat em dois níveis: handle do processo + `Browser.getVersion` a cada 10 s |
| **R-RES-05** | Na inicialização, varrer `runs` com `ended_at IS NULL` e reconciliar com PIDs vivos |
| **R-RES-06** | Limite de memória e CPU por Job Object |
| **R-RES-07** | Encerramento em cascata: `Browser.close` → `WM_CLOSE` → `TerminateProcess` |

### 9.6 Timeouts e retentativas

| Operação | Timeout | Retries | Backoff | Circuit breaker |
|---|---|---|---|---|
| Verificação de proxy (inclui JA3) | 8 s | 2 | 1 s, 3 s | 3 falhas ⇒ `quarantined` 15 min |
| Spawn do Chromium | 10 s | 2 | 2 s, 8 s | 3 falhas/30 min ⇒ quarentena |
| Attach CDP (via gateway) | 15 s | 2 | 1 s, 4 s | — |
| Health probe de sessão | 3 s | 1 | — | 2 falhas ⇒ kill switch |
| Escrita no banco | 2 s | 3 | 100/300/900 ms | 5 falhas ⇒ modo degradado |
| Snapshot (perfil fechado) | 180 s | 1 | — | 2 falhas ⇒ alerta |
| Encerramento gracioso | 10 s | 0 | — | Estouro ⇒ término forçado |

> **R-RES-08** — O circuit breaker é **por proxy**, não global. Um proxy ruim não pode impedir a operação dos demais.

### 9.7 Níveis de degradação

| Nível | Condição | Comportamento |
|---|---|---|
| **L0** | Tudo saudável | Operação plena |
| **L1** | Telemetria ou snapshots indisponíveis | Opera; enfileira telemetria; adia snapshots |
| **L2** | Banco em leitura ou proxy escasso | Permite perfis abertos; bloqueia novas aberturas |
| **L3** | Risco de vazamento, corrupção ou integridade | Encerra sessões afetadas; bloqueia todos |

### 9.8 SLOs

| Indicador | SLO | Ação ao violar |
|---|---|---|
| Sucesso de abertura | ≥ 99,5% / 30 dias | Revisar proxies e builds |
| Latência de abertura (p95) | ≤ 8 s | Investigar attach CDP e disco |
| **Contenção de kill switch (p95)** | **≤ 3 s, medido** | Incidente crítico |
| Vazamentos de IP real | **0** | Incidente crítico; bloqueio de release |
| Deriva não planejada | 0 por release | Rollback |
| Builds fora do orçamento de integridade | 0 | Bloqueio de release |
| MTTR falha classe 1 | ≤ 60 s | Revisar watchdog |
| Perda de perfil | 0 | Incidente crítico |

---

## 10. Modelo de dados

```sql
CREATE TABLE hosts (
  id            UUID PRIMARY KEY,
  label         TEXT NOT NULL,
  os_template   TEXT NOT NULL,
  gpu_renderer  TEXT NOT NULL,
  driver_version TEXT NOT NULL,
  fonts_profile TEXT NOT NULL,
  timezone      TEXT NOT NULL,
  locale        TEXT NOT NULL,
  display_scale NUMERIC NOT NULL,
  status        TEXT NOT NULL DEFAULT 'active',
  provisioned_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE host_interfaces (
  id           UUID PRIMARY KEY,
  host_id      UUID NOT NULL REFERENCES hosts(id),
  name         TEXT NOT NULL,               -- "Wi-Fi", "Ethernet 2"
  kind         TEXT NOT NULL,               -- wifi | ethernet | cellular
  line_label   TEXT,                        -- identifica a LINHA, não a interface
  public_ip    INET,
  asn          TEXT,
  country      TEXT,
  status       TEXT NOT NULL DEFAULT 'unknown',  -- up | down | unknown
  last_seen_at TIMESTAMPTZ,
  UNIQUE (host_id, name)
);

CREATE TABLE cohorts (
  id            UUID PRIMARY KEY,
  host_id       UUID NOT NULL REFERENCES hosts(id),
  build_channel TEXT NOT NULL,
  max_profiles  INT  NOT NULL DEFAULT 15,
  status        TEXT NOT NULL DEFAULT 'active',
  validated_at  TIMESTAMPTZ,
  validation    JSONB
);

CREATE TABLE builds (
  id                UUID PRIMARY KEY,
  channel           TEXT NOT NULL,          -- stable-N | stable-N-1 | stable-N-2 | reference
  chromium_version  TEXT NOT NULL,
  patch_set         TEXT NOT NULL,          -- identifica o conjunto de patches
  integrity_budget  TEXT NOT NULL,          -- low | none
  binary_sha256     TEXT NOT NULL,
  status            TEXT NOT NULL,          -- candidate | canary | active | stale | retired
  released_at       TIMESTAMPTZ,
  UNIQUE (channel, chromium_version, patch_set)
);

CREATE TABLE profiles (
  id               UUID PRIMARY KEY,
  name             TEXT NOT NULL,
  cohort_id        UUID NOT NULL REFERENCES cohorts(id),
  build_id         UUID NOT NULL REFERENCES builds(id),
  seed_enc         BYTEA NOT NULL,          -- cifrado; nunca em claro
  fingerprint_id   UUID NOT NULL,
  proxy_id         UUID,
  interface_id     UUID REFERENCES host_interfaces(id),
  network_mode     TEXT NOT NULL DEFAULT 'direct',  -- direct | proxied
  data_dir         TEXT NOT NULL UNIQUE,
  status           TEXT NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE fingerprints (
  id           UUID PRIMARY KEY,
  profile_id   UUID NOT NULL REFERENCES profiles(id),
  version      INT  NOT NULL,
  payload_enc  BYTEA NOT NULL,              -- cifrado
  checksum     TEXT NOT NULL,
  validated_at TIMESTAMPTZ,
  validation   JSONB,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (profile_id, version)
);

CREATE TABLE fingerprint_drift_plan (
  id          UUID PRIMARY KEY,
  profile_id  UUID NOT NULL REFERENCES profiles(id),
  event_type  TEXT NOT NULL,                -- build|driver|scale|resolution|reimage
  scheduled_at TIMESTAMPTZ NOT NULL,
  applied_at  TIMESTAMPTZ,
  from_version INT,
  to_version   INT,
  reason      TEXT NOT NULL,
  actor       TEXT NOT NULL
);

CREATE TABLE proxies (
  id             UUID PRIMARY KEY,
  label          TEXT NOT NULL,
  protocol       TEXT NOT NULL,
  host           TEXT NOT NULL,
  port           INT  NOT NULL,
  secret_ref     TEXT NOT NULL,
  country        TEXT,
  asn            TEXT,
  kind           TEXT,
  billing        TEXT,                      -- metered | unmetered
  ja3_baseline   TEXT,
  ja3_observed   TEXT,
  reputation     TEXT,
  exclusive      BOOLEAN NOT NULL DEFAULT false,
  status         TEXT NOT NULL DEFAULT 'unknown',
  fail_streak    INT  NOT NULL DEFAULT 0,
  last_check_at  TIMESTAMPTZ
);

CREATE TABLE runs (
  id                   UUID PRIMARY KEY,
  profile_id           UUID NOT NULL REFERENCES profiles(id),
  build_id             UUID NOT NULL REFERENCES builds(id),
  agent_id             TEXT NOT NULL,
  pid                  INT,
  cdp_port             INT,
  started_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at             TIMESTAMPTZ,
  exit_code            INT,
  exit_reason          TEXT,
  fingerprint_checksum TEXT NOT NULL,
  containment_ms       INT
);

CREATE TABLE bandwidth_usage (
  profile_id  UUID NOT NULL REFERENCES profiles(id),
  month       DATE NOT NULL,
  bytes_up    BIGINT NOT NULL DEFAULT 0,
  bytes_down  BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (profile_id, month)
);

CREATE TABLE network_events (
  id          BIGSERIAL,
  at          TIMESTAMPTZ NOT NULL,
  run_id      UUID REFERENCES runs(id),
  profile_id  UUID REFERENCES profiles(id),
  pid         INT,
  domain      TEXT,
  remote_ip   INET,
  port        INT,
  protocol    TEXT,                        -- tcp | udp
  bytes_up    BIGINT NOT NULL DEFAULT 0,
  bytes_down  BIGINT NOT NULL DEFAULT 0,
  duration_ms INT,
  decision    TEXT NOT NULL,               -- allowed | blocked | observed
  rule_id     TEXT,
  PRIMARY KEY (id, at)
) PARTITION BY RANGE (at);

CREATE TABLE traffic_daily (
  profile_id  UUID NOT NULL REFERENCES profiles(id),
  day         DATE NOT NULL,
  bytes_up    BIGINT NOT NULL DEFAULT 0,
  bytes_down  BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (profile_id, day)
);

CREATE TABLE rtt_samples (
  id       BIGSERIAL PRIMARY KEY,
  host_id  UUID NOT NULL REFERENCES hosts(id),
  target   TEXT NOT NULL,
  at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  rtt_ms   NUMERIC NOT NULL,
  loss_pct NUMERIC
);

CREATE TABLE allowlist_entries (
  id          UUID PRIMARY KEY,
  cohort_id   UUID NOT NULL REFERENCES cohorts(id),
  domain      TEXT NOT NULL,
  mode        TEXT NOT NULL DEFAULT 'observe',  -- observe | enforce
  first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  approved_by TEXT,
  approved_at TIMESTAMPTZ,
  UNIQUE (cohort_id, domain)
);

CREATE TABLE audit_events (
  id         BIGSERIAL PRIMARY KEY,
  at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  profile_id UUID,
  detail     JSONB NOT NULL,
  prev_hash  TEXT,
  hash       TEXT NOT NULL,
  anchored_at TIMESTAMPTZ
);

CREATE INDEX ON runs (profile_id, started_at DESC);
CREATE INDEX ON audit_events (profile_id, at DESC);
CREATE INDEX ON proxies (status, fail_streak);
CREATE INDEX ON fingerprint_drift_plan (profile_id, scheduled_at);
CREATE INDEX ON network_events (profile_id, at DESC);
CREATE INDEX ON network_events (run_id, at DESC);
CREATE INDEX ON network_events (decision, at DESC) WHERE decision <> 'allowed';
CREATE INDEX ON traffic_daily (day DESC);
CREATE INDEX ON rtt_samples (host_id, target, at DESC);
CREATE INDEX ON allowlist_entries (cohort_id, mode);
```

Regras que o banco não expressa e o serviço garante:

- Um perfil nunca tem dois `runs` com `ended_at IS NULL`.
- `fingerprints.payload_enc` é imutável após o primeiro `run`; mudança exige `drift_plan`.
- `proxies.secret_ref` nunca contém a credencial.
- `profiles.seed_enc` nunca é descriptografado fora do Fingerprint Engine.
- `audit_events.hash` encadeia o anterior; `anchored_at` marca ancoragem externa.
- `profiles.interface_id` é obrigatório quando o host tem mais de uma interface ativa (R-RN-01).
- `network_events` é particionada por mês. Retenção de 30 dias para `decision = 'allowed'`; 1 ano para `blocked` e `observed` (R-RN-23).
- `network_events` com `run_id IS NULL` é bypass por definição e abre alerta (R-RN-21).
- `allowlist_entries.mode = 'enforce'` exige `approved_by` não nulo (R-RN-19).
- `traffic_daily` é derivada de `network_events` e reconstruível; `network_events` é a fonte.

---

## 11. Fluxos operacionais

### 11.1 Provisionamento de host e cohort

1. Instalar SO do template, com build específico.
2. Instalar driver de GPU na versão registrada.
3. Instalar exatamente o conjunto de fontes do template; verificar por inventário.
4. Configurar fuso, locale e escala do Windows.
5. Registrar host e cohort; validar (F19).
6. Instalar agente assinado; aplicar allowlist (P2).
7. Ativar BitLocker; criar `data_dir` com ACL.
8. Executar suíte de conformidade: canvas, WebGL, fontes, hints, fuso.

### 11.2 Criação de perfil

1. Operador escolhe **cohort** (não campos individuais).
2. Sistema verifica `max_profiles` do cohort (R-COH-04).
3. Gera `seed` criptográfica; deriva os sinais variáveis (tela, núcleos, memória).
4. Validador executa o grafo `C`; reprovação ⇒ falha com relatório.
5. Verifica dissimilaridade intra-cohort; colisão ⇒ nova seed (até 5 tentativas).
6. Aloca `data_dir` com ACL; grava metadados cifrados; emite `profile.create`.
7. Associa proxy compatível com o fuso do cohort; sem proxy, perfil fica `created`.

### 11.3 Snapshot

Resolve Q-19.

| Requisito | Descrição |
|---|---|
| **R-SNP-01** | Snapshot **somente** com o perfil fechado. Snapshot de diretório vivo é proibido |
| **R-SNP-02** | Após a cópia, verificar integridade: abrir SQLite, checar `Local State`, `Preferences`, `Cookies` |
| **R-SNP-03** | Gerar manifesto com checksums por arquivo |
| **R-SNP-04** | Snapshot é feito no encerramento gracioso, nunca em paralelo com o processo |
| **R-SNP-05** | Restauração DEVE verificar o manifesto antes de substituir o diretório |

**Por que.** `user-data-dir` contém SQLite com WAL e LevelDB. Copiar com o processo escrevendo produz estado inconsistente: o snapshot "existe", restaura, e o perfil volta com banco corrompido ou cookies truncados — falha que aparece semanas depois, durante recuperação de incidente.

### 11.4 Abertura

Ver §3.4. O health probe é a etapa que separa um sistema confiável de uma demonstração: confirma IP de saída = IP do proxy (pelo túnel), DNS resolvido remotamente, JA3 conforme baseline, e fingerprint observado = planejado.

### 11.5 Encerramento

1. `Browser.close` via CDP.
2. Aguarda 10 s; senão `TerminateProcess` na árvore do Job do perfil.
3. Verifica integridade do diretório.
4. Snapshot (perfil já fechado).
5. Libera lock; grava `run.end` com `exit_reason`.
6. Encerramento anormal ⇒ verificação antes da próxima abertura.

### 11.6 Desligamento do host

Resolve Q-27. A v2.0 não tinha este fluxo, e o host tem um dono que não é você.

| Requisito | Descrição |
|---|---|
| **R-SHT-01** | Janela de manutenção acordada e registrada (P5) |
| **R-SHT-02** | Windows Update configurado para não reiniciar fora da janela |
| **R-SHT-03** | 15 min antes da janela, o sistema encerra perfis graciosamente, com snapshot |
| **R-SHT-04** | Uploads em andamento são concluídos ou adiados, nunca interrompidos |
| **R-SHT-05** | Após reboot, reconciliação de `runs` abertos e verificação de `SingletonLock` |
| **R-SHT-06** | Reinício não planejado DEVE abrir incidente e marcar perfis afetados para verificação |

### 11.7 Queda de proxy em runtime

1. Probe a cada 20 s detecta falha.
2. Kill switch + reset de conexões; `containment_ms` registrado.
3. Página de bloqueio local; sessão aberta, sem tráfego.
4. `fail_streak++`; após 3 falhas, proxy `quarantined`.
5. Troca para reserva compatível (mesmo país/ASN) exige reinício + auditoria.
6. Sem reserva, encerramento controlado — nunca navegação direta.

### 11.8 Atualização de build

1. Novo build entra como `candidate`.
2. Regressão de fingerprint + conformidade de hints + teste de integridade.
3. Canário 48 h em 1 perfil por cohort.
4. Rollout 10% → 50% → 100%, com gate manual.
5. Migração de perfis com snapshot obrigatório.
6. Build anterior fica `retired` mas disponível por 30 dias.

---

## 12. Segurança

### 12.1 Ativos e controles

| Ativo | Ameaça | Controle |
|---|---|---|
| `user-data-dir` | Leitura por outro usuário ou backup não cifrado | ACL por SID + BitLocker + exclusão de backup não cifrado |
| Credenciais de proxy | Exposição em log, `argv` ou banco | Vault com envelope encryption; injeção em memória |
| **`seed` e `payload` de fingerprint** | Reconstrução da identidade | **Cifrados no banco; chave fora do banco; leitura só pelo serviço** |
| Endpoint CDP | Controle remoto por processo local | `cdp-gateway` com token; bind `127.0.0.1` |
| Metadados | Correlação indevida entre operadores | RBAC por perfil; auditoria de acesso |
| Auditoria | Adulteração | Hash encadeado + **ancoragem externa** |
| **`network_events`** | Reconstrução do comportamento por domínio | Retenção curta para `allowed`; acesso auditado; domínio nunca em log de aplicação |

### 12.2 O banco não é o mapa da identidade

Resolve Q-06.

| Requisito | Descrição |
|---|---|
| **R-SEC-07** | `profiles.seed_enc` e `fingerprints.payload_enc` DEVEM ser cifrados com AES-256-GCM, DEK por registro, KEK em DPAPI/TPM |
| **R-SEC-08** | A chave NÃO DEVE estar no banco nem no mesmo host do banco |
| **R-SEC-09** | Apenas o Fingerprint Engine descriptografa. Operadores e console nunca veem `seed` |
| **R-SEC-10** | `seed` NUNCA aparece em export, relatório, log ou resposta de API |
| **R-SEC-11** | Acesso a `fingerprints` é auditado por registro |

**Resíduo.** O serviço que descriptografa precisa da chave. O banco deixa de ser o alvo fácil, mas o serviço passa a ser. Não há como eliminar o ponto de concentração — só movê-lo para um lugar mais vigiado.

### 12.3 Requisitos gerais

- **R-SEC-01** — AES-256-GCM com DEK por segredo; KEK em DPAPI (estação) ou HSM/TPM (servidor).
- **R-SEC-02** — API local apenas em `127.0.0.1`, com token de sessão e verificação de `Origin`.
- **R-SEC-03** — Nenhum endpoint aceita caminho arbitrário de `user-data-dir`; caminho derivado do `profile_id`.
- **R-SEC-04** — Validação de entrada em todo campo que compõe linha de comando.
- **R-SEC-05** — Assinatura de código no agente; verificação de `binary_sha256` do build antes do spawn.
- **R-SEC-06** — Logs nunca contêm credenciais, cookies ou conteúdo de página.

### 12.4 CDP Gateway

Resolve Q-18. O CDP não tem autenticação nativa, e a porta é escrita em `DevToolsActivePort` dentro do `user-data-dir`, legível por qualquer processo do mesmo usuário.

| Requisito | Descrição |
|---|---|
| **R-SEC-12** | O CDP DEVE escutar apenas em `127.0.0.1`, em porta dinâmica |
| **R-SEC-13** | Todo acesso DEVE passar pelo `cdp-gateway`, com token efêmero por sessão |
| **R-SEC-14** | O gateway DEVE validar `Origin` e rejeitar conexões sem token |
| **R-SEC-15** | O token DEVE expirar ao fim do `run` |

### 12.5 Telemetria de rede

A auditoria de conexões (§6.8) é o ativo mais sensível que a camada de rede produz: a lista de domínios de um perfil é, na prática, o registro do que ele fez.

| Requisito | Descrição |
|---|---|
| **R-SEC-16** | `network_events.domain` NUNCA DEVE aparecer em log de aplicação, apenas no banco |
| **R-SEC-17** | Acesso a `network_events` DEVE ser auditado por consulta, não por sessão |
| **R-SEC-18** | Retenção de `decision = 'allowed'` DEVE ser de 30 dias; `blocked` e `observed`, 1 ano |
| **R-SEC-19** | Exportação de `network_events` DEVE ser cifrada e registrada em `audit_events` |

**Resíduo.** A auditoria existe para provar o que aconteceu, e provar exige guardar. Guardar domínios cria um ativo que, se vazado, descreve a operação inteira. A mitigação é retenção curta e acesso auditado — não ausência de registro, que anularia o propósito.
| **R-SEC-16** | Documentar explicitamente: **a fronteira real de segurança do CDP é a conta do Windows**, não o token |

**Resíduo.** Qualquer processo rodando como o mesmo usuário do Windows pode, em princípio, contornar o gateway. O token eleva o custo; não cria uma fronteira nova.

### 12.5 Backup

Resolve Q-25. O `user-data-dir` contém cookies de sessão ativos: quem tem o backup tem a sessão, e sessão de canal é acesso ao canal.

| Requisito | Descrição |
|---|---|
| **R-SEC-17** | Backup de perfil DEVE ser cifrado com chave **separada** da do Vault |
| **R-SEC-18** | Retenção curta (padrão: 7 dias), com expiração automática |
| **R-SEC-19** | Acesso a backup DEVE ser auditado e restrito a um papel |
| **R-SEC-20** | Backup de perfil DEVE ser tratado como material secreto, não como dado operacional |
| **R-SEC-21** | Backup NÃO DEVE residir em storage compartilhado sem cifra |

### 12.6 Auditoria ancorada

Resolve Q-26. Hash encadeado detecta remoção **se** o verificador tiver referência externa do último hash. Quem tem escrita no banco recalcula a cadeia inteira.

| Requisito | Descrição |
|---|---|
| **R-SEC-22** | O hash de topo DEVE ser ancorado periodicamente (padrão: 1 h) em storage append-only ou serviço externo |
| **R-SEC-23** | A ancoragem DEVE ser assinada com chave fora do host do banco |
| **R-SEC-24** | O documento e a UI DEVEM dizer "detectável e ancorada", nunca "imutável" |
| **R-SEC-25** | Verificação de cadeia DEVE comparar com a âncora externa, não apenas internamente |

---

## 13. Capacidade e custo

### 13.1 Capacidade medida

Resolve Q-24. Números da v2.0 eram de navegação; os reais incluem upload.

| Recurso | Ocioso | 1 aba | **Upload em andamento** |
|---|---|---|---|
| RAM | 180–250 MB | 300–450 MB | **700–1.100 MB** |
| CPU | < 1% | 3–8% | **15–35%** |
| Disco | 80–200 MB | — | + cache de preview |
| Handles | ~400 | ~600 | ~1.100 |

| Requisito | Descrição |
|---|---|
| **R-CAP-01** | O dimensionamento DEVE usar a coluna de upload, não a de aba ociosa |
| **R-CAP-02** | Uploads DEVEM ser serializados: máximo 2 simultâneos por host (R-NET-29) |
| **R-CAP-03** | Aberturas simultâneas limitadas a 8 por host (R-BEH-11) |
| **R-CAP-04** | A capacidade DEVE ser re-medida a cada mudança de build ou de versão do Studio |

**Dimensionamento com upload:** `perfis por host ≈ (RAM − 4 GB) / 1,0 GB`. Em 32 GB ⇒ 28 perfis; em 16 GB ⇒ 12. O N alvo de 15 por host exige 32 GB.

### 13.2 Curva de escala

Resolve Q-29.

| N | Cohorts/hosts | O que funciona | O que cede |
|---|---|---|---|
| 1–15 | 1 | Operação manual, atenção individual | Nada relevante |
| 15–30 | 2 | Scheduler, quarentena, canário | Capacidade de upload, contenção de CPU |
| 30–100 | 4–7 | Agente remoto, rollout escalonado | Custo de banda, coordenação de lock |
| 100–300 | 7–20 | Orquestração real | Custo por perfil domina; dissimilaridade difícil de manter |
| 300+ | 20+ | — | O modelo econômico não fecha (§13.3) |

**A v1 é 30 perfis / 2 hosts.** Acima de 100, a arquitetura precisa ser reavaliada, não apenas escalada.

### 13.3 Modelo de custo

Resolve Q-30. O item dominante muda com N, e nenhum dos dois estava na v2.0.

| Item | Faixa mensal por perfil | Observação |
|---|---|---|
| Proxy (navegação) | US$ 5–15 | Medido por GB |
| **Banda de upload** | **US$ 0–80** | Zero se plano não medido; domina em N pequeno com volume |
| Hardware amortizado | US$ 3–8 | 32 GB por host, 15 perfis |
| Engenharia do fork (modo A) | US$ 40–120 em N=30; cai com N | 0,5–0,75 FTE rateado |
| Operação e suporte | US$ 10–30 | — |

| Faixa de N | Item dominante |
|---|---|
| N ≤ 30 | **Engenharia do fork** (modo A) ou **banda** (se medido) |
| N 30–100 | **Banda de upload** |
| N > 100 | **Banda + proxy**, com engenharia diluída |

> **R-COST-01** — O modelo DEVE ser preenchido com os números reais do provedor antes do primeiro upload (R-NET-28).
> **R-COST-02** — Se o custo por perfil exceder o retorno por canal, o N alvo DEVE ser reduzido. A arquitetura não tem opinião sobre o retorno; tem sobre o custo.

---

## 14. Stack e estrutura do repositório

| Camada | Tecnologia | Justificativa |
|---|---|---|
| Navegador | Chromium estável + fork de 2 módulos (modo A) ou produto de terceiro (modo B) | Superfície mínima |
| Núcleo | Rust | Controle de memória, spawn, FFI com APIs do Windows |
| Control Plane | Go | Concorrência, binário único, gRPC + Prometheus |
| Desktop | Tauri 2 + React | Binário leve, acesso nativo |
| Console | Next.js (App Router) | Administração remota, SSR para relatórios |
| Banco | PostgreSQL 16 | Transações, JSONB, PITR |
| Fila | Redis Streams | Comandos assíncronos |
| Observabilidade | OpenTelemetry + Prometheus + Grafana + Loki | Correlação por `profile_id`/`run_id` |
| Segredos | DPAPI / Vault + TPM | Chave fora do processo de aplicação |

```
antidetect/
├─ crates/
│  ├─ core/            # domínio: perfil, cohort, lock por heartbeat
│  ├─ fingerprint/     # gerador, validador, grafo C, drift plan
│  ├─ network/         # NetworkProvider: Direct + Proxied
│  │  ├─ provider.rs   # trait NetworkProvider (R-RN-40)
│  │  ├─ direct.rs     # modo Direct
│  │  ├─ proxied.rs    # modo Proxied
│  │  ├─ interface.rs  # vinculação de interface (R-RN-01)
│  │  ├─ wfp.rs        # filtros por SID
│  │  ├─ etw.rs        # auditoria de conexões
│  │  ├─ dns.rs        # política de DNS
│  │  ├─ webrtc.rs     # política por modo
│  │  ├─ ipv6.rs       # bloqueio por SID
│  │  ├─ allowlist.rs  # política de destino
│  │  ├─ bypass.rs     # detecção de bypass
│  │  ├─ traffic.rs    # contabilidade e limite de conexões
│  │  ├─ qos.rs        # limite de banda
│  │  ├─ rtt.rs        # baseline de latência
│  │  ├─ killswitch.rs # contenção
│  │  ├─ health.rs     # JA3/JA4
│  │  ├─ probe.rs      # probe pelo túnel
│  │  └─ breaker.rs    # circuit breaker
│  ├─ supervisor/      # spawn, Job por perfil, watchdog
│  └─ vault/           # envelope encryption, seed cifrada
├─ services/
│  ├─ control-plane/   # API, scheduler, audit, anchor
│  ├─ agent/           # executa Chromium no host
│  └─ cdp-gateway/     # proxy autenticado do CDP
├─ apps/
│  ├─ desktop/         # Tauri
│  └─ console/         # Next.js
├─ chromium/
│  ├─ patches/         # exatamente 2 módulos: navigator, screen
│  └─ build/           # build reprodutível por canal
├─ cohorts/            # JSON de hosts e cohorts
├─ config/
│  └─ deployment.yaml  # modo A ou B (R-MODE-01)
├─ tests/
│  ├─ contract/
│  ├─ chaos/
│  ├─ fingerprint-regression/
│  ├─ hints-conformance/
│  └─ integrity/
└─ docs/
   ├─ ARQUITETURA-ANTIDETECT-YOUTUBE.md
   ├─ PRD-00-INDICE.md
   ├─ PRD-01-PLANO-GERAL.md
   ├─ subplanos/
   │  ├─ SP-00-BOOTSTRAP.md
   │  ├─ SP-01-FUNDACAO.md
   │  ├─ SP-02-SUPERVISOR.md
   │  ├─ SP-03-DADOS.md
   │  ├─ SP-04-CONTROL-PLANE.md
   │  ├─ SP-05-COHORT-BUILD.md
   │  ├─ SP-06-FINGERPRINT.md
   │  ├─ SP-07-REDE-BASE.md
   │  ├─ SP-08-REDE-POLITICA.md
   │  ├─ SP-09-REDE-AUDITORIA.md
   │  ├─ SP-10-SESSAO.md
   │  ├─ SP-11-DESKTOP.md
   │  ├─ SP-12-CONSOLE.md
   │  ├─ SP-13-PROXY.md
   │  ├─ SP-14-OPERACAO.md
   │  └─ SP-15-AUTOMACAO.md
   ├─ ONDE-A-ARQUITETURA-QUEBRA.md
   ├─ hipoteses.md
   └─ adr/
```

---

## 15. Backlog de implementação

Ordem não negociável: identidade sem isolamento confiável produz vazamento; isolamento sem rede confiável produz exposição de IP.

> **Execução.** Este backlog é a fonte das tarefas. O plano de execução está em `docs/PRD-00-INDICE.md` (mapa e regras), `docs/PRD-01-PLANO-GERAL.md` (fases, dependências, marcos) e `docs/subplanos/SP-XX-*.md` (um documento por sub-plano, com prompt pronto para o IDE).

### Fase 0 — Fundação

| ID | Tarefa | Arquivos | Critério de aceitação |
|---|---|---|---|
| T-001 | Declarar modo de implantação e recusar iniciar sem ele | `config/deployment.yaml`, `crates/core/mode.rs` | Sem modo, o sistema não sobe |
| T-002 | Job Object **por perfil** + watchdog separado | `crates/supervisor/launch.rs` | Crash do supervisor não derruba perfis de outros Jobs |
| T-003 | Lock por heartbeat + verificação de PID + `SingletonLock` | `crates/core/lock.rs` | Lock órfão reivindicado só após 30 s sem heartbeat e PID morto |
| T-004 | Alocação de `data_dir` com ACL | `crates/core/profile.rs` | Acessível apenas pelo SID do serviço |
| T-005 | Logs estruturados com `profile_id`/`run_id`/`build_id` | `crates/core/telemetry.rs` | Toda linha correlacionável |
| T-006 | Encerramento em cascata | `crates/supervisor/terminate.rs` | `Browser.close` → `WM_CLOSE` → `TerminateProcess` |

**Saída:** 15 perfis abrem e fecham sem órfãos em teste de 8 h.

### Fase 1 — Cohort e build

| ID | Tarefa | Arquivos | Critério de aceitação |
|---|---|---|---|
| T-010 | Cohort Registry com validação de inventário | `crates/core/cohort.rs` | Cohort com SO/GPU/fonte/fuso divergente é marcado `invalid` (F19) |
| T-011 | Build Registry com catálogo e checksum | `services/control-plane/builds.rs` | Build fora do catálogo não abre |
| T-012 | Gate de orçamento de integridade no CI | `tests/integrity/` | Build com patch fora da lista falha (F18) |
| T-013 | Suíte de conformidade de ambiente | `tests/fingerprint-regression/` | Canvas, WebGL, fontes, fuso e hints conformes ao baseline |
| T-014 | Distribuição de perfis entre canais | `services/control-plane/scheduler.rs` | Distribuição 60/30/10 respeitada |
| T-015 | Canário permanente com alerta | `services/control-plane/canary.rs` | Degradação do canário abre incidente com build como suspeito |

**Saída:** 2 cohorts, 3 canais, canário ativo, zero divergência de conformidade.

### Fase 2 — Rede

A fase se divide em duas. **2A vale nos dois modos de rede** e é obrigatória. **2B só existe no modo `Proxied`** e pode ser adiada sem bloquear o resto do sistema — desde que a abstração de T-020 esteja pronta.

Ordem dentro da fase: a abstração primeiro, depois os controles baratos de efeito imediato, depois os que dão visibilidade, depois os específicos de proxy.

#### Fase 2A — Comum aos dois modos

| ID | Tarefa | Arquivos | Critério de aceitação |
|---|---|---|---|
| T-020 | `NetworkProvider` com `Direct` e `Proxied` | `crates/network/provider.rs` | Troca por configuração; `Proxied` passa nos testes de contrato desligado (R-RN-40…43) |
| T-021 | Política de WebRTC derivada do modo | `crates/network/webrtc.rs` | Nenhum candidato ICE com IP privado (R-RN-10…12) |
| T-022 | Política de DNS por cohort + bloqueio UDP/53 por SID | `crates/network/dns.rs` | Domínio canário confirma o caminho (R-RN-06…09) |
| T-023 | WFP por SID: allowlist de destino | `crates/network/wfp.rs` | Tentativa fora da lista é bloqueada e registrada (R-RN-16…19) |
| T-024 | Modo observação da allowlist | `crates/network/allowlist.rs` | Duas semanas registrando antes de ativar bloqueio |
| T-025 | Auditoria de conexões via ETW | `crates/network/etw.rs` | Toda conexão atribuída a um `run_id` (R-RN-20…23) |
| T-026 | Detecção de bypass | `crates/network/bypass.rs` | Conexão de PID não rastreado abre alerta alto (R-RN-33…35) |
| T-027 | Vinculação de interface por perfil | `crates/network/interface.rs` | Perfil só abre conexão pela interface atribuída (R-RN-01…05) |
| T-028 | Contabilidade de tráfego + limite de conexões | `crates/network/traffic.rs` | Alerta em desvio de 5× e acima de 200 conexões (R-RN-24…29) |
| T-029 | QoS por perfil + baseline de RTT + capacidade de IPv6 | `crates/network/qos.rs`, `rtt.rs`, `ipv6.rs` | 20 Mbps por perfil; série de 30 dias; IPv6 desligado e pronto (R-RN-13…15, 30…39) |

**Saída (2A):** modo `Direct` operando com allowlist, auditoria, detecção de bypass e vinculação de interface; nenhum candidato ICE com IP privado; toda conexão atribuída a um `run_id`.

#### Fase 2B — Só no modo `Proxied`

| ID | Tarefa | Arquivos | Critério de aceitação |
|---|---|---|---|
| T-060 | Proxy Manager com binding 1:1 e reserva | `crates/network/proxied.rs` | Nenhum proxy compartilhado; reserva alocada (R-NET-01…05) |
| T-061 | Health check com JA3/JA4 vs baseline | `crates/network/health.rs` | Proxy que altera handshake é rejeitado (F17) |
| T-062 | Kill switch WFP + reset de conexões | `crates/network/killswitch.rs` | `containment_ms` p95 ≤ 3 s medido sob 15 perfis |
| T-063 | DNS pelo túnel + `socks5h` verificado | `crates/network/dns.rs` | Domínio canário nunca resolve local (R-NET-06…09) |
| T-064 | **Probe atravessando o túnel** | `crates/network/probe.rs` | Probe do host é impossível por construção (R-NET-22) |
| T-065 | Circuit breaker por proxy | `crates/network/breaker.rs` | 3 falhas ⇒ quarentena 15 min |
| T-066 | Medição de banda por perfil/mês + alerta | `services/control-plane/bandwidth.rs` | Orçamento excedido bloqueia upload (F20) |

**Saída (2B):** queda de proxy sem nenhuma conexão direta; JA3 conforme; contenção medida.

> **Regra de sequenciamento.** T-020 é pré-requisito de tudo. T-021 e T-022 são o melhor retorno por esforço de toda a fase — duas políticas e você remove um sinal de correlação e fecha um caminho de resolução. T-025 e T-026 são o par que dá visibilidade: sem eles, você não sabe o que o navegador fez, só o que deveria ter feito.

### Fase 3 — Identidade

| ID | Tarefa | Arquivos | Critério de aceitação |
|---|---|---|---|
| T-030 | Gerador determinístico por seed (só sinais variáveis) | `crates/fingerprint/generate.rs` | Mesma seed ⇒ mesmo checksum |
| T-031 | Validador com grafo `C` versionado (3 regras) | `crates/fingerprint/validate.rs` | 100% dos perfis aprovados em pré-voo |
| T-032 | Patch de `navigator.*` e `screen.*` — **somente** | `chromium/patches/` | Nenhuma outra superfície alterada |
| T-033 | Teste de integridade de função nativa | `tests/integrity/` | `toString` de funções nativas intacto |
| T-034 | Deriva programada com `drift_plan` | `crates/fingerprint/drift.rs` | Mudança sem evento é incidente (F11) |
| T-035 | Cifra de `seed` e `payload` | `crates/vault/` | Nunca em claro no banco, log ou API |
| T-036 | Teste de dissimilaridade com dois limiares | `tests/fingerprint-regression/` | `L_inter` e `L_intra` respeitados |

**Saída:** zero incoerências; zero deriva não planejada; seed nunca exposta.

### Fase 4 — Operação

| ID | Tarefa | Arquivos | Critério de aceitação |
|---|---|---|---|
| T-040 | API com idempotência | `services/control-plane/` | Repetição devolve mesma resposta |
| T-041 | RBAC e auditoria com ancoragem externa | `services/control-plane/audit.rs` | Verificação compara com âncora, não só interna |
| T-042 | App desktop (listar, abrir, encerrar, saúde) | `apps/desktop/` | Operador não usa CLI |
| T-043 | Snapshot só com perfil fechado + manifesto | `crates/core/snapshot.rs` | Snapshot de diretório vivo é rejeitado |
| T-044 | Procedimento de desligamento do host | `services/agent/shutdown.rs` | Encerramento gracioso 15 min antes da janela |
| T-045 | Backup cifrado com chave separada | `crates/vault/backup.rs` | Backup ilegível sem a chave de backup |

**Saída:** operador abre e encerra pela UI, com auditoria ancorada e desligamento seguro.

### Fase 5 — Automação e escala

| ID | Tarefa | Arquivos | Critério de aceitação |
|---|---|---|---|
| T-050 | `cdp-gateway` com token efêmero | `services/cdp-gateway/` | Sem token, sem controle; token expira no fim do run |
| T-051 | Integração Playwright/Puppeteer | `apps/console/lib/automation.ts` | Sessão abre, executa e encerra |
| T-052 | Agente remoto com pull de tarefas | `services/agent/` | Nenhuma porta de entrada exposta |
| T-053 | Release train automatizado | `services/control-plane/release.rs` | Lag máximo de 1 release; rollout 10/50/100 |
| T-054 | Suíte de caos completa | `tests/chaos/` | Recuperação dentro do SLO |

**Saída:** 30 perfis em 2 hosts com SLO cumprido.

---

## 16. Validação

### 16.1 O que a validação prova — e o que não prova

Resolve Q-31 na prática, não só na declaração.

| A §16 prova | A §16 **não** prova |
|---|---|
| Que o sistema é internamente coerente | Que o sistema não é detectado |
| Que os sinais são estáveis e a deriva é planejada | Que os sinais são os que importam |
| Que os perfis são dissimilares segundo a métrica | Que são dissimilares segundo o detector real |
| Que falhas levam a parada, não a vazamento | Que não há falha desconhecida |

> **R-VAL-01** — Todo relatório de validação DEVE incluir esta tabela. Sem ela, o relatório está afirmando mais do que mediu.

### 16.2 Níveis de teste

| Nível | Cobre | Critério de saída |
|---|---|---|
| Unitário | Gerador/validador, lock, parser de proxy | Cobertura ≥ 85% nos módulos críticos |
| Contrato | Interfaces gRPC/OpenAPI | Nenhuma quebra de compatibilidade |
| Integração | Abertura real com proxy simulado | Fluxos §11.1–11.8 verdes |
| **Conformidade de ambiente** | Canvas, WebGL, fontes, fuso, hints vs. baseline | Zero divergência |
| **Integridade** | Função nativa, orçamento de patch | Zero patch fora da lista |
| **Política de rede** | Allowlist, vinculação de interface, IPv6, candidato ICE | Zero conexão fora da política; zero candidato com IP privado |
| Caos | Matar proxy, processo, encher disco, corromper arquivo, cortar rede | Nenhum vazamento; recuperação no SLO |
| Regressão de fingerprint | Esperado × observado por sinal, a cada release | Zero divergências bloqueantes |
| Dissimilaridade | 1.000 perfis, dois limiares | Nenhum par abaixo do limiar |
| Soak | 24 h com 15 perfis, incluindo upload | Sem crescimento de memória; sem órfãos |

### 16.3 Os testes que invalidam a release

Quatro testes. A falha de qualquer um bloqueia a release independentemente de todos os outros estarem verdes.

| # | Teste | Modo | O que verifica |
|---|---|---|---|
| 1 | **Vazamento de IP** | `Proxied` | Derrubar o proxy e verificar que nenhuma conexão saiu do host sem passar pelo túnel |
| 2 | **Bypass** | Ambos | Abrir um processo fora do `run` e verificar que a conexão é bloqueada e alertada (F23) |
| 3 | **Candidato ICE** | Ambos | Coletar ICE e verificar que nenhum candidato contém IP privado (R-RN-12) |
| 4 | **Vinculação de interface** | `Direct` | Forçar saída pela interface não atribuída e verificar bloqueio no kernel (R-RN-02) |

**Por que o teste 2 é o mais importante no modo `Direct`.** Sem proxy, não há túnel para vazar — mas há processo para escapar. Um updater ou extensão falando direto com a rede não aparece em nenhum outro teste, e é a falha silenciosa mais provável dessa variante.

### 16.4 Checklist de pré-voo

| # | Verificação | Falha ⇒ |
|---|---|---|
| 1 | Lock adquirido com heartbeat válido | 409 · perfil ocupado |
| 2 | Cohort válido (SO, GPU, fontes, fuso) | 409 · cohort inválido (F19) |
| 3 | Build no catálogo e dentro do orçamento | 409 · build bloqueado (F18) |
| 4 | Fingerprint validado contra o grafo `C` | 409 · incoerência |
| 5 | Checksum do fingerprint confere | 409 · investigar adulteração |
| 6 | Proxy responde a TCP + handshake + eco **pelo túnel** | 503 · proxy indisponível |
| 7 | JA3/JA4 conforme baseline do canal | 503 · proxy rejeitado (F17) |
| 8 | Geo do IP coerente com fuso do cohort | 409 · incoerência de região |
| 9 | Espaço em disco ≥ 2 GB | 507 · disco insuficiente |
| 10 | Integridade do diretório verificada | 500 · restaurar snapshot |
| 11 | Kill switch armado | 500 · não abrir sem proteção |
| 12 | Após abrir: IP de saída = IP do proxy | Encerrar imediatamente |
| 13 | Após abrir: fingerprint observado = planejado | Encerrar e abrir incidente |
| 14 | Interface atribuída com link e IP válido | 409 · interface indisponível (F21) |
| 15 | Allowlist do cohort carregada e aprovada | 500 · não abrir sem política |
| 16 | IPv6 bloqueado por SID (modo `Proxied`) | 500 · vazamento potencial (F24) |
| 17 | Após abrir: nenhum candidato ICE com IP privado | Encerrar imediatamente |

### 16.5 Checklist de release

- [ ] Conformidade de ambiente verde (canvas, WebGL, fontes, fuso, hints)
- [ ] Integridade verde (nenhum patch fora da lista)
- [ ] Regressão de fingerprint sem divergências bloqueantes
- [ ] Teste de vazamento de IP verde
- [ ] Teste de bypass verde (processo não rastreado bloqueado e alertado)
- [ ] Política de rede verde: allowlist, interface, IPv6, candidato ICE
- [ ] Contenção de kill switch medida e dentro do SLO
- [ ] Caos completo: processo, disco, rede, banco
- [ ] Soak de 24 h com upload, sem crescimento de memória
- [ ] Canário 48 h sem degradação
- [ ] Migração de perfil testada com snapshot e rollback
- [ ] Auditoria de dependências e assinatura de binários
- [ ] Runbooks atualizados
- [ ] Build anterior disponível por 30 dias

---

## 17. Limites e conformidade

### 17.1 O que este sistema faz

Reduz a **correlação técnica** entre perfis nas camadas 1–5, comprando sinais reais com hosts em vez de falsificá-los. Isso é engenharia legítima e é o que este documento especifica.

### 17.2 Limites técnicos declarados

| Limite | Consequência |
|---|---|
| Perfis no mesmo cohort compartilham CPU, GPU, áudio e relógio | Correlacionáveis por construção (§3.1) |
| Build patchado não reproduz conteúdo protegido | Widevine não é licenciável para build próprio (§1.5) |
| Mecanismos de integridade do cliente não são públicos | Risco residual de interferência (§5.3) |
| Um cohort = um fuso | Quatro fusos exigem quatro hosts (§7.6) |
| Não há oráculo | Eficácia não é mensurável (§2.4) |

### 17.3 Fora de escopo — as camadas de maior peso

| Camada | Por que não é resolvível pelo navegador |
|---|---|
| **Grafo de contas** | E-mail de recuperação, telefone, pagamento e AdSense são registrados no servidor. Dois canais com o mesmo telefone são o mesmo operador, com qualquer fingerprint |
| **Conteúdo** | Títulos, thumbnails, roteiro, voz e edição são analisados por similaridade semântica. É o sinal de maior peso e o único que o sistema não toca |
| **Histórico** | Sinais acumulados antes da adoção do sistema continuam existindo |
| **Reputação de IP** | Um proxy queimado anula um fingerprint perfeito |

> **R-SCP-01** — Nenhum material interno pode afirmar que o sistema "não é detectável". A afirmação correta é: "reduz a correlação técnica entre perfis e mantém cada perfil internamente coerente e plausível".

### 17.4 Gestão de mudança da plataforma

As regras mudam sem aviso e sem obrigação de detalhamento. Um mecanismo novo pode invalidar uma decisão de arquitetura inteira, e você descobre pelo sintoma.

| Requisito | Descrição |
|---|---|
| **R-CHG-01** | Manter o canal `reference` como baseline: se um fluxo funciona nele e falha no patchado, a diferença é atribuída ao patch |
| **R-CHG-02** | Registrar toda mudança observada de comportamento em `docs/hipoteses.md` |
| **R-CHG-03** | Revisar o orçamento de integridade (§5.3) a cada release do Chromium e a cada mudança observada |

### 17.5 Uso aceitável e limites explícitos

**Aceitável:** gestão de múltiplos canais próprios ou de clientes com autorização; QA de sites próprios em múltiplos perfis; pesquisa de mercado por geografia; separação de contextos por privacidade.

**Limites:**

- O sistema **não deve** ser usado para contornar punições, suspensões ou banimentos. O YouTube declara expressamente que contornar restrições usando canais novos ou existentes pode causar o encerramento de **todos** os canais. Criar canal novo para escapar de sanção é, além de violação de termos, o caminho mais curto para perder a operação inteira.
- O sistema **não deve** automatizar criação de contas, publicação em massa ou engajamento artificial.
- O sistema **não deve** ser usado para fraude, evasão fiscal ou acesso não autorizado.

**A engenharia deve recusar a construir:**

| Pedido | Motivo |
|---|---|
| Geração de identidades falsas (documentos, telefones, pagamento) | Fraude de identidade |
| Bypass de verificação de identidade (KYC) | Viola termos e legislação antifraude |
| Rotação automática de contas após banimento | Definição operacional de evasão de sanção |
| Fingerprint aleatório por sessão | Tecnicamente pior e o padrão mais detectável que existe |

### 17.6 Proteção de dados

Perfis contêm cookies de sessão, que são dados pessoais quando vinculados a uma pessoa. O diretório de perfis deve ser tratado como base de dados pessoais: acesso restrito, criptografia em repouso, registro de acesso, retenção definida e eliminação sob solicitação.

---

## Apêndice A — Flags e políticas

| Categoria | Flag / política | Efeito |
|---|---|---|
| Isolamento | `--user-data-dir=<path>` | Diretório de estado da instância |
| Isolamento | `--profile-directory=Default` | Subperfil dentro do diretório |
| Primeiro uso | `--no-first-run`, `--no-default-browser-check` | Suprime assistentes |
| Rede | `--proxy-server=<scheme>://host:port` | Proxy da instância — **só no modo `Proxied`** |
| Rede | `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE <proxy>"` | Impede resolução local — **só no modo `Proxied`** |
| Rede | `--disable-background-networking` | Reduz tráfego fora do perfil |
| Rede | `--disable-component-update` | Impede update em segundo plano |
| Rede | `--no-pings` | Desativa hyperlink auditing |
| Idioma | `--lang=<locale do cohort>`, `--accept-lang=<do cohort>` | Locale coerente |
| Janela | `--window-size=<resolução do perfil>` | Coerência com `screen.*` |
| Automação | `--remote-debugging-port=0` | Porta dinâmica; acesso só via gateway |
| Política | `SyncDisabled=1` | Desativa sincronização |
| Política | `MetricsReportingEnabled=0` | Desativa telemetria |
| Política | `BrowserSignin=0` | Impede login de navegador |
| Política | `PasswordManagerEnabled=0`, `AutoFillEnabled=0` | Reduz estado sensível |
| Política | `WebRtcIPHandlingPolicy` | **Depende do modo** — ver abaixo (§6.4) |
| Política | `DnsOverHttpsMode=off` | Evita resolução concorrente |

**`WebRtcIPHandlingPolicy` por modo de rede:**

| Modo | Valor | Efeito |
|---|---|---|
| `Proxied` | `disable_non_proxied_udp` | Nenhum candidato ICE sem túnel |
| `Direct` | `default_public_interface_only` | Oculta IP local, mantém WebRTC |

Nunca use `default_public_and_private_interfaces`: expõe o IP local, que é o mesmo para todos os perfis do host.

```powershell
$p = "HKLM:\Software\Policies\Google\Chrome"
New-Item -Path $p -Force | Out-Null
Set-ItemProperty -Path $p -Name "SyncDisabled" -Value 1
Set-ItemProperty -Path $p -Name "MetricsReportingEnabled" -Value 0
Set-ItemProperty -Path $p -Name "BrowserSignin" -Value 0
Set-ItemProperty -Path $p -Name "PasswordManagerEnabled" -Value 0
Set-ItemProperty -Path $p -Name "AutoFillEnabled" -Value 0
Set-ItemProperty -Path $p -Name "DnsOverHttpsMode" -Value "off"

# Derivado do modo de rede (R-RN-11) — nunca fixo
$webrtc = if ($env:NETWORK_MODE -eq "proxied") {
  "disable_non_proxied_udp"
} else {
  "default_public_interface_only"
}
Set-ItemProperty -Path $p -Name "WebRtcIPHandlingPolicy" -Value $webrtc
```

Validar em `chrome://policy`.

---

## Apêndice B — Superfície de patch (v3.0)

| Superfície | Módulo | Dificuldade | Risco de regressão | Status |
|---|---|---|---|---|
| `navigator.hardwareConcurrency` | `third_party/blink/renderer/core/frame/navigator*` | Baixa | Baixo | **Patch** |
| `navigator.deviceMemory` | `third_party/blink/renderer/core/frame/navigator*` | Baixa | Baixo | **Patch** |
| `screen.*`, `devicePixelRatio` | `third_party/blink/renderer/core/frame/screen*` | Baixa | Baixo | **Patch** |
| `navigator.userAgent`, `platform` | — | — | — | Real (build) |
| Client Hints | — | — | — | Real (build) |
| Canvas | — | — | — | Real (ambiente) |
| WebGL | — | — | — | Real (cohort) |
| AudioContext | — | — | — | Real (ambiente) |
| Fontes | — | — | — | Real (cohort) |
| Fuso / locale | — | — | — | Real (cohort) |
| TLS / JA3-JA4 | — | — | — | **Não alterar** |
| HTTP/2 | — | — | — | **Não alterar** |

> **R-CHR-01** — Manter o fork o mais próximo possível do Chromium estável, com os dois módulos isolados atrás de um único ponto de injeção (`FingerprintProvider`).

---

## Apêndice C — Runbooks

**RB-01 · Perfil não abre (proxy reprovado)**
1. `GET /profiles/{id}/health` para saber qual verificação falhou.
2. `POST /proxies/{id}/check` — inclui JA3.
3. Se `quarantined`, verificar `fail_streak` e acionar a reserva.
4. Se JA3 divergente, rejeitar o proxy e abrir ticket com o provedor.
5. Registrar a troca em auditoria; nunca editar o binding direto no banco.

**RB-02 · Kill switch acionado**
1. Confirmar bloqueio na tabela WFP e ler `containment_ms`.
2. Identificar causa: provedor, credencial expirada ou saturação.
3. Não desativar o kill switch para "testar" — testar em perfil de laboratório.
4. Encerrar sessões afetadas e registrar a janela.
5. Se houve conexão fora do túnel, tratar como incidente de exposição.

**RB-03 · Canário degradou**
1. Comparar canário × resto do cohort.
2. Se só o canário: suspeitar do build do canal dele; verificar `build_id`.
3. Se todos: suspeitar de ambiente compartilhado (driver, rede, proxy).
4. Reverter o canal do canário para o build anterior e observar 2 h.
5. Registrar em `docs/hipoteses.md`.

**RB-04 · Deriva não planejada**
1. Comparar fingerprint observado com `fingerprints.payload_enc` (via serviço).
2. Verificar se existe evento em `fingerprint_drift_plan` que justifique.
3. Sem evento: classificar (build, driver, patch quebrado, API removida).
4. Se bloqueante, congelar o perfil e abrir incidente.
5. Abrir issue no fork com sinal, versão e teste que deveria cobrir.

**RB-05 · Orçamento de banda excedido**
1. Consultar `bandwidth_usage` do mês.
2. Verificar se o plano é `metered` e se o volume justifica migração para `unmetered`.
3. Bloquear uploads do perfil até decisão.
4. Recalcular §13.3 com os números reais.
5. Registrar a decisão em ADR.

**RB-06 �� Banco corrompido**
1. Control Plane em L2 (somente leitura).
2. Identificar ponto de corrupção (`pg_checksums`).
3. Restaurar último backup íntegro; reconciliar `runs` abertos com PIDs vivos.
4. Verificar cadeia de auditoria contra a âncora externa.
5. Registrar janela de perda de auditoria.

---

## Apêndice D — Glossário

| Termo | Definição |
|---|---|
| **Host cohort** | Máquina física + template de ambiente único (SO, GPU, fontes, fuso, canal de build) que hospeda até N perfis |
| Perfil | Instância isolada de navegador com `user-data-dir`, sinais variáveis e proxy próprios |
| Canal de build | Uma das trilhas de versão (`stable-N`, `N-1`, `N-2`, `reference`) |
| Orçamento de integridade | Lista de superfícies de patch permitidas, por risco |
| Deriva programada | Mudança de sinal planejada e auditada, em `fingerprint_drift_plan` |
| Grafo de coerência (`C`) | Regras que definem combinações de sinais contraditórias |
| Kill switch | Bloqueio de tráfego do processo quando o túnel não está saudável |
| Contenção | Tempo medido entre detecção de queda e tráfego efetivamente interrompido |
| Fail-closed | Em caso de falha, negar a operação em vez de prosseguir |
| Canário | Perfil em canal de build diferente, usado como sentinela de falha correlacionada |
| Ancoragem | Registro externo do hash de topo da auditoria, para detectar recálculo de cadeia |
| CDP Gateway | Proxy local autenticado na frente do endpoint CDP |
| Job Object | Mecanismo do Windows que agrupa processos e permite término em cascata |
| Modo `Direct` | Modo de rede sem proxy: o IP é compartilhado; a camada de rede aplica política, não separação (§6.0) |
| Modo `Proxied` | Modo de rede com proxy dedicado por perfil: a camada de rede separa identidades (§6.0) |
| `NetworkProvider` | Interface única que abstrai os dois modos de rede; a troca é configuração, não código (R-RN-40) |
| Vinculação de interface | Prender o processo do perfil a uma interface de rede específica via WFP — única separação de IP sem proxy (§6.1) |
| WFP | Windows Filtering Platform — filtragem de pacotes no kernel, aplicável por SID de processo (§6.15.1) |
| ETW | Event Tracing for Windows — fonte de eventos de conexão e resolução por PID (§6.8) |
| Allowlist de destino | Lista fechada de domínios que o perfil pode alcançar; o que não está na lista não sai (§6.7) |
| Bypass de rede | Conexão que não passou pela política — processo órfão, updater ou extensão (§6.12) |
| Modo observação | Allowlist que registra sem bloquear, usada antes de ativar o bloqueio (R-RN-19) |

---

*Fim do documento `ARQ-ANTIDETECT-YT-003` v3.1*
