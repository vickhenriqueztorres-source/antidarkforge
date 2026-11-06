# ALT-003 — Identidade do Navegador e Paridade com o Chrome Oficial

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-ALT-003` |
| Versão | 1.0 |
| Data | 06/11/2026 |
| Tipo | Alteração de escopo com sub-planos em execução |
| Depende de | [ALT-002](ALT-002-ANTIDETECT-MAXIMO.md), ALT-001 |
| Altera | Arquitetura v3.1 (§1.5, §5, §7, §9.3, §10), ALT-002, SP-01, SP-03, SP-04, SP-05, SP-06, SP-11, SP-12, SP-14, SP-15 |
| Cria | [SP-17 — Paridade](subplanos/SP-17-PARIDADE.md) |
| Precedência | Nos pontos que emenda: ALT-003 > ALT-002 > ALT-001 > arquitetura, PRD e sub-planos |
| Status | Vigente |

---

## 0. Como aplicar com os sub-planos já rodando

```text
ALTERAÇÃO DE ESCOPO — ALT-003. Não pergunte nada, siga o protocolo abaixo.

1. Termine o item em andamento exatamente como estava planejado:
   verificação, critério, commit. Se houver retrofits SP-XX-R (ALT-001)
   ou SP-XX-R2 (ALT-002) pendentes, termine todos antes da ALT-003.

2. Leia docs/ALT-003-IDENTIDADE-DO-NAVEGADOR.md e
   docs/subplanos/SP-17-PARIDADE.md inteiros. Nos pontos que emenda, a
   ALT-003 prevalece sobre a ALT-002, a ALT-001, a arquitetura, o PRD e os
   sub-planos.

3. No topo de docs/PROGRESSO.md, abaixo dos avisos anteriores, adicione:
   "ALT-003 vigente. Nenhum perfil real abre sem paridade verde da build
   (R-PAR-07). Ler docs/ALT-003-IDENTIDADE-DO-NAVEGADOR.md antes de cada
   sub-plano e antes de cada retrofit."

4. Adicione à tabela de docs/PROGRESSO.md:
   - uma linha "SP-XX-R3" para cada sub-plano já "concluído" que aparece
     na tabela da seção 5 da ALT-003;
   - uma linha "SP-17" logo depois da linha do SP-06.
   Status inicial: pendente.

5. Execute os retrofits SP-XX-R3 em ordem crescente de número, com o mesmo
   loop de execução (passos 1 a 7) do prompt autônomo.
   Commit: "feat(<escopo>)!: ALT-003 <resumo>".

6. Se o SP-06 já estiver concluído, execute o SP-17 logo depois dos
   retrofits R3, antes de voltar à ordem normal. Se o SP-06 ainda estiver
   pendente, o SP-17 roda logo depois dele.

7. Migrations: nunca edite uma migration já aplicada. Crie uma nova.

8. Caminho padrão: A (fork corrigido, D-19). Você NUNCA troca para o
   caminho B (produto de terceiro) por conta própria. Se a paridade não
   ficar verde depois das tentativas, registre o relatório, mantenha a
   trava fechada (perfis reais não abrem) e continue o resto do trabalho.
   A troca de caminho é decisão do operador.

9. É PROIBIDO inventar o cabeçalho X-Client-Data (D-20). Ou ele sai do
   mecanismo real de variations do Chromium, ou fica ausente e a
   diferença vai para o relatório.

10. Toda medida nova entra como hipótese em docs/hipoteses.md (R-EPI-03).
    Toda decisão não coberta vai para docs/DECISOES-AUTONOMAS.md.

11. No relatório final, adicione a seção "ALT-003": retrofits executados,
    relatório de paridade da build atual com cada diferença, estado da
    trava e as hipóteses registradas.

Continue até o fim. Não pare para perguntar.
```

---

## 1. O que esta alteração adiciona

Um fork do Chromium compilado sem as chaves, codecs proprietários, branding e variações oficiais do Google Chrome apresenta diferenças observáveis frente ao Chrome instalado por usuários comuns (lista de brands em `sec-ch-ua`/`navigator.userAgentData`, codecs H.264/AAC, Widevine CDM, cabeçalho `X-Client-Data` de variations em domínios Google/YouTube e artefatos de build).

| Frente | O que resolve | Onde entra |
|---|---|---|
| **A. Arnês de paridade (SP-17)** | Compara a build do fork contra o Google Chrome oficial da mesma versão antes de liberar uso real | SP-17 (novo, logo após SP-06) |
| **B. Trava de paridade (R-PAR-07)** | Impede que qualquer perfil real (`is_synthetic = false`) abra se a sua build não tiver paridade `green` | SP-01, SP-03, SP-04, SP-05, SP-17 |
| **C. Proibição de `X-Client-Data` forjado (D-20)** | Impede invenção/fixação de `X-Client-Data`; ou sai do mecanismo real de variations do Chromium, ou fica ausente e entra no relatório | SP-05, SP-06, SP-17 |
| **D. Governança do Caminho A vs B (D-19)** | Fixa Caminho A (fork corrigido) como padrão e proíbe troca autônoma para Caminho B (produto de terceiro) | SP-01, SP-04, SP-05 |

---

## 2. Decisões

| ID | Decisão | Valor |
|---|---|---|
| **D-19** | Caminho de identidade do navegador | **Caminho A (fork corrigido)** por padrão. O agente **NUNCA** troca para o Caminho B (produto de terceiro) por conta própria. Se a paridade não ficar verde após as tentativas, mantém a trava fechada e segue; a troca de caminho é decisão exclusiva do operador |
| **D-20** | Cabeçalho `X-Client-Data` | **PROIBIDO inventar, fixar ou sintetizar** `X-Client-Data`. Ou ele é emitido pelo mecanismo real de `variations` do Chromium, ou permanece ausente e a diferença é registrada no relatório de paridade |

---

## 3. Requisitos novos — Paridade e Identidade do Navegador (R-PAR)

| ID | Requisito |
|---|---|
| **R-PAR-01** | Toda build candidata ou ativa dos canais `stable-N`, `stable-N-1` e `stable-N-2` DEVE passar pelo arnês de paridade (SP-17) comparando-a contra o Google Chrome oficial (`reference`) da mesma versão principal |
| **R-PAR-02** | O arnês de paridade DEVE inspecionar e comparar: (1) `sec-ch-ua` e `navigator.userAgentData` (`brands`, `"Google Chrome"`, `fullVersionList`, `platformVersion`, GREASE); (2) `navigator.userAgent`, `navigator.vendor`, `navigator.plugins`, `navigator.mimeTypes`, `window.chrome`; (3) codecs proprietários (`H.264/avc1`, `AAC/mp4a.40.2`, `Opus`, `VP9`, `AV1`) e EME Widevine (`com.widevine.alpha`); (4) cabeçalhos HTTP/2 e `X-Client-Data` em requisições Google/YouTube; (5) handshake TLS (JA3/JA4, ALPN) e HTTP/2 SETTINGS; (6) `Function.prototype.toString` nas APIs patchadas (`navigator.hardwareConcurrency`, `navigator.deviceMemory`, `screen.*`, `devicePixelRatio`) e `navigator.webdriver === false` |
| **R-PAR-03** | É PROIBIDO inventar ou injetar manualmente o cabeçalho `X-Client-Data` (D-20). Qualquer patch ou middleware que tente forjar `X-Client-Data` reprova a build no gate de integridade e na validação de paridade. Quando ausente no fork, a ausência DEVE constar no relatório de paridade como diferença real |
| **R-PAR-04** | O resultado da avaliação DEVE ser persistido em `build_parity_reports` com a lista completa de diferenças observadas (`surface`, `fork_value`, `reference_value`, `severity`, `remediation`), estado do `X-Client-Data` e veredito (`green` somente com zero diferenças bloqueantes; `red` caso contrário) |
| **R-PAR-05** | O caminho padrão é `fork_a` (Caminho A — fork corrigido, D-19). O sistema DEVE recusar qualquer troca automática ou não autorizada para `third_party_b` (Caminho B) |
| **R-PAR-06** | Perfis sintéticos (`is_synthetic = true`) PODEM abrir mesmo com a trava fechada, exclusivamente para execução do arnês de paridade (SP-17) e testes E2E em páginas sintéticas/locais (R-MAN-04) |
| **R-PAR-07** | **Trava de paridade (fail-closed):** Nenhum perfil real (`is_synthetic = false`) abre sem paridade verde (`parity_status = 'green'`) da sua build. Enquanto a paridade estiver `pending` ou `red`, a trava permanece **fechada** no banco, no control plane e no supervisor |

---

## 4. Configuração adicional

Acrescenta ao `config/deployment.yaml`:

```yaml
deployment:
  browser_identity:
    path: fork_a                                  # D-19: fork_a (padrão) | third_party_b (só operador)
    allow_autonomous_path_switch: false           # D-19: proibido trocar para B por conta própria
    forbid_synthetic_x_client_data: true          # D-20: proibido inventar X-Client-Data
    require_green_parity_for_real_profiles: true  # R-PAR-07: trava fail-closed para perfis reais
```

---

## 5. Impacto por sub-plano

Concluído ⇒ retrofit `SP-XX-R3`. Pendente ⇒ entra junto.

| Sub-plano | Retrofit | Entregáveis | Verificação |
|---|---|---|---|
| SP-01 Fundação | `SP-01-R3` | `config/deployment.yaml` e `crates/core/src/mode.rs`: seção `browser_identity` (`path: fork_a`, `allow_autonomous_path_switch: false`, `forbid_synthetic_x_client_data: true`, `require_green_parity_for_real_profiles: true`); guarda D-19, D-20 e trava `R-PAR-07` | Testes em `core`: recusar troca autônoma para Caminho B; recusar desativar proibição de `X-Client-Data` forjado; recusar abrir perfil real com trava fechada |
| SP-03 Dados | `SP-03-R3` | Migration `migrations/0005_alt003_browser_parity.sql`: tabela `build_parity_reports`, colunas `builds.parity_status` (`pending`/`green`/`red`), `builds.parity_report_id`, `builds.identity_path` (`fork_a`/`third_party_b`), e trigger `trg_runs_enforce_build_parity_gate` bloqueando `INSERT` em `runs` para perfil real (`is_synthetic = false`) cuja build não tenha `parity_status = 'green'` | Testes em `constraints.rs`: `INSERT` em `runs` para perfil real com build `pending` ou `red` é recusado pelo banco; perfil `synthetic` é permitido |
| SP-04 Control plane | `SP-04-R3` | Enforcement da trava `R-PAR-07` no control plane ao abrir perfil real; bloqueio de troca autônoma para Caminho B (`D-19`); bloqueio de `X-Client-Data` inventado (`D-20`); registro e consulta de relatório de paridade e estado da trava | Testes em `control-plane`: abertura de perfil real com paridade `red`/`pending` recusada; perfil `synthetic` abre; tentativa de agente trocar para Caminho B recusada |
| SP-05 Cohort e build | `SP-05-R3` | `services/control-plane/src/builds.rs` e `tests/integrity/patch_budget.rs`: `BuildCatalog` exige `parity_status == Green` para alocar/abrir perfil real (`R-PAR-07`); gate de integridade falha se houver tentativa de forjar `X-Client-Data` (`D-20`) | Testes em `control-plane` e `integrity`: build sem paridade verde bloqueada para perfil real; patch de `X-Client-Data` bloqueado no gate |
| SP-06 Fingerprint | `SP-06-R3` | `crates/fingerprint`: validação explícita de que nenhum perfil ou patch injeta `X-Client-Data` sintético ou altera `sec-ch-ua` fora do binário real (`D-20`, `R-PAR-03`) | Testes em `fingerprint`: rejeição de qualquer tentativa de injetar `X-Client-Data` artificial |
| SP-17 Paridade | **novo** (logo após SP-06) | Ver [SP-17](subplanos/SP-17-PARIDADE.md): `crates/core/src/parity.rs` e `tests/hints-conformance/browser_parity.rs` — avaliador de paridade da build contra o Chrome oficial, diagnóstico de todas as diferenças (`brands`, codecs, Widevine, `X-Client-Data`, `toString`), acionamento da trava `R-PAR-07` | `cargo test -p core` e `cargo test --test browser_parity`: gera relatório real da build atual, detecta diferenças, mantém trava fechada se `red` |
| SP-11 / SP-12 Interfaces | `SP-11-R3`, `SP-12-R3` | Exibir estado da trava de paridade (`R-PAR-07`), caminho ativo (`Caminho A — Fork`), e diferenças do relatório de paridade da build; botão "Abrir perfil" desabilitado para perfil real quando a paridade da build não está verde | Teste de componente/build com estado da trava visível |
| SP-14 Operação | `SP-14-R3` | Cenário de caos: tentativa de abrir perfil real com build em paridade `red` é bloqueada fail-closed mantendo a trava fechada | Teste de caos com saída real |
| SP-15 Automação | `SP-15-R3` | `cdp-gateway` e `release.rs`: bloquear promoção de release para perfis reais se a paridade da build não estiver `green` (`R-PAR-07`), permitindo apenas perfis `synthetic` para diagnóstico | Teste de release gate e CDP gateway |

---

## 6. Critério de aceitação da alteração

- [ ] Nenhum perfil real (`is_synthetic = false`) abre quando `builds.parity_status` é `pending` ou `red` (trava fechada no banco, no control plane e no catálogo — `R-PAR-07`)
- [ ] Perfil sintético (`is_synthetic = true`) continua abrindo para diagnóstico e E2E (`R-PAR-06`)
- [ ] Caminho padrão configurado como `fork_a` (Caminho A) e qualquer tentativa autônoma de trocar para `third_party_b` (Caminho B) é recusada (`D-19`)
- [ ] Qualquer tentativa de inventar, fixar ou injetar o cabeçalho `X-Client-Data` é recusada no gate de integridade e no motor de paridade (`D-20`, `R-PAR-03`)
- [ ] O arnês do `SP-17` executa as tentativas de paridade no Caminho A, compara todas as superfícies (`sec-ch-ua`/`brands`, `userAgentData`, codecs `H.264`/`AAC`, Widevine, `X-Client-Data`, `Function.prototype.toString`, `webdriver`) e registra o relatório completo com cada diferença encontrada (`R-PAR-01..04`)
- [ ] Se a paridade da build atual não ficar verde após as tentativas legítimas do Caminho A, a trava permanece fechada (`ParityGateState::Closed`) e o relatório detalha cada diferença sem falsificar sinais (`R-PAR-07`, `D-19`, `D-20`)
- [ ] Todas as hipóteses novas estão registradas em `docs/hipoteses.md` (`R-EPI-03`)

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-ALT-003` v1.0*
