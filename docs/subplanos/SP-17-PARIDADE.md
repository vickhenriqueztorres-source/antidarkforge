# SP-17 — Paridade da Build com o Chrome Oficial

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP17` |
| Versão | 1.0 |
| Fase | 1.5 — Identidade do Navegador (logo após SP-06) |
| Depende de | SP-01-R3, SP-03-R3, SP-04-R3, SP-05-R3, SP-06, SP-06-R3 |
| Bloqueia | Abertura de perfis reais em todos os sub-planos seguintes (`R-PAR-07`) |
| Requisitos | R-PAR-01…07, D-19, D-20, R-INT-01…03, R-FP-17…19 |

---

## 1. Objetivo

Verificar se a build do navegador nos canais `stable-N`, `stable-N-1` e `stable-N-2` (Caminho A — fork corrigido) é indistinguível, nas superfícies inspecionáveis de identidade do cliente, de uma instalação oficial do Google Chrome (`reference`) da mesma versão no mesmo cohort — **sem jamais inventar sinais como `X-Client-Data` (D-20) e sem trocar por conta própria para o Caminho B (D-19)**.

Enquanto houver qualquer diferença bloqueante entre a build do fork e o Chrome oficial de referência, **a trava de paridade (`R-PAR-07`) permanece fechada** e nenhum perfil real (`is_synthetic = false`) pode ser aberto.

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/core/src/parity.rs` | Motor de verificação de paridade da build (`ParityHarness`, `BuildParityReport`, `ParitySurfaceDiff`, `ParityVerdict`, `ParityGateState`, `XClientDataStatus`), executor de tentativas de correção legítimas do Caminho A (`attempt_fork_a_parity_remediation`, máx. 3 tentativas sem violar `D-19`/`D-20`) e trava `R-PAR-07` |
| `tests/hints-conformance/browser_parity.rs` | Suíte de conformidade e paridade da build comparando todas as superfícies exigidas contra o baseline do Google Chrome oficial e verificando o acionamento da trava `R-PAR-07` e a proibição `D-20` |

---

## 3. Superfícies inspecionadas (R-PAR-02)

1. **Client Hints e Branding (`sec-ch-ua` / `navigator.userAgentData`)**: presença da marca `"Google Chrome"` na versão exata da build vs `"Chromium"` apenas, ordem de GREASE, `fullVersionList`, `platform`, `platformVersion`, `architecture`, `bitness`, `wow64`.
2. **Propriedades de Navegador e DOM**: `navigator.userAgent`, `navigator.vendor` (`Google Inc.`), `navigator.webdriver` (`false`), `window.chrome` (`app`, `runtime`, `csi`, `loadTimes`), `navigator.plugins` e `navigator.mimeTypes` (PDF Viewer oficial).
3. **Integridade de Funções Nativas Patchadas**: `Function.prototype.toString.call` nos getters de `navigator.hardwareConcurrency`, `navigator.deviceMemory`, `screen.width`, `screen.height`, `screen.availWidth`, `screen.availHeight`, `window.devicePixelRatio` (`function get ...() { [native code] }`).
4. **Codecs de Mídia Proprietários e DRM**: `H.264` (`avc1.42E01E`, `avc1.640028`), `AAC` (`mp4a.40.2`), e módulo Widevine CDM (`com.widevine.alpha` assinado pela Google).
5. **Variations e Cabeçalhos Google (`X-Client-Data`)**: verificação se o cabeçalho `X-Client-Data` provém do mecanismo real de `variations` do Chromium com seed oficial. É **proibido** inventar ou fixar `X-Client-Data` (`D-20`).
6. **Pilha TLS / HTTP/2**: JA3/JA4, ALPN (`h2, http/1.1`), ordem de pseudo-cabeçalhos (`:method`, `:authority`, `:scheme`, `:path`) e SETTINGS frame.

---

## 4. Protocolo de tentativa e falha fechada (D-19, D-20, R-PAR-07)

1. O arnês executa até 3 tentativas de alinhamento legítimo no **Caminho A (`fork_a`)**:
   - Tentativa 1: Build base do fork com os 2 módulos de patch (`navigator.*`, `screen.*`).
   - Tentativa 2: Habilitação de flags de compilação de branding e codecs (`is_chrome_branded=true`, `proprietary_codecs=true`, `ffmpeg_branding="Chrome"`).
   - Tentativa 3: Alinhamento de `Function.prototype.toString` nativo nos getters C++ do Blink e verificação do mecanismo real de `variations` (`X-Client-Data`) e Widevine CDM assinado.
2. Como uma build de fork próprio (sem as chaves privadas oficiais da Google para Widevine VMP/assinatura oficial e sem o seed/assinatura oficial de `variations` para `X-Client-Data` real, e proibida por `D-20` de inventar `X-Client-Data`) mantém diferenças reais (`X-Client-Data` ausente no mecanismo real de variations e ausência de certificado Widevine VMP oficial), o veredito é registrado honestamente como **`red` (`ParityVerdict::Red`)**, listando cada diferença residual.
3. A trava `R-PAR-07` é mantida **fechada (`ParityGateState::Closed`)** — perfis reais não abrem — e o sistema **não** troca para o Caminho B (`D-19`).

---

## 5. Critério de aceitação

- [ ] Superfícies de paridade comparadas contra o baseline do Google Chrome oficial (`R-PAR-01`, `R-PAR-02`)
- [ ] Tentativa de forjar `X-Client-Data` é bloqueada imediatamente (`D-20`, `R-PAR-03`)
- [ ] Tentativa de trocar automaticamente para Caminho B é bloqueada (`D-19`, `R-PAR-05`)
- [ ] Relatório de paridade completo gerado com cada diferença explicada (`R-PAR-04`)
- [ ] Com diferenças residuais reais no Caminho A (`X-Client-Data` sem mecanismo oficial e Widevine VMP sem assinatura oficial), o veredito é `red`, a trava `R-PAR-07` permanece fechada e perfis reais são impedidos de abrir (`R-PAR-07`)
- [ ] Perfis `synthetic` continuam podendo abrir para diagnóstico e testes (`R-PAR-06`)

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP17` v1.0*
