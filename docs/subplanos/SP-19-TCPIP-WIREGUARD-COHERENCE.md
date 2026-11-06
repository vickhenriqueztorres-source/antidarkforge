# SP-19 — Coerência de Pilha TCP/IP (`verify_tcpip_stack_coherence`), Padronização WireGuard e Sinal Residual de MSS

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP19` |
| Versão | 1.0 |
| Fase | 6 — Endurecimento Operacional (`ALT-004`) |
| Agentes | `tcpip-wireguard-specialist`, `sec-chaos-stress-auditor` |
| Depende de | `SP-18` |
| Bloqueia | `SP-20`, `SP-21` |
| Requisitos | `R-NX-01`, `R-NX-02`, `R-NX-03`, `R-NX-08`, `D-12` |

---

## 1. Objetivo

Resolver de forma cirúrgica o **Problema 2 (Pilha TCP/IP em `socks5` vs. `wireguard` — `R-NX-01`, `R-NX-02`, `R-NX-03`)**:
- Se um grupo utilizar proxy `socks5` rodando em servidor Linux remoto, o servidor de destino observa `TTL=64` e janela TCP do Linux, enquanto o navegador declara `Windows 11` (`TTL=128`).
- Este sub-plano:
  1. Migra o grupo `net-c` em `config/deployment.yaml` de `socks5` para `wireguard` (`D-12`), garantindo que todos os 3 grupos operacionais (`net-a`, `net-b`, `net-c`) preservem a pilha TCP/IP nativa do Windows 11 do seu respectivo host.
  2. Implementa a sonda passiva canônica `verify_tcpip_stack_coherence` em `crates/network/src/traffic.rs` (reexportada em `crates/network/src/probe.rs`), inspecionando `exit_os_class`, `ttl` (`Windows=128` vs `Linux=64`), `tcp_window_size`, `transport` (`Wireguard` vs `Socks5`) e o sinal residual de `mss` (`1380` vs `1460`, `R-NX-02`).

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `config/deployment.yaml` | Grupo `net-c` atualizado para `transport: wireguard` (todos os grupos em `wireguard`) |
| `crates/network/src/traffic.rs` | `TcpIpStackCoherenceInput`, `TcpIpStackCoherenceReport`, `verify_tcpip_stack_coherence`, verificação de TTL Windows (`65..=128`) vs Linux (`<=64`), validação de TCP Window e registro honesto de MSS residual (`R-NX-02`) |
| `crates/network/src/probe.rs` | Reexportação e integração de `verify_tcpip_stack_coherence` com o probe de túnel |
| `crates/network/src/lib.rs` | Testes unitários, de estresse, de segurança e de caos para `SP-19` |

---

## 3. Passo a Passo de Implementação

### Passo 1 — Padronização de Transporte `wireguard` em `config/deployment.yaml`
1. Atualizar `net-c` em `config/deployment.yaml` para `transport: wireguard`, mantendo `net-a`, `net-b` e `net-c` uniformemente em `wireguard` (`D-12`).
2. Adicionar validador em `crates/core/src/mode.rs` ou `crates/network/src/traffic.rs` que audita os grupos de `deployment.yaml` e confirma se todos os grupos usam `wireguard` (ou emite recomendação/alerta se algum grupo usar `socks5`).

### Passo 2 — Implementação de `verify_tcpip_stack_coherence` (`crates/network/src/traffic.rs`)
1. Definir `TcpIpStackCoherenceInput`:
   - `group_id: String`
   - `transport: GroupTransport`
   - `declared_os_class: String` (ex.: `"Windows"`)
   - `observed_exit_os_class: String` (ex.: `"Windows"` ou `"Linux"`)
   - `observed_ttl: u8` (ex.: `128` no Windows vs `64` no Linux)
   - `observed_mss: u16` (ex.: `1380` no túnel WireGuard vs `1460` em Ethernet direta)
   - `observed_tcp_window: u32` (ex.: `64240` / `65535` no Windows vs `29200` no Linux)
2. Definir `TcpIpStackCoherenceReport`:
   - `group_id: String`
   - `transport: GroupTransport`
   - `stack_coherent: bool`
   - `os_mismatch: bool`
   - `ttl_mismatch: bool`
   - `window_mismatch: bool`
   - `host_tcp_stack_preserved: bool`
   - `blocks_execution: bool` (`false` por padrão conforme `R-NX-03`, gerando alerta e reduzindo `proxy_score` conforme `R-NX-08`)
   - `residual_mss_bytes: Option<u16>`
   - `mss_reduction_from_ethernet: u16`
   - `residual_tunnel_mss_signal: Option<String>` (`R-NX-02`)
   - `alerts: Vec<String>`
   - `recommendation: Option<String>`
3. Implementar `verify_tcpip_stack_coherence`:
   - Detecta divergência de SO (`declared_os_class != observed_exit_os_class`);
   - Detecta divergência de TTL quando o perfil declara Windows (`TTL` esperado `65..=128`, canônico `128`), mas a saída apresenta `TTL <= 64` (típico de proxy `socks5` em servidor Linux);
   - Detecta janela TCP típica de kernel Linux (`29200`, `14600`, `5840`) quando o cohort declara Windows 11;
   - Quando `transport == GroupTransport::Wireguard`, registra honestamente o sinal residual `R-NX-02` (`observed_mss < 1460`, ex.: `1380`, redução de `80` bytes pelo cabeçalho WireGuard IPv4/IPv6).

---

## 4. Plano de Testes (Unitários, Estresse, Segurança e Caos)

1. **Teste Funcional (`R-NX-01`, `R-NX-02`, `R-NX-03`):**
   - `verify_tcpip_stack_coherence` em túnel `wireguard` (`net-b`) com `Windows`, `TTL=128`, `Window=64240`, `MSS=1380` -> `stack_coherent = true`, `host_tcp_stack_preserved = true`, `residual_tunnel_mss_signal` preenchido (`MSS=1380 vs 1460`), zero alertas de mismatch.
   - `verify_tcpip_stack_coherence` em proxy `socks5` rodando em Linux (`TTL=64`, `Window=29200`, `observed_exit_os_class="Linux"`) -> `stack_coherent = false`, `os_mismatch = true`, `ttl_mismatch = true`, `window_mismatch = true`, `blocks_execution = false` (`R-NX-03`), recomendação explícita de migrar para `wireguard` e redução da nota do proxy (`R-NX-08`).
2. **Teste de Segurança (Tentativa de Mascarar Proxy Linux):**
   - Mesmo que um endpoint `socks5` tente reportar string `"Windows"` na sonda mas mantenha `TTL=64` ou janela TCP Linux (`29200`), `verify_tcpip_stack_coherence` detecta a fraude pelo `ttl_mismatch` / `window_mismatch` e reprova a coerência da pilha!
3. **Teste de Estresse (Avaliação Concorrente de 1.500 Sondas em 15 Canais):**
   - Executar 1.500 verificações concorrentes de `verify_tcpip_stack_coherence` e roteamento WireGuard para `net-a`, `net-b` e `net-c`, validando latência sub-milissegundo e determinismo.
4. **Teste de Caos (Degradação de MTU / Blackhole PMTU e Sonda Indisponível):**
   - Simular queda de MTU em túnel WireGuard (`MSS < 1220`) ou sonda TCP/IP passiva fora do ar: gera alerta de anomalia de MSS/sonda sem derrubar conexões legítimas enquanto a verificação de IP de saída (`R-NET-22` / `R-RN-03`) permanecer íntegra.

---

## 5. Critério de Aceitação

- [x] `config/deployment.yaml` usa `transport: wireguard` nos 3 grupos (`net-a`, `net-b`, `net-c`)
- [x] `verify_tcpip_stack_coherence` detecta divergência de SO, TTL (`64` vs `128`) e TCP Window em proxies `socks5` Linux
- [x] `verify_tcpip_stack_coherence` registra honestamente o sinal residual de MSS reduzido (`1380` vs `1460`) em `wireguard` (`R-NX-02`)
- [x] Tentativa de mascarar SO mantendo `TTL=64` é detectada como `ttl_mismatch = true`
- [x] `cargo test -p network` e `cargo clippy -p network --tests -- -D warnings` passam 100%

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP19` v1.0*
