# SP-22 — Motor Win32 `netsh` / WLAN: Desligamento Cirúrgico de Cabo Ethernet, Resolução Determinística `s24 plus` (`S24+ de Brenda`) e Elevação UAC Segura

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP22` |
| Versão | 1.0 |
| Fase | 7 — Comutação Física Automática 4G (`ALT-005`) |
| Agentes | `win32-netsh-wlan-specialist`, `sec-chaos-stress-auditor` |
| Skill | `win32-4g-hotspot-isolation` |
| Depende de | `SP-21` |
| Bloqueia | `SP-23`, `SP-24`, `SP-25` |
| Requisitos | `R-4G-02`, `R-4G-03`, `R-4G-04`, `R-4G-07` |

---

## 1. Objetivo

Construir em `services/launcher/src/net4g_switch.rs` a fundação de baixo nível, 100% segura, testável e livre de `unwrap()`, responsável por inspecionar e comandar as interfaces Ethernet e Wi-Fi do Windows 11:
1. Decodificar saídas do `netsh.exe` em Windows **pt-BR** (CP850 OEM / UTF-8) e **en-US** sem corrupção de acentuação (`Usuários`, `Descrição`, `Rádio`, `Não`).
2. Sanitizar rigorosamente qualquer nome de interface ou perfil Wi-Fi contra injeção de argumentos/comandos (`R-4G-07`).
3. Distinguir com precisão de 100% adaptadores **Ethernet físicos dedicados** (ex.: `Ethernet`, `Ethernet 2`) de **adaptadores virtuais** (`vEthernet (WSL)`, `Hyper-V`, `Loopback`, `WireGuard`, `VMware`, `VirtualBox`) e de **interfaces sem fio** (`Wi-Fi`), garantindo `R-4G-03`.
4. Resolver de forma determinística e Fail-Closed o perfil Wi-Fi salvo correspondente a `"s24 plus"` -> `"S24+ de Brenda"` (`R-4G-04`), tratando equivalência semântica entre `+` e `plus` exclusivamente sobre perfis já salvos no Windows.
5. Prover o trait injetável `Net4GSystemBackend` com implementação real `WindowsNetshBackend` (suportando execução direta em processo elevado `TokenElevation` e fallback UAC seguro via `ShellExecuteExW("runas")` para `netsh interface set interface`).

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `services/launcher/Cargo.toml` | Adição das features Win32 necessárias (`Win32_UI_Shell` no workspace/crate se aplicável) mantendo compilação limpa GNU/MinGW |
| `services/launcher/src/net4g_switch.rs` | Decodificador CP850/UTF-8, `validate_safe_net_identifier`, parsers `netsh` (`parse_netsh_interfaces`, `parse_netsh_wlan_profiles`, `parse_netsh_profile_connection_mode`, `parse_netsh_wlan_interfaces`), `resolve_saved_hotspot_profile`, trait `Net4GSystemBackend`, `WindowsNetshBackend` e suíte completa de testes de `SP-22` |
| `services/launcher/src/lib.rs` | Exportação de `pub mod net4g_switch;` |

---

## 3. Passo a Passo de Implementação

### Passo 1 — Decodificação Resiliente UTF-8 / OEM CP850 (`decode_windows_cli_output`)
1. Se `std::str::from_utf8(bytes)` for válido, retornar a `String` diretamente.
2. Caso contrário (saída OEM CP850 clássica do `netsh.exe` em Windows pt-BR), mapear determinísticamente a tabela estendida CP850 (`0x80..=0xFF`, cobrindo `ç`, `ã`, `á`, `à`, `â`, `é`, `ê`, `í`, `ó`, `ô`, `õ`, `ú`, `ü`, `Ç`, `Ã`, `Á`, `É`, `Í`, `Ó`, `Ú`, etc.) em Rust puro sem `unsafe`.

### Passo 2 — Sanitizador Anti-Injeção (`validate_safe_net_identifier`)
1. Rejeitar strings vazias (após `trim`) ou com mais de `64` caracteres (`Net4GError::UnsafeIdentifier`).
2. Bloquear imediatamente qualquer caractere de controle (`c.is_control()`), `\0`, `\r`, `\n`, aspas duplas `"`, aspas simples `'`, `;`, `&`, `|`, `` ` ``, `$`, `<`, `>`, `^`, `%`.
3. Permitir caracteres alfanuméricos Unicode, espaços, `+`, `-`, `_`, `.`, `(`, `)`. (Garante suporte total a `"S24+ de Brenda"`, `"Ethernet"`, `"Wi-Fi"`, `"brisa-4745389"` bloqueando 100% de vetores de injeção em `netsh` ou `ShellExecuteExW`).

### Passo 3 — Parsers Determinísticos de `netsh` (pt-BR + en-US)
1. `parse_netsh_interfaces(raw: &str) -> Vec<HostNetInterfaceInfo>`:
   - Extrai `admin_enabled: bool` (`Habilitado`/`Enabled` vs `Desabilitado`/`Disabled`), `connected: bool` (`Conectado`/`Connected` vs `Desconectado`/`Disconnected`), `dedicated: bool` (`Dedicado`/`Dedicated`), `name: String` e `kind: NetInterfaceKind` (`PhysicalEthernet`, `Wifi`, `VirtualOrIgnored`).
   - Classifica como `VirtualOrIgnored` qualquer interface não-dedicada ou cujo nome contenha `vethernet`, `wsl`, `hyper-v`, `vmware`, `virtualbox`, `loopback`, `wireguard`, `wintun`, `tap`, `tun`, `tailscale`, `bluetooth`, `rndis`, `ndis`.
   - Classifica como `Wifi` interfaces dedicadas com `wi-fi`, `wifi`, `wireless`, `sem fio`, `wlan`.
   - Classifica como `PhysicalEthernet` interfaces dedicadas com `ethernet`, `conexão local`, `local area connection`, `lan`.
2. `parse_netsh_wlan_profiles(raw: &str) -> Vec<String>`:
   - Extrai todos os perfis de usuário salvos (`Todos os Perfis de Usuários : <nome>`, `All User Profile : <nome>`, `Perfil de Usuário : <nome>`), ignorando `<Nenhum>` / `<None>` e preservando grafia e maiúsculas/minúsculas exatas do Windows.
3. `parse_netsh_profile_connection_mode(raw: &str) -> WifiProfileConnectionMode`:
   - Identifica `Auto` (`Conectar automaticamente` / `Connect automatically`) vs `Manual` (`Conectar manualmente` / `Connect manually`).
4. `parse_netsh_wlan_interfaces(raw: &str) -> Vec<WlanInterfaceStatus>`:
   - Extrai por bloco de interface: `name`, `connected` (`conectado`/`connected` e não `desconectado`/`disconnected`), `ssid`, `profile_name`, `radio_software_on`, `radio_hardware_on` e `signal_percent`.

### Passo 4 — Resolução Canônica e Fail-Closed do Perfil `s24 plus` (`resolve_saved_hotspot_profile`)
1. Normalizar tokens (`normalize_hotspot_tokens`):
   - Converter para minúsculas, substituir `'+'` por `" plus "`, trocar `-` e `_` por espaço e dividir em tokens alfanuméricos (`"S24+ de Brenda"` -> `["s24", "plus", "de", "brenda"]`; `"s24 plus"` -> `["s24", "plus"]`).
2. Regra de correspondência estrita sobre `saved_profiles`:
   - **Prioridade 1:** Igualdade exata case-insensitive com o nome salvo (ex.: `"S24+ de Brenda"` == `"s24+ de brenda"`).
   - **Prioridade 2:** Igualdade exata da sequência completa de tokens normalizados (ex.: `"S24 Plus de Brenda"` == `"S24+ de Brenda"`).
   - **Prioridade 3:** Subconjunto contíguo/ordenado de tokens (todos os tokens da busca presentes nos tokens do perfil salvo, ex.: `["s24", "plus"]` contido em `["s24", "plus", "de", "brenda"]`).
   - Se `0` candidatos na prioridade vencedora -> `Err(Net4GError::SavedHotspotProfileNotFound)`.
   - Se `> 1` candidatos distintos na prioridade vencedora -> `Err(Net4GError::AmbiguousHotspotProfile { candidates })` (Fail-Closed!).

### Passo 5 — Backend de Sistema `Net4GSystemBackend` e Elevação UAC Segura
1. Definir o trait `Net4GSystemBackend: Send + Sync`:
   - `list_interfaces(&self) -> Result<Vec<HostNetInterfaceInfo>, Net4GError>`
   - `set_interface_admin_enabled(&self, iface_name: &str, enabled: bool) -> Result<(), Net4GError>`
   - `list_saved_wifi_profiles(&self) -> Result<Vec<String>, Net4GError>`
   - `get_wifi_profile_connection_mode(&self, profile_name: &str) -> Result<WifiProfileConnectionMode, Net4GError>`
   - `set_wifi_profile_connection_mode(&self, profile_name: &str, mode: WifiProfileConnectionMode) -> Result<(), Net4GError>`
   - `query_wlan_interfaces(&self) -> Result<Vec<WlanInterfaceStatus>, Net4GError>`
   - `connect_saved_wifi(&self, wifi_iface: &str, profile_name: &str) -> Result<(), Net4GError>`
   - `disconnect_wifi(&self, wifi_iface: &str) -> Result<(), Net4GError>`
   - `flush_dns(&self) -> Result<(), Net4GError>`
2. Em `WindowsNetshBackend`:
   - Validar todos os identificadores com `validate_safe_net_identifier` antes de qualquer chamada externa.
   - Em `set_interface_admin_enabled`:
     - Checar `is_current_process_elevated()` via Win32 `OpenProcessToken` + `GetTokenInformation(TokenElevation)`.
     - Se elevado: executar `C:\Windows\System32\netsh.exe` diretamente com `CREATE_NO_WINDOW`.
     - Se não elevado: invocar `ShellExecuteExW` com verbo `"runas"`, executável fixo `C:\Windows\System32\netsh.exe` e parâmetros validados `interface set interface name="<iface_name>" admin=disabled|enabled`, aguardando conclusão via `WaitForSingleObject` (timeout 25s) + `GetExitCodeProcess`.

---

## 4. Plano de Testes (Unitários, Estresse, Segurança e Caos)

1. **Testes Funcionais Reais (pt-BR + en-US):**
   - Parsing exato da saída real capturada do Windows 11 pt-BR (`Ethernet` Habilitado/Conectado, `Wi-Fi` Habilitado/Desconectado, `S24+ de Brenda`, `brisa-4745389`, `iPhone de Brenda`, `SOBRALFIT`, `cbk`) e equivalente em inglês (`Enabled`/`Connected`/`All User Profile`).
   - Resolução de `"s24 plus"`, `"S24+"`, `"S24+ de Brenda"` e `"s24 plus de brenda"` apontando com 100% de certeza para `"S24+ de Brenda"`.
   - Decodificação CP850 real com bytes `0xA0` (`á`), `0x87` (`ç`), `0xC6` (`ã`) preservando `"Todos os Perfis de Usuários: S24+ de Brenda"`.
2. **Testes de Segurança (`R-4G-03`, `R-4G-04`, `R-4G-07`):**
   - **Command Injection:** Testar payloads hostis (`"S24+\" & calc.exe"`, `"Ethernet; shutdown /s"`, `"Wi-Fi | whoami"`, `"S24+\nmalicious"`, `"$(reboot)"`, nomes > 64 chars) -> todos bloqueados na porta de entrada por `validate_safe_net_identifier`!
   - **Intocabilidade Virtual (`R-4G-03`):** Garantir que `vEthernet (WSL (Hyper-V firewall))`, `WireGuard Tunnel`, `Loopback Pseudo-Interface 1` e `VMware Network Adapter VMnet8` jamais sejam classificados como `PhysicalEthernet`.
   - **Ambiguidade Fail-Closed (`R-4G-04`):** Se existirem dois perfis salvos `"S24+ de Brenda"` e `"S24+ Corporativo"` e a busca for apenas `"s24 plus"`, `resolve_saved_hotspot_profile` deve rejeitar com `AmbiguousHotspotProfile` em vez de adivinhar!
3. **Teste de Estresse (Concorrência Massiva):**
   - 16 threads concorrentes executando 2.000 ciclos de parsing de interfaces/perfis + validação de segurança + resolução de hotspot sem alocação excessiva, panic ou race condition.
4. **Teste de Caos:**
   - Saídas truncadas/vazias do `netsh`, bytes binários arbitrários (`0xFF`, `0x80..0x9F`) no decodificador CP850, recusa de UAC pelo usuário (`AccessDenied` / `ElevationCanceled`) retornando erro tipado limpo sem entrar em pânico.

---

## 5. Critério de Aceitação (Gate 1)

- [x] `services/launcher/src/net4g_switch.rs` implementado sem `unwrap()`/`expect()` em código de produção
- [x] Todos os testes funcionais, de segurança, de estresse e de caos do `SP-22` aprovados (`cargo test -p launcher`)
- [x] Zero warnings no analisador estático (`cargo clippy -p launcher --tests -- -D warnings`)

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP22` v1.0*
