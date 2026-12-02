# SP-23 — Orquestrador Transacional 4G (`Net4GSwitchController`), Rollback Atômico em Disco (`net4g_state.json`), Blindagem do Ciclo 4G e API HTTP

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP23` |
| Versão | 1.0 |
| Fase | 7 — Comutação Física Automática 4G (`ALT-005`) |
| Agentes | `cycle4g-isolation-specialist`, `sec-chaos-stress-auditor` |
| Skill | `win32-4g-hotspot-isolation` |
| Depende de | `SP-22` (Gate 1 100% validado) |
| Bloqueia | `SP-24`, `SP-25` |
| Requisitos | `R-4G-01`, `R-4G-02`, `R-4G-05`, `R-4G-06`, `R-4G-08` |

---

## 1. Objetivo

Integrar o motor Win32 do `SP-22` ao coração transacional do Launcher (`store.rs`, `cycle4g.rs`, `runner.rs`, `http.rs`), garantindo que **quando o operador ligar o 4G na ferramenta** (seja pelo botão direto de Ligar 4G, seja iniciando o Ciclo de Postagem 4G):
1. O cabo de rede físico do PC (`Ethernet`) seja desligado e comprovadamente mantido desligado (`R-4G-02`);
2. Todas as outras redes Wi-Fi salvas com conexão automática (como `brisa-4745389` e `iPhone de Brenda`) sejam travadas em `manual` durante a operação (`R-4G-05`);
3. O PC se conecte **especificamente** ao perfil Wi-Fi salvo do celular (`"s24 plus"` -> `"S24+ de Brenda"`) e reconecte automaticamente apenas nele após cada Modo Avião (`R-4G-04`, `R-4G-06`);
4. Qualquer tentativa de abrir navegador com o cabo Ethernet religado ou com o Wi-Fi associado a outro SSID seja bloqueada de imediato (Fail-Closed, `R-4G-06`);
5. Um snapshot persistente e atômico (`dados-perfis/catalog/net4g_state.json`) garanta restauração 100% fiel do cabo Ethernet e dos perfis Wi-Fi ao desligar o 4G ou mesmo após queda de energia/crash (`R-4G-08`).

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `services/launcher/src/store.rs` | Novos campos retrocompatíveis em `LauncherSettings`: `preferred_4g_wifi_profile` (default `"s24 plus"`), `auto_switch_network_on_4g` (default `true`), `restore_ethernet_on_stop_4g` (default `true`) |
| `services/launcher/src/net4g_switch.rs` | `Pre4GNetworkSnapshot`, `Net4GSwitchStatusDto`, `Net4GSwitchController` (`enable_4g_mode`, `disable_4g_mode`, `verify_strict_4g_isolation_or_heal`, `status_snapshot`), persistência atômica `tmp` + `rename` em `net4g_state.json` |
| `services/launcher/src/cycle4g.rs` | Integração de telemetria física (`ethernet_disabled`, `connected_wifi_ssid`, `target_wifi_profile`, `hotspot_isolated`) em `DualStackProbeSnapshot` / `CycleStatusDto` e bloqueio Fail-Closed contra Ethernet ativa ou SSID intruso |
| `services/launcher/src/runner.rs` | Acoplamento de `Net4GSwitchController` em `LauncherRuntime`: comutação automática em `start_4g_cycle`, restauração em `stop_4g_cycle`, auto-cura/reconexão S24+ em `probe_4g_cycle`, pré-voo estrito em `open_current_cycle_profile` / `open_profile` e métodos `enable_4g_network_mode` / `disable_4g_network_mode` / `net4g_status` |
| `services/launcher/src/http.rs` | Endpoints `GET /api/net4g/status`, `POST /api/net4g/enable`, `POST /api/net4g/disable` e inclusão de `net4g: Net4GSwitchStatusDto` em `GET /api/state` e `PUT /api/settings` |

---

## 3. Passo a Passo de Implementação

### Passo 1 — Persistência de Configurações em `store.rs`
1. Adicionar com `#[serde(default = ...)]` em `LauncherSettings`:
   - `preferred_4g_wifi_profile: String` -> default `"s24 plus"`
   - `auto_switch_network_on_4g: bool` -> default `true`
   - `restore_ethernet_on_stop_4g: bool` -> default `true`
2. Estender `update_cycle_4g_settings` (ou `UpdateCycle4GSettingsInput`) preservando compatibilidade total com `profiles.json` existentes.

### Passo 2 — `Net4GSwitchController` e Snapshot Atômico `net4g_state.json`
1. Definir `Pre4GNetworkSnapshot`:
   - `activated_at: String`
   - `target_wifi_profile: String` (ex.: `"S24+ de Brenda"`)
   - `wifi_interface_name: String` (ex.: `"Wi-Fi"`)
   - `disabled_ethernet_interfaces: Vec<String>` (ex.: `["Ethernet"]`)
   - `wifi_was_admin_disabled: bool`
   - `target_original_mode: WifiProfileConnectionMode`
   - `demoted_wifi_profiles: Vec<String>` (perfis que eram `Auto` e foram passados para `Manual`, ex.: `["brisa-4745389", "iPhone de Brenda"]`)
   - `previous_connected_ssid: Option<String>`
2. Implementar `enable_4g_mode(preferred_query, has_active_sessions)`:
   - **Guarda 1 (`R-4G-01`):** Se `has_active_sessions == true`, recusar imediatamente antes de tocar no sistema!
   - **Guarda 2 (`R-4G-04`):** Listar perfis Wi-Fi salvos e resolver `preferred_query` -> `target_profile` (ex.: `"S24+ de Brenda"`). Se não existir ou for ambíguo, recusar antes de mexer no cabo!
   - **Passo Transacional A (Snapshot):** Se ainda não houver `net4g_state.json` ativo, inspecionar interfaces e modos `auto`/`manual` de todos os perfis salvos e persistir `net4g_state.json` via arquivo `.tmp` + `fs::rename`.
   - **Passo Transacional B (Blindagem Wi-Fi `R-4G-05`):** Para cada perfil salvo != `target_profile` cujo modo seja `Auto`, aplicar `set_wifi_profile_connection_mode(p, Manual)`. Aplicar `set_wifi_profile_connection_mode(target_profile, Auto)`.
   - **Passo Transacional C (Desligar Cabo Ethernet `R-4G-02`):** Para cada placa `PhysicalEthernet` que esteja `admin_enabled`, executar `set_interface_admin_enabled(&eth.name, false)`. Reconsultar `list_interfaces()`: se **qualquer** placa `PhysicalEthernet` continuar `admin_enabled` ou `connected`, executar **rollback imediato** dos perfis Wi-Fi, remover `net4g_state.json` e retornar erro Fail-Closed!
   - **Passo Transacional D (Ativar Wi-Fi + Conectar no S24+):** Se a interface `Wi-Fi` estiver `admin_enabled == false`, habilitá-la. Se estiver conectada em SSID != `target_profile`, executar `disconnect_wifi`. Executar `connect_saved_wifi(wifi_iface, target_profile)`.
   - **Passo Transacional E (Verificação de Associação + Flush DNS):** Fazer polling leve (configurável: ex. até 20 tentativas x 400ms em produção; 0ms em testes unitários) até `connected && ssid == target_profile`. Executar `flush_dns()`. Retornar `Net4GSwitchStatusDto` detalhando `active: true`, `ethernet_physically_disabled: true`, `connected_to_target_hotspot: true/false` (se o roteador Wi-Fi do S24+ ainda estiver desligado no bolso, permanece isolado aguardando sinal com zero vazamento pelo cabo!).
3. Implementar `disable_4g_mode(has_active_sessions)`:
   - Se `has_active_sessions == true`, recusar (`R-4G-01`).
   - Carregar `net4g_state.json` (se existir) + inspecionar interfaces atuais:
     - Desconectar o hotspot `target_wifi_profile` na interface `Wi-Fi`;
     - Restaurar `target_original_mode` do `target_wifi_profile` e restaurar `Auto` em todos os `demoted_wifi_profiles`;
     - Reabilitar (`admin=enabled`) todas as placas `disabled_ethernet_interfaces` (e qualquer placa `PhysicalEthernet` desabilitada registrada);
     - Executar `flush_dns()` e remover `net4g_state.json`.

### Passo 3 — Vigilância Contínua no Radar e Pré-Voo Estrito de Abertura (`cycle4g.rs` & `runner.rs`)
1. Durante o Modo 4G ativo (`net4g_controller.is_active()`):
   - Em `probe_4g_cycle()`: chamar `verify_strict_4g_isolation_or_heal()`:
     - Se detectar **Ethernet física religada** -> reportar violação grave e bloquear abertura (`CycleStage::AwaitingAirplaneRotation`, `rejection_reason = Some("BLOQUEIO FÍSICO: O cabo de rede Ethernet foi religado durante o Modo 4G!...")`).
     - Se detectar **Wi-Fi conectado em SSID diferente do `target_wifi_profile`** -> desconectar imediatamente a rede intrusa, disparar `connect_saved_wifi(wifi_iface, target_wifi_profile)` e bloquear abertura!
     - Se detectar **Wi-Fi desconectado** (ex.: celular S24+ acabou de sair do Modo Avião) -> disparar `connect_saved_wifi(wifi_iface, target_wifi_profile)` automaticamente para acelerar o re-pareamento!
   - Em `open_current_cycle_profile()` e `open_profile()`: revalidar ao vivo `verify_strict_4g_isolation_or_heal()` no milissegundo anterior ao `spawn_isolated_browser`! Se `ethernet_physically_disabled == false` ou `connected_ssid != Some(target_wifi_profile)`, **abortar antes de criar o processo `chrome.exe`**!
2. Em `start_4g_cycle`:
   - Se `settings.auto_switch_network_on_4g` for `true` (padrão), capturar rapidamente o IP fixo atual (se estiver no cabo e ainda não salvo em `blocked_home_ips`) e chamar `enable_4g_mode` automaticamente antes da primeira sonda!
3. Em `stop_4g_cycle`:
   - Se `settings.restore_ethernet_on_stop_4g` for `true` e não houver sessões abertas, chamar `disable_4g_mode` restaurando o cabo de rede do PC!

---

## 4. Plano de Testes (Unitários, Estresse, Segurança e Caos)

1. **Teste Funcional Ponta a Ponta (`enable` -> `cycle` -> `Modo Avião` -> `disable`):**
   - Com Ethernet ligada (`189.55.10.99`) e perfis salvos `["brisa-4745389" (Auto), "iPhone de Brenda" (Auto), "S24+ de Brenda" (Manual)]`, iniciar o 4G:
     - Comprova que `189.55.10.99` entra em `blocked_home_ips`, `brisa-4745389` e `iPhone de Brenda` viram `Manual`, `S24+ de Brenda` vira `Auto`, `Ethernet` vira `Disabled`, `Wi-Fi` conecta em `"S24+ de Brenda"` e libera o Perfil 1 no IP 4G `177.80.10.1`.
     - Ao desligar o 4G, comprova que `Ethernet` volta para `Enabled`, `brisa-4745389` e `iPhone de Brenda` voltam para `Auto`, `S24+ de Brenda` volta para `Manual` e `net4g_state.json` é limpo.
2. **Testes de Segurança (`R-4G-01`, `R-4G-02`, `R-4G-06`):**
   - **Tentativa de Ligar/Desligar 4G com Chrome Aberto:** Bloqueada imediatamente sem tocar no Ethernet nem no Wi-Fi.
   - **Sabotagem de Cabo Religado:** Religar `Ethernet` no mock bem na hora de chamar `open_current_cycle_profile()` -> abertura do Chrome bloqueada na hora (Fail-Closed)!
   - **Sequestro de SSID Wi-Fi:** Forçar `Wi-Fi` conectado em `"brisa-4745389"` durante o Modo 4G -> o guardião desconecta `"brisa-4745389"`, comanda reconexão em `"S24+ de Brenda"` e bloqueia a abertura do Chrome!
   - **Falha ao Desativar Ethernet (ex.: UAC negado):** Se `Ethernet` continuar ativa após `set_interface_admin_enabled(false)`, o controlador faz rollback automático dos perfis Wi-Fi e recusa ativar o Modo 4G!
3. **Teste de Estresse:**
   - 50 ciclos completos consecutivos de `enable_4g_mode` + `probe` + `disable_4g_mode` + 20 threads concorrentes consultando status/probe/enable simultaneamente: zero deadlocks, zero vazamento de descritor e consistência atômica de `net4g_state.json`.
4. **Testes de Caos:**
   - **Crash / Queda de Energia no Meio do Modo 4G:** Destruir a instância do `LauncherRuntime` com `Ethernet` desligada e `net4g_state.json` gravado no disco; instanciar um novo `LauncherRuntime` do zero -> ele detecta automaticamente o `net4g_state.json` órfão, mantém a consciência do estado isolado e, ao chamar `disable_4g_network_mode()`, restaura 100% da placa `Ethernet` e do `connectionmode=auto` de `brisa-4745389`!
   - **S24+ Desligado / Fora de Alcance no Ato de Ligar o 4G:** `Ethernet` permanece desligada com segurança (zero queda para fibra residencial), navegador fica bloqueado aguardando sinal e, assim que o S24+ começa a transmitir no pulso seguinte do radar, conecta sozinho em `"S24+ de Brenda"` e libera a fila!

---

## 5. Critério de Aceitação (Gate 2)

- [x] `Net4GSwitchController` e integração em `store.rs`, `cycle4g.rs`, `runner.rs` e `http.rs` concluídos sem `unwrap()` em produção
- [x] Todos os testes funcionais, de segurança, de estresse e de caos do `SP-22` e `SP-23` passando 100% (`cargo test -p launcher`)
- [x] Zero warnings no `cargo clippy -p launcher --tests -- -D warnings`

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP23` v1.0*
