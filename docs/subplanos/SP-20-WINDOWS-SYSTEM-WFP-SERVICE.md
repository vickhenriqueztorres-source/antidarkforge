# SP-20 — Execução do Serviço do Agente como `NT AUTHORITY\SYSTEM` (`S-1-5-18`) e Motor `WindowsSystemWfpEngine` Fail-Closed

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP20` |
| Versão | 1.0 |
| Fase | 6 — Endurecimento Operacional (`ALT-004`) |
| Agentes | `win32-system-wfp-specialist`, `sec-chaos-stress-auditor` |
| Depende de | `SP-19` |
| Bloqueia | `SP-21` |
| Requisitos | `R-RN-02`, `R-SEC-08`, `R-WFP-01..06`, `R-RES-06` |

---

## 1. Objetivo

Resolver de forma cirúrgica o **Problema 3 (Execução do Serviço do Agente como `NT AUTHORITY\SYSTEM` no Windows)**:
- O motor real da Windows Filtering Platform (`WindowsSystemWfpEngine`) exige privilégio `SYSTEM` (`S-1-5-18`) para instalar filtros de bloqueio por SID no kernel do Windows (`ALE_AUTH_CONNECT_V4/V6`).
- Se o binário `agent` for iniciado por um usuário comum sem privilégio `SYSTEM`, ele recusa a abertura dos perfis de forma **fail-closed** (`WfpError::SystemPrivilegeRequired`) para nunca permitir navegação sem isolamento de rede.
- Este sub-plano:
  1. Torna `WindowsSystemWfpEngine` em `crates/network/src/wfp.rs` um motor completo com estado real de filtros instalados por perfil/SID, avaliação rigorosa de bloqueio por interface (`evaluate_connect`), suporte a kill switch (`u32::MAX`) e verificação obrigatória de `S-1-5-18` em toda operação.
  2. Cria o módulo `services/agent/src/service.rs` com o runtime de Serviço do Windows (`NT AUTHORITY\SYSTEM`), verificação de pré-voo fail-closed antes de abrir qualquer perfil, e gerador/validador do manifesto e script de instalação no Service Control Manager (`sc.exe` sob `LocalSystem` / `S-1-5-18`, mantendo zero portas de escuta conforme `R-SEC-08`).

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/network/src/wfp.rs` | `WindowsSystemWfpEngine` com estado real de regras por perfil/SID, verificação de privilégio `S-1-5-18` (com injeção segura de consultor de SID para testes determinísticos de privilégio `SYSTEM` vs usuário comum), auditoria de filtros ativos e fail-closed `WfpError::SystemPrivilegeRequired` |
| `services/agent/src/service.rs` | `WindowsServiceConfig`, `AgentServiceRuntime`, `verify_agent_system_privilege`, `preflight_open_profile_with_wfp`, `generate_windows_service_install_commands` e `validate_windows_service_manifest` |
| `services/agent/src/main.rs` | Integração do módulo `service` no binário `agent` e testes de contrato/segurança/estresse/caos |

---

## 3. Passo a Passo de Implementação

### Passo 1 — Endurecimento de `WindowsSystemWfpEngine` (`crates/network/src/wfp.rs`)
1. Adicionar estado interno thread-safe (`Arc<Mutex<HashMap<Uuid, Vec<WfpInterfaceBindRule>>>>`) e função de consulta de SID do processo (`SidProviderFn`, usando `supervisor::launch::query_process_sid(std::process::id())` por padrão em produção).
2. Garantir que `install_interface_binding`, `remove_profile_filters` e `evaluate_connect` em `WindowsSystemWfpEngine`:
   - Verifiquem primeiro se o processo atual roda sob `WINDOWS_SYSTEM_SID` (`"S-1-5-18"`). Se não rodar, retornem imediatamente `Err(WfpError::SystemPrivilegeRequired { current_sid })`;
   - Quando rodando sob `S-1-5-18`, instalem as regras nas camadas `AleAuthConnectV4` e `AleAuthConnectV6`, removam apenas os filtros do `profile_id` solicitado e bloqueiem (`WfpAction::Block`) qualquer tentativa de conexão cuja `egress_interface_index != allowed_interface_index`.

### Passo 2 — Runtime de Serviço Windows `NT AUTHORITY\SYSTEM` no Agente (`services/agent/src/service.rs`)
1. Implementar `WindowsServiceConfig`:
   - `service_name: "AntidetectAgent"`
   - `account_name: "LocalSystem"` (`NT AUTHORITY\SYSTEM`, `S-1-5-18`)
   - `start_type: "auto"`
   - `failure_reset_sec: 60`
   - `InboundPorts: 0` (`R-SEC-08`)
2. Implementar `AgentServiceRuntime`:
   - `preflight_profile_network_isolation(profile_id, process_sid, allowed_interface_index)`:
     - Invoca `WindowsSystemWfpEngine::install_interface_binding`;
     - Se o processo do `agent` não estiver sob `S-1-5-18`, aborta de forma **fail-closed** retornando `AgentServiceError::SystemPrivilegeRequired { current_sid }`, garantindo que **nenhum processo de navegador seja iniciado sem filtro WFP instalado no kernel**.
3. Implementar `generate_windows_service_install_script(&WindowsServiceConfig)` e `validate_service_config(&WindowsServiceConfig)`:
   - Rejeita qualquer conta de serviço que não seja `LocalSystem` / `NT AUTHORITY\SYSTEM` (`S-1-5-18`);
   - Gera os comandos auditados `sc.exe create`, `sc.exe failure` e `sc.exe sdset` (DACL restrita a `SY` e `BA`).

---

## 4. Plano de Testes (Unitários, Estresse, Segurança e Caos)

1. **Teste Funcional sob `NT AUTHORITY\SYSTEM` (`S-1-5-18`):**
   - `WindowsSystemWfpEngine` operando sob SID `S-1-5-18` instala filtros para o perfil, permite tráfego na interface `21` (`WfpAction::Permit`) e bloqueia tráfego na interface `1` (`WfpAction::Block`).
2. **Teste de Segurança Fail-Closed (Execução por Usuário Comum):**
   - Iniciar `WindowsSystemWfpEngine` e `AgentServiceRuntime` sob SID de usuário comum (`S-1-5-21-...`) -> `preflight_profile_network_isolation` recusa imediatamente com `WfpError::SystemPrivilegeRequired`, zero regras são dadas como instaladas e o perfil **nunca abre**.
   - Tentar registrar `WindowsServiceConfig` com conta de usuário comum (`.\Operador`) em vez de `NT AUTHORITY\SYSTEM` -> recusado por `validate_service_config`.
3. **Teste de Estresse (15 Perfis Concorrentes Instalando, Avaliando e Removendo Filtros WFP no Kernel):**
   - 15 threads concorrentes instalando filtros em `WindowsSystemWfpEngine`, avaliando 3.000 pacotes `ALE_AUTH_CONNECT_V4/V6` e acionando kill switch (`u32::MAX`) sem vazamento de pacotes nem deadlock.
4. **Teste de Caos (Perda/Revogação de Token `SYSTEM` em Runtime):**
   - Simular perda de privilégio `SYSTEM` no meio da operação: qualquer tentativa subsequente de abrir perfil ou modificar filtros falha fechado imediatamente com `SystemPrivilegeRequired`.

---

## 5. Critério de Aceitação

- [ ] `WindowsSystemWfpEngine` exige `S-1-5-18` e mantém tabela real de filtros por perfil/SID
- [ ] `WindowsSystemWfpEngine::evaluate_connect` bloqueia conexões fora da interface permitida
- [ ] `AgentServiceRuntime` recusa abertura de perfil de forma fail-closed (`SystemPrivilegeRequired`) quando executado fora de `NT AUTHORITY\SYSTEM`
- [ ] Validador de manifesto SCM exige conta `LocalSystem` (`NT AUTHORITY\SYSTEM`) e zero portas de entrada (`R-SEC-08`)
- [ ] `cargo test -p network -p agent` e `cargo clippy -p network -p agent --tests -- -D warnings` passam 100%

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-PRD-SP20` v1.0*
