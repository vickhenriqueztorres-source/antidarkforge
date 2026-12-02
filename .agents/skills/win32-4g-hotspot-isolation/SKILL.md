---
name: win32-4g-hotspot-isolation
description: >-
  Runbook e protocolo de engenharia segura no Windows 11 para isolamento físico de rede 4G:
  desligamento cirúrgico de adaptadores Ethernet físicos (preservando vEthernet/WSL/Hyper-V/WireGuard),
  conexão exclusiva a perfil Wi-Fi salvo de hotspot móvel (ex.: S24+ / s24 plus -> 'S24+ de Brenda'),
  bloqueio de auto-connect em redes Wi-Fi residenciais concorrentes durante Modo Avião,
  elevação UAC segura sem interpolação de shell e rollback transacional atômico em disco.
---

# Win32 4G Hotspot Physical Isolation Skill

## 1. Regras Inegociáveis de Segurança e Isolamento

1. **Zero Interpolação de Shell (`Command Injection Shield`):**
   - Nunca invoque `cmd.exe /c` ou `powershell -Command` concatenando nomes de interfaces ou perfis Wi-Fi.
   - Valide todos os identificadores (`validate_safe_net_identifier`) rejeitando caracteres de controle, aspas (`"`, `'`), separadores (`;`, `&`, `|`, `` ` ``, `$`, `<`, `>`, `\r`, `\n`, `\0`) e comprimentos acima de 64 caracteres.
   - Passe argumentos exclusivamente como vetores nativos para `netsh.exe` (ou parâmetros higienizados em `ShellExecuteExW`).

2. **Preservação Estrita de Interfaces Virtuais:**
   - Ao desligar o cabo de rede do PC, desative **apenas** interfaces Ethernet físicas dedicadas (`Dedicado` / `Dedicated`, ex.: `Ethernet`, `Ethernet 2`).
   - **Jamais** desative `vEthernet` (WSL / Hyper-V), `Loopback`, `WireGuard` / `Wintun`, `VMware`, `VirtualBox`, `Tailscale` ou `Remote NDIS`.

3. **Pinning Exclusivo no Hotspot Salvo (`s24 plus` <-> `S24+`):**
   - Normalize `+` <-> `plus` apenas para resolver de forma determinística e única contra a lista real retornada por `netsh wlan show profiles` (ex.: `"s24 plus"` -> `"S24+ de Brenda"`).
   - Se zero perfis salvos corresponderem ou se houver ambiguidade entre múltiplos perfis salvos distintos, falhe fechado **antes** de desligar a placa Ethernet.

4. **Blindagem Contra Queda Silenciosa no Wi-Fi Residencial durante Modo Avião:**
   - No Windows 11, quando o celular S24+ entra em Modo Avião, o hotspot Wi-Fi cai temporariamente. Se outra rede salva (ex.: fibra residencial `brisa-*`) estiver com `connectionmode=auto`, o serviço `wlansvc` conecta o PC automaticamente na rede residencial em menos de 2 segundos.
   - Antes de ativar o Modo 4G:
     1. Grave atomicamente `net4g_state.json` com o estado original das placas Ethernet e o `connectionmode` original de todos os perfis Wi-Fi afetados;
     2. Altere todos os perfis Wi-Fi concorrentes com `auto` para `connectionmode=manual`;
     3. Promova apenas o perfil autorizado do hotspot S24+ para `connectionmode=auto`;
     4. Em cada sonda e no pré-voo de abertura do navegador, confirme que **nenhuma** placa Ethernet física está ativa e que o SSID conectado é **exatamente** o perfil S24+ autorizado.

5. **Decodificação Resiliente CP850 / UTF-8:**
   - Em Windows pt-BR, `netsh.exe` pode emitir bytes OEM CP850 (`Usuários`, `Descrição`, `Rádio`, `Não`). Sempre decodifique com fallback CP850 quando o buffer não for UTF-8 válido.

6. **Rollback Garantido (Mesmo Após Queda de Energia ou Crash):**
   - Ao desligar o Modo 4G (ou recuperar um `net4g_state.json` pendente), desconecte o hotspot, restaure o `connectionmode` original de todos os perfis Wi-Fi, reabilite as placas Ethernet físicas originalmente ativas e execute `ipconfig /flushdns`.
