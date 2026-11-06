# ALT-002 — Antidetect máximo sem 4G

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-ALT-002` |
| Versão | 1.0 |
| Data | 06/11/2026 |
| Tipo | Alteração de escopo com sub-planos em execução |
| Depende de | [ALT-001](ALT-001-REDE-HIBRIDA-5-5-5.md) |
| Altera | Arquitetura v3.1 (§3.1, §6.13, §8), ALT-001 (D-08, validação da §6), SP-03, SP-04, SP-05, SP-07 a SP-15 |
| Cria | [SP-16 — Mídia](subplanos/SP-16-MIDIA.md) |
| Precedência | Nos pontos que emenda: ALT-002 > ALT-001 > arquitetura, PRD e sub-planos |
| Status | Vigente |

---

## 1. O que esta alteração adiciona

| Frente | O que resolve | Onde entra |
|---|---|---|
| **A. Mídia limpa** | Metadados, nome de arquivo e padrão de exportação ligando os canais | SP-16 (novo) |
| **B. Persona fixa** | Perfil diferente dos outros, mas sem consistência consigo mesmo | SP-10 |
| **C. Fases de vida do canal** | Conta nova publicando em ritmo cheio. Define o warm-up que a §8 não define | SP-10, SP-04 |
| **D. Ações sensíveis manuais** | Automação em login, upload e configurações | SP-15, SP-04 |
| **E. Rede no talo** | Pilha TCP/IP do proxy, latência incoerente, proxies longe | SP-07, SP-08, SP-09, SP-13 |
| **F. Canal preso ao perfil** | Entrar no Studio do canal X pelo perfil Y | SP-09, SP-03 |
| **G. Segundo host pronto** | Quando a segunda máquina chegar, ela entra por configuração | SP-05, SP-03 |

**Fora desta alteração:** modem 4G (decisão do operador) e a compra da segunda máquina. A frente G só prepara o sistema para recebê-la.

---

## 2. Decisões

| ID | Decisão | Valor |
|---|---|---|
| **D-11** | Localização dos proxies | **Mesmo país do operador**, cidades e provedores (ASN) diferentes entre si e da linha. Fuso pode coincidir. **Emenda D-08 da ALT-001** |
| **D-12** | Transporte do proxy | `wireguard` quando o fornecedor oferecer; `socks5` só como alternativa. Configurado por grupo |
| **D-13** | Reuso de mídia entre canais | **Bloqueia** por padrão. Liberar exige override de `admin` com motivo registrado |
| **D-14** | Automação em perfil real | **Desligada** por padrão. Lista de superfícies de baixo risco começa vazia |
| **D-15** | Limites das fases de vida | Tabela da seção 3.3. Pontos de partida sem evidência, registrados como hipótese |
| **D-16** | Persona | Gerada uma vez, na criação do perfil. Imutável, exceto por evento registrado |
| **D-17** | Hardware de perfil | Imutável. Segundo host recebe **cohorts e canais novos**. Perfil existente não migra |
| **D-18** | Vínculo canal ↔ perfil | 1 `channel_id` por perfil, único no sistema |

---

## 3. Requisitos novos

### 3.1 Mídia (R-MED) — detalhes no SP-16

| ID | Requisito |
|---|---|
| **R-MED-01** | Nenhum arquivo sobe sem passar pelo sanitizador. O fluxo de upload do app só oferece arquivos do staging do próprio perfil, registrados no catálogo |
| **R-MED-02** | Saída sem nenhum metadado de container ou de stream: tags globais, capítulos, `handler_name`, `encoder`, `creation_time`, localização, marca e modelo do aparelho, XMP, blocos `udta` |
| **R-MED-03** | Thumbnail decodificada e recodificada do zero. Sem EXIF, XMP, IPTC nem perfil ICC embutido |
| **R-MED-04** | Cada canal tem um **perfil de exportação** fixo (codec, qualidade, GOP, resolução, fps, áudio), sorteado dentro de faixas plausíveis. Diferente entre canais do mesmo cohort, igual ao longo do tempo no mesmo canal |
| **R-MED-05** | Nome do arquivo segue o padrão de nomeação da persona. Nunca o nome original. Nunca hash aleatório |
| **R-MED-06** | Data de modificação do arquivo final = momento real da exportação. Nunca constante, nunca futura |
| **R-MED-07** | Detecção de reuso entre canais por hash perceptual de quadros e impressão de áudio. Acima do limiar ⇒ bloqueia (D-13) |
| **R-MED-08** | Verificação pós-saneamento. Se a leitura da saída encontrar qualquer campo da R-MED-02, o arquivo é descartado. Falha fechada |

### 3.2 Persona (R-PER)

| ID | Requisito |
|---|---|
| **R-PER-01** | Todo perfil tem uma persona: janela de atividade por dia da semana, dias ativos, distribuição de duração de sessão, categorias de interesse, cadência e horário preferido de upload, padrão de nome de arquivo e perfil de exportação (R-MED-04) |
| **R-PER-02** | A persona é gerada na criação e não muda. Mudança só por evento `persona_changed` com motivo, e o perfil vai para `resfriando` (R-LIF-04) |
| **R-PER-03** | Dentro do mesmo cohort, personas DEVEM manter distância mínima: sobreposição de janela de atividade e de categorias abaixo de um limite configurável. O gerador sorteia de novo até cumprir |
| **R-PER-04** | O agendador amostra da persona com variação pequena. **Consistente dentro do perfil, diferente entre perfis.** Complementa R-BEH-02, R-BEH-04 e R-BEH-05 |
| **R-PER-05** | Monitor de desvio: alerta quando o comportamento real registrado na timeline (R-BEH-10) se afasta da persona por mais de N dias seguidos |
| **R-PER-06** | A janela de atividade é expressa no fuso do cohort (R-BEH-04) |

### 3.3 Fases de vida do canal (R-LIF) — o warm-up que a §8 não define

| ID | Requisito |
|---|---|
| **R-LIF-01** | Fases: `novo` → `aquecendo` → `ativo`. Fase extra `resfriando`, a partir de qualquer fase. Transição inválida é erro, não no-op |
| **R-LIF-02** | Limites por fase aplicados no control plane: uploads, edições de metadados e mudanças de configuração do canal |
| **R-LIF-03** | Avanço exige tempo mínimo na fase **e** zero incidente na fase. Não existe pular fase, nem por `admin` |
| **R-LIF-04** | Volta automática para `resfriando` em: `egress_changed`, vazamento, `persona_changed`, `cross_channel` (R-ACC-02), troca de hardware, desafio de login marcado pelo operador |
| **R-LIF-05** | Canal que já existe com histórico entra como `ativo`, com a cadência atual registrada na persona. Zerar um canal antigo para `novo` é uma queda de atividade anômala |
| **R-LIF-06** | Ao sair de `resfriando`, o perfil volta para a fase em que estava |

Valores padrão (D-15). **Nenhum é medido.** Todos configuráveis e registrados em `docs/hipoteses.md`:

| Fase | Tempo mínimo | Uploads | Edições de metadados | Configurações do canal | Sessões |
|---|---|---|---|---|---|
| `novo` | 14 dias | 0 | 0 | Só o perfil básico, 1 vez | Só consumo, curtas |
| `aquecendo` | 21 dias | Até 1 por semana | Até 2 por semana | Nenhuma além do básico | Consumo + Studio |
| `ativo` | — | Cadência da persona, com teto diário | Cadência da persona | Livre, manual | Persona |
| `resfriando` | 7 dias | 0 | 0 | 0 | Só consumo |

### 3.4 Ações sensíveis (R-MAN)

| ID | Requisito |
|---|---|
| **R-MAN-01** | Automação em perfil real desligada por padrão (D-14). Ligar é por perfil, só `admin`, com motivo |
| **R-MAN-02** | Superfícies sensíveis: `accounts.google.com`, `myaccount.google.com`, páginas de senha e 2FA, upload, configurações e monetização do Studio, AdSense e pagamentos. Ao detectar navegação para elas, o CDP gateway desanexa a sessão de automação e recusa `Input.*`, `Runtime.evaluate` e `DOM.setFileInputFiles` |
| **R-MAN-03** | Com automação ligada, só as superfícies da lista de baixo risco são permitidas. A lista começa vazia |
| **R-MAN-04** | Testes E2E nunca rodam contra perfil real. Só contra perfis marcados `synthetic` |
| **R-MAN-05** | Upload é sempre manual, pelo fluxo do app (R-MED-01) |

### 3.5 Rede (R-NX)

| ID | Requisito |
|---|---|
| **R-NX-01** | Transporte por grupo: `wireguard` ou `socks5` (D-12). Com `wireguard`: um adaptador por grupo, perfis do grupo presos a ele pelo binding de interface do SP-07, kill switch da ALT-001 (R-HYB-04) aplicado ao adaptador, DNS pelo túnel |
| **R-NX-02** | Com `wireguard`, quem abre a conexão TCP é o Windows do host, então o site vê a pilha de rede real. O tamanho de pacote (MSS) menor revela um túnel. Isso é registrado como sinal residual, não escondido |
| **R-NX-03** | Sonda TCP/IP: o health check consulta, por cada grupo, um endpoint de referência configurável que devolve a impressão passiva do sistema operacional. Registra `exit_os_class`, `mss` e `ttl`. Divergência com o SO declarado ⇒ alerta e nota do proxy reduzida. **Não bloqueia por padrão** |
| **R-NX-04** | Coerência de latência: RTT de referência por grupo, guardado em `rtt_samples` com `group_id`. RTT esperado = RTT da linha + estimativa pela distância até a cidade do grupo. Excesso acima do limite baixo ⇒ alerta. Acima do limite alto ⇒ proxy recusado na alocação |
| **R-NX-05** | Proxy com país de geolocalização diferente do país do operador é recusado na validação do grupo (D-11) |
| **R-NX-06** | "Região" passa a ser **cidade + ASN**. Grupos diferem nos dois, entre si e da linha. Fusos podem coincidir. **Emenda a validação da seção 6 da ALT-001** |
| **R-NX-07** | Todo resultado de sonda vai para `egress_probe`. Mudança de `exit_os_class` ou de ASN entre sondas gera `egress_changed` (R-HYB-12) |
| **R-NX-08** | Na alocação de um proxy novo, escolher a maior nota combinada de sonda TCP/IP, latência e reputação (R-NET-20) |

### 3.6 Canal preso ao perfil (R-ACC)

| ID | Requisito |
|---|---|
| **R-ACC-01** | Cada perfil declara o `channel_id` (`UC...`) do seu canal. Único no banco |
| **R-ACC-02** | A auditoria (SP-09) observa, só leitura, as navegações do perfil. Abrir `studio.youtube.com/channel/<id>` com `id` diferente do próprio ⇒ incidente `cross_channel`, alerta e perfil em `resfriando` |
| **R-ACC-03** | O banco guarda só o `channel_id`, que é público. Nenhum e-mail, telefone, cartão ou documento (§12.2) |
| **R-ACC-04** | Ao criar um perfil, a interface mostra o checklist do operador (seção 7) e registra quem confirmou e quando |

### 3.7 Segundo host (R-HW)

| ID | Requisito |
|---|---|
| **R-HW-01** | O `host_id` de um perfil não muda depois da primeira abertura. Trigger no banco |
| **R-HW-02** | Host novo recebe cohorts novos (`coh-d`, ...) com canais novos. Perfil existente não migra (D-17). Migração forçada equivale a trocar de computador: evento registrado e perfil em `resfriando` |
| **R-HW-03** | `deployment.yaml` aceita uma lista `hosts`. Cada grupo de rede aponta para um host. Limites por host (R-BEH-11, R-NET-29) valem por host |
| **R-HW-04** | `hardware_shared` (R-HYB-13) é calculado por host. Com dois hosts, cohorts em hosts diferentes aparecem como `false` |

---

## 4. Configuração adicional

Acrescenta ao `config/deployment.yaml` da ALT-001:

```yaml
deployment:
  operator_country: "<PAIS>"            # D-11
  hosts:
    - id: host-01
      # quando a segunda máquina chegar: adicionar host-02 com cohorts novos
  network:
    groups:
      - id: net-a
        host: host-01
        city: "<CIDADE_A>"
        asn: "<ASN_A>"
        transport: wireguard            # ou socks5 (D-12)
        probe:
          tcpip_endpoint: "<URL_SONDA_TCPIP>"
          latency_alert_ms: "<LIMITE_BAIXO>"
          latency_reject_ms: "<LIMITE_ALTO>"
      # net-b e net-c no mesmo formato
  media:
    ffmpeg_path: "<CAMINHO_FFMPEG>"
    fpcalc_path: "<CAMINHO_FPCALC>"
    reuse_policy: block                 # D-13
    max_concurrent_jobs: 1
  lifecycle:
    phases_config: config/lifecycle.yaml   # tabela da seção 3.3
  automation:
    real_profiles_default: off          # D-14
    low_risk_surfaces: []               # começa vazia
```

O sistema recusa iniciar com qualquer `<...>` literal, como na ALT-001.

---

## 5. Impacto por sub-plano

Concluído ⇒ retrofit `SP-XX-R2`. Pendente ⇒ entra junto.

| Sub-plano | Retrofit | Entregáveis | Verificação |
|---|---|---|---|
| SP-03 Dados | `SP-03-R2` | Migrations novas: `persona`, `profile_phase` + `phase_event`, `media_asset` (hash, hash perceptual, impressão de áudio, canal), `egress_probe`, `rtt_samples.group_id`, `profile.channel_id` UNIQUE, trigger de imutabilidade de `profile.host_id`, `profile.automation_enabled` default `false` | Testes: `channel_id` repetido recusado; mudar `host_id` de perfil aberto recusado |
| SP-04 Control plane | `SP-04-R2` | Limites de fase em upload, edição e configuração; ligar automação só `admin` com motivo; override de reuso só `admin` com motivo | Teste de contrato para cada recusa |
| SP-05 Cohort | `SP-05-R2` | Lista de hosts; cohort ligado a host; `hardware_shared` por host | Teste com 2 hosts simulados: `hardware_shared = false` entre hosts |
| SP-07 Rede base | `SP-07-R2` | Transporte `wireguard`: adaptador por grupo e binding dos perfis do grupo. Credencial do túnel no vault (R-HYB-11) | Teste do router com os dois transportes |
| SP-08 Política | `SP-08-R2` | DNS e IPv6 por adaptador WireGuard, seguindo R-HYB-10 | Teste de política por transporte |
| SP-09 Auditoria | `SP-09-R2` | Sonda TCP/IP, coerência de latência, observador de `cross_channel`, nota do proxy | Sonda simulada com SO divergente gera alerta; navegação simulada para Studio alheio gera `cross_channel` |
| SP-10 Sessão | `SP-10-R2` | Persona (R-PER), fases (R-LIF), monitor de desvio. **Fonte do warm-up: seção 3.3 desta ALT** | Simulação de 60 dias: nenhum upload em `novo`, avanço só após tempo e sem incidente, incidente leva a `resfriando` |
| SP-11 / SP-12 Interfaces | `SP-11-R2`, `SP-12-R2` | Fluxo "Enviar vídeo" pelo staging; fase e persona visíveis; checklist do operador; notas de sonda e latência por grupo | Teste de componente: upload desabilitado em `novo` e `resfriando` |
| SP-13 Proxy | — | Kill switch cobre os dois transportes | Derrubar o túnel WireGuard ⇒ grupo contido, zero pacote pela linha |
| SP-14 Operação | `SP-14-R2` | Caos: túnel cai; sanitizador falha ⇒ upload bloqueado; endpoint de sonda fora ⇒ só alerta, a checagem de IP (R-HYB-07) continua obrigatória | Os 3 cenários com saída real |
| SP-15 Automação | `SP-15-R2` | Bloqueio de superfícies sensíveis no CDP gateway (R-MAN-02); E2E só em `synthetic` | Sessão CDP que navega para `accounts.google.com` é desanexada |
| SP-16 Mídia | **novo** | Ver [SP-16](subplanos/SP-16-MIDIA.md) | Ver SP-16 |

---

## 6. Critério de aceitação da alteração

- [ ] Vídeo com metadados de editor, data e GPS sai sem nenhum deles (leitura da saída anexada)
- [ ] Thumbnail com EXIF sai sem EXIF, XMP, IPTC e ICC
- [ ] Dois canais do mesmo cohort recebem perfis de exportação diferentes; o mesmo canal recebe sempre o mesmo
- [ ] Nome do arquivo final segue a persona e não contém o nome original
- [ ] Mesmo vídeo enviado para dois canais é bloqueado
- [ ] Arquivo com metadado residual é descartado
- [ ] Gerar 5 personas no mesmo cohort respeita a distância mínima
- [ ] Perfil em `novo` não consegue registrar upload
- [ ] Pular fase é recusado, inclusive para `admin`
- [ ] `egress_changed` leva o perfil a `resfriando`
- [ ] Canal antigo importado entra como `ativo`
- [ ] Automação desligada por padrão em perfil real
- [ ] Sessão CDP é desanexada em superfície sensível
- [ ] Sonda TCP/IP divergente gera alerta, sem bloquear
- [ ] Latência acima do limite alto recusa o proxy na alocação
- [ ] Proxy fora do país do operador é recusado
- [ ] `channel_id` repetido é recusado; Studio de outro canal gera `cross_channel`
- [ ] `host_id` de perfil aberto não muda
- [ ] Todas as medidas novas estão em `docs/hipoteses.md`

---

## 7. Checklist do operador — o que nenhum código resolve

Aparece na criação de cada perfil (R-ACC-04). Estes itens pesam mais que tudo acima:

| Regra | Por quê |
|---|---|
| **Nunca** use o app do YouTube Studio no seu celular pessoal com os canais | O celular liga todos os canais pelo aparelho e pelo IP. É o erro mais comum |
| Nunca entre num canal fora do perfil dele, nem uma vez | Um login fora do perfil liga o canal ao outro dispositivo |
| Cada canal com dono próprio. Nada de Brand Accounts sob o mesmo Google | Mesmo dono ou administrador é ligação explícita |
| E-mail e telefone de recuperação diferentes por canal | Recuperação compartilhada liga as contas |
| **AdSense é por titular real** (pessoa ou empresa). Vários canais no mesmo AdSense é permitido e deixa os canais ligados | Separar só com titulares reais diferentes. Inventar titular não é opção |
| Vídeo e thumbnail sempre pelo fluxo do app | Fora do fluxo, o sanitizador não roda |
| Não reaproveite vinheta, música ou trecho entre canais | Conteúdo repetido liga canais por conteúdo, e conteúdo é o sinal mais pesado |
| Trabalhe na janela de atividade da persona | O agendador ajuda, mas quem clica é você |

---

## 8. Riscos residuais depois da ALT-002

| Risco | Situação |
|---|---|
| Hardware | **Ainda total entre os 15.** Só a segunda máquina resolve. A frente G só prepara |
| Rede dentro do cohort | 5 perfis por IP (ALT-001) |
| Pilha TCP/IP com `socks5` | Exposta como a do proxy. Com `wireguard`, real, mas o MSS revela um túnel |
| Valores de fase e persona | Sem evidência. Hipóteses, não medidas |
| Grafo de contas e conteúdo | Dependem do operador (seção 7) |
| Ausência de oráculo | Inalterada (§2.4) |

**A frase correta sobre a ALT-002**, seguindo R-MODE-05: *"A ALT-002 remove os metadados de mídia como sinal de ligação, dá consistência de comportamento por perfil, controla o ritmo de canais novos e reduz os sinais de rede do proxy. Ela não separa hardware e não mede eficácia."*

---

## 9. Rollback

Cada frente é independente e desligável por configuração:

| Frente | Como desligar | Cuidado |
|---|---|---|
| Mídia | `media.reuse_policy: warn` | Nunca desligue o saneamento de metadados |
| Persona e fases | Manter. Desligar faz o comportamento mudar de repente | Mudança brusca de comportamento é sinal |
| Automação | Já está desligada por padrão | — |
| `wireguard` | `transport: socks5` no grupo | Troca de transporte gera `egress_changed` e `resfriando` |
| Sonda e latência | `probe` vazio | A checagem de IP da ALT-001 continua |

As migrations são aditivas e não são revertidas.

---

*Fim do documento `ARQ-ANTIDETECT-YT-006-ALT-002` v1.0*
