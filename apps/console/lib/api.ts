export type UserRole = "admin" | "operator" | "viewer";

export type LifecyclePhase = "novo" | "aquecendo" | "ativo" | "resfriando";

export type ParityVerdict = "green" | "yellow" | "red";

export type BrowserIdentityPath = "fork_a" | "third_party_b";

export interface SessionContext {
  userId: string;
  role: UserRole;
  authenticated: boolean;
}

export interface HostSummaryDto {
  hostId: string;
  osClass: string;
  gpuClass: string;
  ramGb: number;
  activeProfiles: number;
  healthy: boolean;
}

export interface OpenAlertDto {
  alertId: string;
  severity: "critical" | "high" | "warning";
  category:
    | "bypass_detected"
    | "cross_channel_studio"
    | "cohort_5x_median"
    | "conn_limit_200"
    | "parity_gate_closed";
  profileId: string | null;
  summary: string;
  createdAtIso: string;
}

export interface ParityDiffItemDto {
  surface: string;
  officialValue: string;
  candidateValue: string;
  severity: ParityVerdict;
  rationale: string;
}

export interface BuildParityReportDto {
  reportId: string;
  buildId: string;
  chromeMajor: number;
  identityPath: BrowserIdentityPath;
  parityStatus: ParityVerdict;
  gateOpenForRealProfiles: boolean;
  xClientDataSource: "chromium_real_variations" | "absent_reported";
  remediationAttemptsRun: number;
  diffs: ParityDiffItemDto[];
}

export interface ConsoleProfileDto {
  id: string;
  label: string;
  channelId: string;
  groupId: string;
  hostId: string;
  phase: LifecyclePhase;
  status: "ready" | "running" | "quarantined";
  isSynthetic: boolean;
  automationEnabled: boolean;
  persona: {
    personaId: string;
    activeWindowLabel: string;
    sessionMedianMin: number;
    uploadsPerWeekMin: number;
    uploadsPerWeekMax: number;
    editorTool: string;
  };
  checklist: {
    ipVerified: boolean;
    groupVerified: boolean;
    phaseVerified: boolean;
    mediaSanitized: boolean;
    parityGateGreen: boolean;
  };
}

export interface NetworkEventDto {
  eventId: string;
  profileId: string;
  groupId: string;
  domain: string;
  destPort: number;
  protocol: "tcp" | "udp";
  decision: "allow" | "block" | "bypass_quarantine";
  allowlistMode: "observe" | "enforce";
  bytesSent: number;
  timestampIso: string;
}

export interface EgressProbeSummaryDto {
  groupId: string;
  transport: "wireguard" | "socks5";
  claimedCountry: string;
  rttMedianMs: number;
  latencyCoherent: boolean;
  passiveTcpOsMatch: boolean;
  mssResidualDocumented: boolean;
  proxyScore: number;
  approvedForRealAccounts: boolean;
}

export type AuditVerificationState =
  | "INTEGRO"
  | "NAO_VERIFICADO"
  | "ADULTERADO";

export interface AuditVerificationResultDto {
  localChainLength: number;
  localLastHash: string;
  anchorReachable: boolean;
  anchorLastHash: string | null;
  anchorTimestampIso: string | null;
  state: AuditVerificationState;
  statusLabel: string;
}

/**
 * R-SEC-10: viewer nao ve acoes de escrita.
 */
export function canPerformWriteAction(role: UserRole): boolean {
  return role === "admin" || role === "operator";
}

/**
 * SP-04-R2 / R-MAN-02 / R-MED-07: Somente admin pode fazer override com motivo.
 */
export function canPerformAdminOverride(role: UserRole): boolean {
  return role === "admin";
}

/**
 * SP-12-R2 / R-LIF-02: Upload em staging desabilitado nas fases 'novo' e 'resfriando'.
 */
export function canUploadInPhase(phase: LifecyclePhase): boolean {
  return phase === "aquecendo" || phase === "ativo";
}

/**
 * SP-12-R3 / R-PAR-07: Nenhum perfil real abre sem paridade verde da build.
 */
export function canOpenProfileWithParityGate(
  profile: ConsoleProfileDto,
  parityReport: BuildParityReportDto
): { allowed: boolean; reason: string } {
  if (profile.status === "quarantined") {
    return {
      allowed: false,
      reason: "Perfil em quarentena por bypass de rede (R-RN-35)",
    };
  }
  if (!profile.isSynthetic && parityReport.parityStatus !== "green") {
    return {
      allowed: false,
      reason: `Bloqueado por R-PAR-07: paridade da build '${parityReport.parityStatus}' (${parityReport.diffs.length} diferenca(s) bloqueante(s))`,
    };
  }
  return { allowed: true, reason: "Liberado" };
}

/**
 * R-SEC-12: Verificacao de auditoria compara com a ancora externa.
 * Restricao critica: Nao mostrar como "INTEGRO" ("verificado") se a ancora externa
 * nao respondeu. Indisponivel != integro.
 */
export function evaluateAuditIntegrity(input: {
  localChainValid: boolean;
  localChainLength: number;
  localLastHash: string;
  anchorReachable: boolean;
  anchorLastHash: string | null;
  anchorTimestampIso: string | null;
}): AuditVerificationResultDto {
  if (!input.localChainValid) {
    return {
      localChainLength: input.localChainLength,
      localLastHash: input.localLastHash,
      anchorReachable: input.anchorReachable,
      anchorLastHash: input.anchorLastHash,
      anchorTimestampIso: input.anchorTimestampIso,
      state: "ADULTERADO",
      statusLabel: "ADULTERADO — Cadeia local de hashes rompida",
    };
  }

  if (!input.anchorReachable || input.anchorLastHash === null) {
    return {
      localChainLength: input.localChainLength,
      localLastHash: input.localLastHash,
      anchorReachable: false,
      anchorLastHash: null,
      anchorTimestampIso: input.anchorTimestampIso,
      state: "NAO_VERIFICADO",
      statusLabel:
        "NAO VERIFICADO — Ancora externa indisponivel (indisponivel != integro)",
    };
  }

  if (input.anchorLastHash !== input.localLastHash) {
    return {
      localChainLength: input.localChainLength,
      localLastHash: input.localLastHash,
      anchorReachable: true,
      anchorLastHash: input.anchorLastHash,
      anchorTimestampIso: input.anchorTimestampIso,
      state: "ADULTERADO",
      statusLabel:
        "ADULTERADO — Divergencia entre ultimo hash local e ancora externa",
    };
  }

  return {
    localChainLength: input.localChainLength,
    localLastHash: input.localLastHash,
    anchorReachable: true,
    anchorLastHash: input.anchorLastHash,
    anchorTimestampIso: input.anchorTimestampIso,
    state: "INTEGRO",
    statusLabel: "INTEGRO — Cadeia local confirmada pela ancora externa",
  };
}

/**
 * R-SEC-16: Nenhum dominio de network_events pode aparecer em log do servidor.
 */
export function redactNetworkEventForServerLog(
  ev: NetworkEventDto
): Omit<NetworkEventDto, "domain"> & { domainRedacted: "[REDACTED_R_SEC_16]" } {
  return {
    eventId: ev.eventId,
    profileId: ev.profileId,
    groupId: ev.groupId,
    destPort: ev.destPort,
    protocol: ev.protocol,
    decision: ev.decision,
    allowlistMode: ev.allowlistMode,
    bytesSent: ev.bytesSent,
    timestampIso: ev.timestampIso,
    domainRedacted: "[REDACTED_R_SEC_16]",
  };
}

export interface NetworkAuditFilter {
  profileId?: string;
  domainQuery?: string;
  decision?: "all" | "allow" | "block" | "bypass_quarantine";
  period?: "24h" | "7d" | "30d";
}

export function filterNetworkEvents(
  events: NetworkEventDto[],
  filter: NetworkAuditFilter
): NetworkEventDto[] {
  return events.filter((ev) => {
    if (filter.profileId && filter.profileId !== "all" && ev.profileId !== filter.profileId) {
      return false;
    }
    if (
      filter.decision &&
      filter.decision !== "all" &&
      ev.decision !== filter.decision
    ) {
      return false;
    }
    if (
      filter.domainQuery &&
      filter.domainQuery.trim() !== "" &&
      !ev.domain.toLowerCase().includes(filter.domainQuery.trim().toLowerCase())
    ) {
      return false;
    }
    return true;
  });
}

export function getConsoleSnapshot(): {
  hosts: HostSummaryDto[];
  alerts: OpenAlertDto[];
  parityReport: BuildParityReportDto;
  profiles: ConsoleProfileDto[];
  networkEvents: NetworkEventDto[];
  egressProbes: EgressProbeSummaryDto[];
  auditAnchored: AuditVerificationResultDto;
  auditOfflineAnchor: AuditVerificationResultDto;
} {
  const parityReport: BuildParityReportDto = {
    reportId: "f8d3a100-0017-4000-8000-000000000017",
    buildId: "chromium-130.0.6723.91-r1",
    chromeMajor: 130,
    identityPath: "fork_a",
    parityStatus: "red",
    gateOpenForRealProfiles: false,
    xClientDataSource: "absent_reported",
    remediationAttemptsRun: 3,
    diffs: [
      {
        surface: "eme_widevine_cdm_vmp",
        officialValue: "Google Widevine CDM with VMP signature verified",
        candidateValue: "Widevine VMP signature absent in unbranded fork",
        severity: "red",
        rationale:
          "VMP exige chave privada da Google/Widevine (D-19/R-PAR-01). Mantido Caminho A com trava fechada.",
      },
      {
        surface: "x_client_data_variations",
        officialValue: "X-Client-Data presente do mecanismo real de variations",
        candidateValue: "absent_reported (X-Client-Data ausente)",
        severity: "red",
        rationale:
          "D-20 / R-PAR-03 proibe fabricar X-Client-Data sintetico; diferenca registrada no relatorio.",
      },
    ],
  };

  const hosts: HostSummaryDto[] = [
    {
      hostId: "host-pc-01",
      osClass: "Windows 11 23H2",
      gpuClass: "NVIDIA RTX 3060",
      ramGb: 32,
      activeProfiles: 2,
      healthy: true,
    },
    {
      hostId: "host-mini-02",
      osClass: "Windows 11 23H2",
      gpuClass: "Intel UHD 770",
      ramGb: 16,
      activeProfiles: 1,
      healthy: true,
    },
  ];

  const alerts: OpenAlertDto[] = [
    {
      alertId: "ALT-PAR-001",
      severity: "critical",
      category: "parity_gate_closed",
      profileId: null,
      summary:
        "Trava R-PAR-07 fechada: build chromium-130.0.6723.91-r1 (fork_a) com paridade RED (2 diferencas bloqueantes). Perfis reais bloqueados.",
      createdAtIso: "2026-11-06T12:00:00Z",
    },
    {
      alertId: "ALT-NET-002",
      severity: "warning",
      category: "cohort_5x_median",
      profileId: "d290f1ee-6c54-4b01-90e6-d701748f0853",
      summary:
        "Perfil sintetico de teste excedeu limiar de observacao de conexoes em modo observe.",
      createdAtIso: "2026-11-06T12:15:00Z",
    },
  ];

  const profiles: ConsoleProfileDto[] = [
    {
      id: "d290f1ee-6c54-4b01-90e6-d701748f0851",
      label: "Canal 01 — Tech Reviews BR",
      channelId: "UC_CHANNEL_01_TECH_BR",
      groupId: "group-a",
      hostId: "host-pc-01",
      phase: "ativo",
      status: "ready",
      isSynthetic: false,
      automationEnabled: false,
      persona: {
        personaId: "persona-noturna-edicao",
        activeWindowLabel: "19:00–23:30 America/Sao_Paulo",
        sessionMedianMin: 42,
        uploadsPerWeekMin: 2,
        uploadsPerWeekMax: 3,
        editorTool: "DaVinci Resolve 18",
      },
      checklist: {
        ipVerified: true,
        groupVerified: true,
        phaseVerified: true,
        mediaSanitized: true,
        parityGateGreen: false,
      },
    },
    {
      id: "d290f1ee-6c54-4b01-90e6-d701748f0852",
      label: "Canal 02 — Docs Historicos",
      channelId: "UC_CHANNEL_02_DOCS_BR",
      groupId: "group-b",
      hostId: "host-mini-02",
      phase: "novo",
      status: "ready",
      isSynthetic: false,
      automationEnabled: false,
      persona: {
        personaId: "persona-matutina-curadoria",
        activeWindowLabel: "08:30–12:15 America/Sao_Paulo",
        sessionMedianMin: 28,
        uploadsPerWeekMin: 1,
        uploadsPerWeekMax: 2,
        editorTool: "Adobe Premiere Pro 24",
      },
      checklist: {
        ipVerified: true,
        groupVerified: true,
        phaseVerified: true,
        mediaSanitized: false,
        parityGateGreen: false,
      },
    },
    {
      id: "d290f1ee-6c54-4b01-90e6-d701748f0853",
      label: "Perfil Sintetico — Sonda de Paridade",
      channelId: "SYNTHETIC_PARITY_PROBE_01",
      groupId: "group-a",
      hostId: "host-pc-01",
      phase: "ativo",
      status: "ready",
      isSynthetic: true,
      automationEnabled: true,
      persona: {
        personaId: "persona-sintetica-ci",
        activeWindowLabel: "00:00–23:59 UTC",
        sessionMedianMin: 15,
        uploadsPerWeekMin: 0,
        uploadsPerWeekMax: 0,
        editorTool: "ffmpeg-synthetic",
      },
      checklist: {
        ipVerified: true,
        groupVerified: true,
        phaseVerified: true,
        mediaSanitized: true,
        parityGateGreen: true,
      },
    },
  ];

  const networkEvents: NetworkEventDto[] = [
    {
      eventId: "nev-001",
      profileId: "d290f1ee-6c54-4b01-90e6-d701748f0851",
      groupId: "group-a",
      domain: "studio.youtube.com",
      destPort: 443,
      protocol: "tcp",
      decision: "allow",
      allowlistMode: "enforce",
      bytesSent: 184320,
      timestampIso: "2026-11-06T12:10:00Z",
    },
    {
      eventId: "nev-002",
      profileId: "d290f1ee-6c54-4b01-90e6-d701748f0851",
      groupId: "group-a",
      domain: "googlevideo.com",
      destPort: 443,
      protocol: "tcp",
      decision: "allow",
      allowlistMode: "enforce",
      bytesSent: 9437184,
      timestampIso: "2026-11-06T12:12:00Z",
    },
    {
      eventId: "nev-003",
      profileId: "d290f1ee-6c54-4b01-90e6-d701748f0853",
      groupId: "group-a",
      domain: "telemetry-unlisted.example.net",
      destPort: 443,
      protocol: "tcp",
      decision: "block",
      allowlistMode: "enforce",
      bytesSent: 0,
      timestampIso: "2026-11-06T12:14:00Z",
    },
  ];

  const egressProbes: EgressProbeSummaryDto[] = [
    {
      groupId: "group-a",
      transport: "wireguard",
      claimedCountry: "BR",
      rttMedianMs: 22,
      latencyCoherent: true,
      passiveTcpOsMatch: true,
      mssResidualDocumented: true,
      proxyScore: 94,
      approvedForRealAccounts: true,
    },
    {
      groupId: "group-b",
      transport: "socks5",
      claimedCountry: "BR",
      rttMedianMs: 31,
      latencyCoherent: true,
      passiveTcpOsMatch: true,
      mssResidualDocumented: false,
      proxyScore: 89,
      approvedForRealAccounts: true,
    },
  ];

  const auditAnchored = evaluateAuditIntegrity({
    localChainValid: true,
    localChainLength: 148,
    localLastHash:
      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    anchorReachable: true,
    anchorLastHash:
      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    anchorTimestampIso: "2026-11-06T12:30:00Z",
  });

  const auditOfflineAnchor = evaluateAuditIntegrity({
    localChainValid: true,
    localChainLength: 148,
    localLastHash:
      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    anchorReachable: false,
    anchorLastHash: null,
    anchorTimestampIso: null,
  });

  return {
    hosts,
    alerts,
    parityReport,
    profiles,
    networkEvents,
    egressProbes,
    auditAnchored,
    auditOfflineAnchor,
  };
}
