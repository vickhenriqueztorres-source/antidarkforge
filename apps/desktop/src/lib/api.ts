export type LifecyclePhase = "novo" | "aquecendo" | "ativo" | "resfriando";
export type ParityStatus = "pending" | "green" | "red";
export type IdentityPath = "fork_a" | "third_party_b";

export interface ParitySurfaceDiffDto {
  surface: string;
  forkValue: string;
  referenceValue: string;
  severity: "blocking" | "informational";
  remediation: string;
}

export interface BuildParityGateDto {
  buildId: string;
  parityStatus: ParityStatus;
  identityPath: IdentityPath;
  gateState: "open" | "closed";
  realProfilesAllowed: boolean;
  syntheticProfilesAllowed: boolean;
  xClientDataStatus: "variations_native" | "absent_reported";
  diffs: ParitySurfaceDiffDto[];
}

export interface NetworkHealthDto {
  mode: "direct" | "proxied";
  transport: "wireguard" | "socks5" | "direct";
  groupId: string;
  interfaceName: string;
  interfaceLinkUp: boolean;
  probeResponded: boolean;
  egressIp: string | null;
  activeConnections: number;
  tcpIpOsClass: string;
  osMismatchAlert: boolean;
  rttMs: number;
  proxyScore: number;
  bypassAlertActive: boolean;
  bypassAlertPollIntervalMs: number;
}

export interface PersonaSummaryDto {
  timezone: string;
  activityWindow: string;
  filenamePattern: string;
  exportProfileLabel: string;
}

export interface StagingMediaItemDto {
  id: string;
  sanitizedFilename: string;
  stagingPath: string;
  sanitizedVerified: boolean;
}

export interface DesktopProfileDto {
  id: string;
  name: string;
  cohortKey: string;
  hostId: string;
  channelId: string | null;
  isSynthetic: boolean;
  automationEnabled: boolean;
  status: "ready" | "running" | "quarantined" | "cooling";
  phase: LifecyclePhase;
  allowlistMode: "observe" | "enforce";
  persona: PersonaSummaryDto;
  stagingAssets: StagingMediaItemDto[];
  operatorChecklistConfirmedBy: string | null;
}

export const OPERATOR_CHECKLIST_ITEMS: ReadonlyArray<{
  id: string;
  rule: string;
  reason: string;
}> = [
  {
    id: "no-mobile-studio",
    rule: "Nunca use o app do YouTube Studio no celular pessoal com os canais",
    reason: "O celular liga todos os canais pelo aparelho e pelo IP.",
  },
  {
    id: "never-cross-login",
    rule: "Nunca entre num canal fora do perfil dele, nem uma vez",
    reason: "Um login fora do perfil liga o canal ao outro dispositivo.",
  },
  {
    id: "separate-google-owner",
    rule: "Cada canal com dono proprio; nada de Brand Accounts sob o mesmo Google",
    reason: "Mesmo dono ou administrador e ligacao explicita.",
  },
  {
    id: "separate-recovery",
    rule: "E-mail e telefone de recuperacao diferentes por canal",
    reason: "Recuperacao compartilhada liga as contas.",
  },
  {
    id: "adsense-real-holder",
    rule: "AdSense e por titular real (varios canais no mesmo AdSense ficam ligados)",
    reason: "Separar so com titulares reais diferentes; inventar titular nao e opcao.",
  },
  {
    id: "upload-via-staging-only",
    rule: "Video e thumbnail sempre pelo fluxo de staging do app",
    reason: "Fora do fluxo, o sanitizador nao roda (R-MED-01).",
  },
  {
    id: "no-asset-reuse",
    rule: "Nao reaproveite vinheta, musica ou trecho entre canais",
    reason: "Conteudo repetido liga canais por hash perceptual e audio (R-MED-07).",
  },
  {
    id: "respect-persona-window",
    rule: "Trabalhe na janela de atividade da persona",
    reason: "Consistencia temporal reduz anomalias comportamentais (R-PER-04).",
  },
];

/**
 * R-SHT-01: Ausencia de resposta do health probe ou link down NUNCA aparece como saudavel.
 */
export function isNetworkHealthy(net: NetworkHealthDto): boolean {
  return (
    net.probeResponded &&
    net.interfaceLinkUp &&
    net.egressIp !== null &&
    !net.bypassAlertActive
  );
}

/**
 * R-PAR-07 / R-PAR-06 / R-SHT-01:
 * Nenhum perfil real (isSynthetic === false) pode abrir se parityStatus !== "green"
 * ou se a interface de rede estiver sem link / sem resposta de probe.
 */
export function canOpenProfile(
  profile: DesktopProfileDto,
  net: NetworkHealthDto,
  parityGate: BuildParityGateDto
): { allowed: boolean; reason: string } {
  if (!net.probeResponded) {
    return {
      allowed: false,
      reason: "Sonda de saude nao respondeu (ausencia de dado nao e saudavel)",
    };
  }
  if (!net.interfaceLinkUp) {
    return {
      allowed: false,
      reason: `Interface ${net.interfaceName} sem link (R-RN-04)`,
    };
  }
  if (profile.status === "quarantined") {
    return {
      allowed: false,
      reason: "Perfil em quarentena por deteccao de bypass (R-RN-35)",
    };
  }
  if (!profile.isSynthetic && parityGate.parityStatus !== "green") {
    return {
      allowed: false,
      reason: `Trava de paridade fechada (R-PAR-07): build com paridade '${parityGate.parityStatus}' (${parityGate.diffs.length} diferenca(s) bloqueante(s))`,
    };
  }
  return { allowed: true, reason: "Pronto para abrir" };
}

/**
 * SP-11-R2 / R-LIF-02: Upload desabilitado nas fases 'novo' e 'resfriando'.
 */
export function canUploadMediaInPhase(phase: LifecyclePhase): boolean {
  return phase === "aquecendo" || phase === "ativo";
}

export async function fetchDesktopProfiles(
  baseUrl: string,
  token: string
): Promise<DesktopProfileDto[]> {
  const res = await fetch(`${baseUrl}/profiles`, {
    headers: { Authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Falha ao carregar perfis: HTTP ${res.status}`);
  }
  return (await res.json()) as DesktopProfileDto[];
}
