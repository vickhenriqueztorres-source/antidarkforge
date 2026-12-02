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

export function isNetworkHealthy(net: NetworkHealthDto): boolean {
  return (
    net.probeResponded &&
    net.interfaceLinkUp &&
    net.egressIp !== null &&
    !net.bypassAlertActive
  );
}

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

// ============================================================================
// Cliente do Painel Simples de Contas Isoladas (Launcher Local 127.0.0.1:4580)
// ============================================================================

export type NetworkGroupId = "net-a" | "net-b" | "net-c";
export type RotationGranularity = "per_profile" | "per_group";
export type CycleStage =
  | "idle"
  | "ready_to_open"
  | "in_profile_session"
  | "awaiting_airplane_rotation"
  | "completed";

export interface SupabaseConfigDto {
  enabled: boolean;
  projectUrl: string;
  apiKey: string;
  channelsTable: string;
  videosTable: string;
  historyTable: string;
}

export interface VideoAnalyticsRecordDto {
  videoId: string;
  title: string;
  publishedAt?: string | null;
  url?: string | null;
  thumbnailUrl?: string | null;
  views?: number | null;
  viewsText?: string | null;
  likes?: number | null;
  comments?: number | null;
  impressions?: number | null;
  ctrPercent?: number | null;
  avgViewDuration?: string | null;
  avgPercentageViewed?: number | null;
  watchTimeHours?: number | null;
  subscribersGained?: number | null;
  estimatedRevenue?: string | null;
  rpm?: string | null;
  rankingByViews?: string | null;
  realtimeViews48h?: number | null;
  durationSeconds?: number | null;
}

export interface ChannelAnalyticsSnapshotDto {
  collectedAt: string;
  source: string;
  channelId?: string | null;
  channelHandle?: string | null;
  channelTitle?: string | null;
  subscribers?: number | null;
  subscribersText?: string | null;
  subscribersDelta28d?: string | null;
  totalViews?: number | null;
  totalVideos?: number | null;
  views28d?: number | null;
  views28dText?: string | null;
  watchTimeHours28d?: number | null;
  watchTimeHours28dText?: string | null;
  estimatedRevenue28d?: string | null;
  rpm28d?: string | null;
  ctr28dPercent?: number | null;
  avgViewDuration28d?: string | null;
  realtimeViews48h?: number | null;
  realtimeViews60m?: number | null;
  latestVideo?: VideoAnalyticsRecordDto | null;
  recentVideos?: VideoAnalyticsRecordDto[];
  lastSupabaseSyncAt?: string | null;
  lastSupabaseSyncStatus?: string | null;
}

export interface SupabaseSyncResultDto {
  profileId: string;
  profileName: string;
  syncedAt: string;
  success: boolean;
  message: string;
}

export interface LauncherSettingsDto {
  browserExecutable: string;
  ffmpegExecutable: string;
  dataRoot: string;
  blockCrossGroupSameIp: boolean;
  blockedHomeIps: string[];
  adbExecutable: string;
  airplaneHoldSeconds: number;
  preferred4gWifiProfile: string;
  autoSwitchNetworkOn4g: boolean;
  restoreEthernetOnStop4g: boolean;
  autoOpenStudioOnProfileOpen?: boolean;
  supabase?: SupabaseConfigDto;
}

export type NetInterfaceKind =
  | "physical_ethernet"
  | "wifi"
  | "virtual_or_ignored";

export interface HostNetInterfaceInfoDto {
  name: string;
  adminEnabled: boolean;
  connected: boolean;
  dedicated: boolean;
  kind: NetInterfaceKind;
}

export interface Net4GSwitchStatusDto {
  active: boolean;
  recoveryPending: boolean;
  processElevated: boolean;
  preferredWifiQuery: string;
  resolvedTargetProfile: string | null;
  savedWifiProfiles: string[];
  ethernetInterfaces: HostNetInterfaceInfoDto[];
  ethernetPhysicallyDisabled: boolean;
  wifiInterfaceName: string | null;
  connectedWifiSsid: string | null;
  wifiSignalPercent: number | null;
  connectedToTargetHotspot: boolean;
  demotedAutoWifiProfiles: string[];
  statusHeadline: string;
  statusDetail: string;
  violationReason: string | null;
}

export interface NetworkProbeSnapshotDto {
  checkedAt: string;
  reachable: boolean;
  egressIp: string | null;
  rttMs: number;
  vpnOrWireguardDetected: boolean;
  activeAdapterSummary: string;
  message: string;
}

export interface AccountProfileDto {
  id: string;
  profileUuid: string;
  slotInCohort: number;
  displayName: string;
  googleEmailHint: string;
  recoveryPhoneHint: string;
  channelHandle: string;
  groupId: NetworkGroupId;
  colorHex: string;
  phase: LifecyclePhase;
  warmupDay: number;
  notes: string;
  dataDir: string;
  stagingDir: string;
  windowWidth: number;
  windowHeight: number;
  exportPresetLabel: string;
  videoCrf: number;
  videoGop: number;
  videoFps: number;
  audioBitrateKbps: number;
  lastEgressIp: string | null;
  lastEgressIpv6Prefix: string | null;
  lastOpenedAt: string | null;
  lastPostedAt: string | null;
  createdAt: string;
  analyticsToken?: string;
  analytics?: ChannelAnalyticsSnapshotDto | null;
}

export interface DualStackProbeSnapshotDto {
  checkedAt: string;
  reachable: boolean;
  ipv4: string | null;
  ipv6Full: string | null;
  ipv6Prefix64: string | null;
  rttMs: number;
  usbTetheringDetected: boolean;
  simultaneousLanWifiDetected: boolean;
  adapterSummary: string;
  adbDeviceReady: boolean;
}

export interface CycleQueueItemDto {
  profileId: string;
  displayName: string;
  groupId: NetworkGroupId;
  colorHex: string;
  position: number;
  status: "completed" | "current" | "queued" | "skipped";
  assignedIpv4: string | null;
  assignedIpv6Prefix64: string | null;
  completedAt: string | null;
}

export interface CycleStatusDto {
  stage: CycleStage;
  granularity: RotationGranularity;
  autoOpenStaging: boolean;
  advanceWarmupOnComplete: boolean;
  queue: CycleQueueItemDto[];
  currentIndex: number;
  completedCount: number;
  totalCount: number;
  currentProfileId: string | null;
  previousIpv4: string | null;
  previousIpv6Prefix64: string | null;
  approvedIpv4: string | null;
  approvedIpv6Prefix64: string | null;
  usedIpv4s: string[];
  usedIpv6Prefixes: string[];
  blockedHomeIps: string[];
  offlineDetectedDuringRotation: boolean;
  offlineSecondsObserved: number;
  recommendedHoldSeconds: number;
  dnsFlushed: boolean;
  adbAvailable: boolean;
  lastProbe: DualStackProbeSnapshotDto | null;
  statusHeadline: string;
  statusDetail: string;
  rejectionReason: string | null;
  ethernetDisabled?: boolean;
  connectedWifiSsid?: string | null;
  targetWifiProfile?: string | null;
  hotspotIsolated?: boolean;
}

export interface ActiveSessionDto {
  profileId: string;
  groupId: NetworkGroupId;
  pid: number;
  openedAt: string;
  egressIp: string;
}

export interface GroupProxyConfigDto {
  groupId: NetworkGroupId;
  label: string;
  mode: "system" | "http" | "socks5";
  hostPort: string;
  username: string;
  password: string;
}

export interface UpdateGroupProxyDto {
  label?: string;
  mode: "system" | "http" | "socks5";
  hostPort: string;
  username?: string;
  password?: string;
}

export interface FullLauncherStateDto {
  settings: LauncherSettingsDto;
  network: NetworkProbeSnapshotDto;
  profiles: AccountProfileDto[];
  activeSessions: ActiveSessionDto[];
  groupLastIp: Record<string, string>;
  groupProxies: Record<string, GroupProxyConfigDto>;
  cycle: CycleStatusDto;
  net4g: Net4GSwitchStatusDto;
}

export interface CreateAccountProfileDto {
  displayName: string;
  googleEmailHint: string;
  recoveryPhoneHint: string;
  channelHandle: string;
  groupId: NetworkGroupId;
  colorHex?: string;
  notes?: string;
}

export interface UpdateAccountProfileDto {
  displayName?: string;
  googleEmailHint?: string;
  recoveryPhoneHint?: string;
  channelHandle?: string;
  colorHex?: string;
  phase?: LifecyclePhase;
  warmupDay?: number;
  notes?: string;
}

export interface CleanVideoResultDto {
  profileId: string;
  outputFilename: string;
  outputPath: string;
  presetUsed: string;
}

export const PROFILE_COLOR_SWATCHES: ReadonlyArray<{ hex: string; label: string }> = [
  { hex: "#2563eb", label: "Azul" },
  { hex: "#16a34a", label: "Verde" },
  { hex: "#d97706", label: "Laranja" },
  { hex: "#dc2626", label: "Vermelho" },
  { hex: "#7c3aed", label: "Roxo" },
  { hex: "#0891b2", label: "Ciano" },
  { hex: "#db2777", label: "Rosa" },
  { hex: "#4f46e5", label: "Índigo" },
];

export function formatGroupLabel(groupId: string): string {
  switch (groupId) {
    case "net-a":
      return "Grupo 1 — Rede Local";
    case "net-b":
      return "Grupo 2 — Túnel / VPN B";
    case "net-c":
      return "Grupo 3 — Túnel / VPN C";
    default:
      return groupId;
  }
}

function resolveLauncherBaseUrl(): string {
  if (
    typeof window !== "undefined" &&
    (window.location.hostname === "127.0.0.1" ||
      window.location.hostname === "localhost") &&
    window.location.port !== "1420"
  ) {
    return "";
  }
  return "http://127.0.0.1:4580";
}

async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const url = `${resolveLauncherBaseUrl()}${path}`;
  const headers: Record<string, string> = {};
  if (init?.body) {
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(url, {
    ...init,
    headers: {
      ...headers,
      ...(init?.headers as Record<string, string> | undefined),
    },
    cache: "no-store",
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const data = (await res.json().catch(() => null)) as { error?: string } | null;
  if (!res.ok) {
    throw new Error(data?.error ?? `Erro HTTP ${res.status}`);
  }
  return data as T;
}

export function getLauncherState(): Promise<FullLauncherStateDto> {
  return apiRequest<FullLauncherStateDto>("/api/state");
}

export function triggerNetworkCheck(): Promise<NetworkProbeSnapshotDto> {
  return apiRequest<NetworkProbeSnapshotDto>("/api/network/check", {
    method: "POST",
  });
}

export function saveGroupProxy(
  groupId: NetworkGroupId,
  payload: UpdateGroupProxyDto
): Promise<GroupProxyConfigDto> {
  return apiRequest<GroupProxyConfigDto>(
    `/api/groups/${encodeURIComponent(groupId)}/proxy`,
    {
      method: "PUT",
      body: JSON.stringify(payload),
    }
  );
}

export function probeGroupNetwork(
  groupId: NetworkGroupId
): Promise<NetworkProbeSnapshotDto> {
  return apiRequest<NetworkProbeSnapshotDto>(
    `/api/groups/${encodeURIComponent(groupId)}/probe`,
    {
      method: "POST",
    }
  );
}

export function saveLauncherSettings(payload: {
  browserExecutable?: string;
  ffmpegExecutable?: string;
  blockCrossGroupSameIp?: boolean;
  adbExecutable?: string;
  airplaneHoldSeconds?: number;
  blockedHomeIps?: string[];
  preferred4gWifiProfile?: string;
  autoSwitchNetworkOn4g?: boolean;
  restoreEthernetOnStop4g?: boolean;
  autoOpenStudioOnProfileOpen?: boolean;
}): Promise<LauncherSettingsDto> {
  return apiRequest<LauncherSettingsDto>("/api/settings", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export function getNet4GStatus(): Promise<Net4GSwitchStatusDto> {
  return apiRequest<Net4GSwitchStatusDto>("/api/net4g/status");
}

export function enableNet4GMode(
  preferredWifiProfile?: string
): Promise<Net4GSwitchStatusDto> {
  return apiRequest<Net4GSwitchStatusDto>("/api/net4g/enable", {
    method: "POST",
    body: JSON.stringify(
      preferredWifiProfile ? { preferredWifiProfile } : {}
    ),
  });
}

export function disableNet4GMode(): Promise<Net4GSwitchStatusDto> {
  return apiRequest<Net4GSwitchStatusDto>("/api/net4g/disable", {
    method: "POST",
  });
}

export function blockCurrentHomeIp(
  ip?: string
): Promise<{ blockedIp: string; blockedHomeIps: string[] }> {
  return apiRequest<{ blockedIp: string; blockedHomeIps: string[] }>(
    "/api/cycle/block-current-home-ip",
    {
      method: "POST",
      body: JSON.stringify(ip ? { ip } : {}),
    }
  );
}

export function unblockHomeIp(
  ip: string
): Promise<{ blockedHomeIps: string[] }> {
  return apiRequest<{ blockedHomeIps: string[] }>(
    "/api/cycle/unblock-home-ip",
    {
      method: "POST",
      body: JSON.stringify({ ip }),
    }
  );
}

export function start4GCycle(payload: {
  profileIds?: string[];
  granularity?: RotationGranularity;
  autoOpenStaging?: boolean;
  advanceWarmupOnComplete?: boolean;
}): Promise<CycleStatusDto> {
  return apiRequest<CycleStatusDto>("/api/cycle/start", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function stop4GCycle(): Promise<CycleStatusDto> {
  return apiRequest<CycleStatusDto>("/api/cycle/stop", {
    method: "POST",
  });
}

export function probe4GCycle(): Promise<CycleStatusDto> {
  return apiRequest<CycleStatusDto>("/api/cycle/probe", {
    method: "POST",
  });
}

export function rotate4GViaAdb(): Promise<CycleStatusDto> {
  return apiRequest<CycleStatusDto>("/api/cycle/rotate-adb", {
    method: "POST",
  });
}

export function openCurrentCycleProfile(): Promise<{
  session: ActiveSessionDto;
  cycle: CycleStatusDto;
}> {
  return apiRequest<{ session: ActiveSessionDto; cycle: CycleStatusDto }>(
    "/api/cycle/open-current",
    {
      method: "POST",
    }
  );
}

export function completeCurrentCycleProfile(): Promise<CycleStatusDto> {
  return apiRequest<CycleStatusDto>("/api/cycle/complete-current", {
    method: "POST",
  });
}

export function skipCurrentCycleProfile(): Promise<CycleStatusDto> {
  return apiRequest<CycleStatusDto>("/api/cycle/skip-current", {
    method: "POST",
  });
}

export function createAccountProfile(
  payload: CreateAccountProfileDto
): Promise<AccountProfileDto> {
  return apiRequest<AccountProfileDto>("/api/profiles", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function updateAccountProfile(
  profileId: string,
  payload: UpdateAccountProfileDto
): Promise<AccountProfileDto> {
  return apiRequest<AccountProfileDto>(
    `/api/profiles/${encodeURIComponent(profileId)}`,
    {
      method: "PUT",
      body: JSON.stringify(payload),
    }
  );
}

export function deleteAccountProfile(profileId: string): Promise<void> {
  return apiRequest<void>(`/api/profiles/${encodeURIComponent(profileId)}`, {
    method: "DELETE",
  });
}

export function openAccountBrowser(
  profileId: string,
  forceSameIp = false
): Promise<ActiveSessionDto> {
  return apiRequest<ActiveSessionDto>(
    `/api/profiles/${encodeURIComponent(profileId)}/open`,
    {
      method: "POST",
      body: JSON.stringify({ forceSameIp }),
    }
  );
}

export function closeAccountBrowser(profileId: string): Promise<void> {
  return apiRequest<void>(
    `/api/profiles/${encodeURIComponent(profileId)}/close`,
    {
      method: "POST",
    }
  );
}

export function advanceAccountWarmupDay(
  profileId: string
): Promise<AccountProfileDto> {
  return apiRequest<AccountProfileDto>(
    `/api/profiles/${encodeURIComponent(profileId)}/advance-day`,
    {
      method: "POST",
    }
  );
}

export function openAccountStagingFolder(
  profileId: string
): Promise<{ stagingPath: string }> {
  return apiRequest<{ stagingPath: string }>(
    `/api/profiles/${encodeURIComponent(profileId)}/open-staging`,
    {
      method: "POST",
    }
  );
}

export function cleanVideoForAccount(
  profileId: string,
  sourceVideoPath: string
): Promise<CleanVideoResultDto> {
  return apiRequest<CleanVideoResultDto>(
    `/api/profiles/${encodeURIComponent(profileId)}/sanitize-video`,
    {
      method: "POST",
      body: JSON.stringify({ sourceVideoPath }),
    }
  );
}

export function saveSupabaseSettings(
  payload: SupabaseConfigDto
): Promise<LauncherSettingsDto> {
  return apiRequest<LauncherSettingsDto>("/api/settings/supabase", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export function getSupabaseSqlSchema(): Promise<{ sql: string }> {
  return apiRequest<{ sql: string }>("/api/analytics/supabase-sql");
}

export function ingestProfileAnalytics(
  profileId: string,
  payload: Partial<ChannelAnalyticsSnapshotDto>
): Promise<AccountProfileDto> {
  return apiRequest<AccountProfileDto>(
    `/api/profiles/${encodeURIComponent(profileId)}/analytics`,
    {
      method: "POST",
      body: JSON.stringify(payload),
    }
  );
}

export function collectPublicProfileAnalytics(
  profileId: string
): Promise<AccountProfileDto> {
  return apiRequest<AccountProfileDto>(
    `/api/profiles/${encodeURIComponent(profileId)}/analytics/collect-public`,
    {
      method: "POST",
    }
  );
}

export function collectAllPublicAnalytics(): Promise<AccountProfileDto[]> {
  return apiRequest<AccountProfileDto[]>("/api/analytics/collect-all-public", {
    method: "POST",
  });
}

export function syncProfileToSupabase(
  profileId: string
): Promise<SupabaseSyncResultDto> {
  return apiRequest<SupabaseSyncResultDto>(
    `/api/profiles/${encodeURIComponent(profileId)}/analytics/sync-supabase`,
    {
      method: "POST",
    }
  );
}

export function syncAllProfilesToSupabase(): Promise<SupabaseSyncResultDto[]> {
  return apiRequest<SupabaseSyncResultDto[]>(
    "/api/analytics/sync-supabase-all",
    {
      method: "POST",
    }
  );
}

export function openProfileExtensionFolder(
  profileId: string
): Promise<{ extensionPath: string }> {
  return apiRequest<{ extensionPath: string }>(
    `/api/profiles/${encodeURIComponent(profileId)}/open-extension-dir`,
    {
      method: "POST",
    }
  );
}
