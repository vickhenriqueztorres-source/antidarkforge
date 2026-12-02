import React, { useCallback, useEffect, useRef, useState } from "react";
import "../styles/cyberTheme.css";
import {
  AccountProfileDto,
  ActiveSessionDto,
  advanceAccountWarmupDay,
  blockCurrentHomeIp,
  BuildParityGateDto,
  ChannelAnalyticsSnapshotDto,
  cleanVideoForAccount,
  CleanVideoResultDto,
  closeAccountBrowser,
  collectAllPublicAnalytics,
  collectPublicProfileAnalytics,
  completeCurrentCycleProfile,
  createAccountProfile,
  deleteAccountProfile,
  DesktopProfileDto,
  disableNet4GMode,
  enableNet4GMode,
  FullLauncherStateDto,
  getLauncherState,
  ingestProfileAnalytics,
  LifecyclePhase,
  NetworkGroupId,
  NetworkHealthDto,
  openAccountBrowser,
  openAccountStagingFolder,
  openCurrentCycleProfile,
  openProfileExtensionFolder,
  probe4GCycle,
  probeGroupNetwork,
  PROFILE_COLOR_SWATCHES,
  rotate4GViaAdb,
  RotationGranularity,
  saveGroupProxy,
  saveLauncherSettings,
  saveSupabaseSettings,
  skipCurrentCycleProfile,
  start4GCycle,
  stop4GCycle,
  SupabaseConfigDto,
  syncAllProfilesToSupabase,
  syncProfileToSupabase,
  triggerNetworkCheck,
  unblockHomeIp,
  updateAccountProfile,
  UpdateAccountProfileDto,
} from "../lib/api";
import { AccountLauncherCard } from "../components/AccountLauncherCard";
import { AnalyticsSupabaseDrawer } from "../components/AnalyticsSupabaseDrawer";
import { AntidetectLogo } from "../components/AntidetectLogo";
import { Cycle4GDrawer } from "../components/Cycle4GDrawer";
import { IsometricSlotMap } from "../components/IsometricSlotMap";
import { ProfileCard } from "../components/ProfileCard";
import { TelemetryBottomRow } from "../components/TelemetryBottomRow";
import { TopologyCanvas } from "../components/TopologyCanvas";

export type NavRailView = "topology" | "cards" | "diagnostico";
type ZoneFilter = "all" | NetworkGroupId;

const TIMELINE_TICKS = [
  "08:00",
  "09:30",
  "11:00",
  "12:30",
  "14:00",
  "15:30",
  "17:00",
  "18:30",
  "20:00",
  "21:30",
  "23:00",
];

const DEFAULT_PARITY_GATE: BuildParityGateDto = {
  buildId: "build-stable-n-130",
  parityStatus: "green",
  identityPath: "fork_a",
  gateState: "open",
  realProfilesAllowed: true,
  syntheticProfilesAllowed: true,
  xClientDataStatus: "variations_native",
  diffs: [],
};

const DIAGNOSTIC_PROFILES: DesktopProfileDto[] = [
  {
    id: "prof-real-novo-01",
    name: "Canal Real 01 (Fase Novo)",
    cohortKey: "coh-a",
    hostId: "host-01",
    channelId: "UC_REAL_CHANNEL_0001",
    isSynthetic: false,
    automationEnabled: false,
    status: "ready",
    phase: "novo",
    allowlistMode: "enforce",
    persona: {
      timezone: "America/Sao_Paulo",
      activityWindow: "09:00 - 13:00",
      filenamePattern: "render_{date}_{seq}.mp4",
      exportProfileLabel: "H.264 CRF 18 1080p30 AAC 192k",
    },
    stagingAssets: [
      {
        id: "asset-01",
        sanitizedFilename: "render_20261106_01.mp4",
        stagingPath: "D:/staging/prof-real-novo-01/render_20261106_01.mp4",
        sanitizedVerified: true,
      },
    ],
    operatorChecklistConfirmedBy: "operator-01",
  },
];

const DIAGNOSTIC_HEALTH: NetworkHealthDto = {
  mode: "proxied",
  transport: "wireguard",
  groupId: "net-a",
  interfaceName: "wg-net-a",
  interfaceLinkUp: true,
  probeResponded: true,
  egressIp: "177.54.144.10",
  activeConnections: 18,
  tcpIpOsClass: "Windows",
  osMismatchAlert: false,
  rttMs: 26,
  proxyScore: 95,
  bypassAlertActive: false,
  bypassAlertPollIntervalMs: 2500,
};

function SemiArcRow({
  label,
  value,
  subValue,
  actionLabel,
  onAction,
}: {
  label: string;
  value: string;
  subValue?: string;
  actionLabel?: string;
  onAction?: () => void;
}): React.JSX.Element {
  return (
    <div
      style={{
        background: "#182028",
        border: "1px solid rgba(255,255,255,0.06)",
        borderRadius: "9px",
        padding: "8px 10px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: "8px",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: "10px", minWidth: 0 }}>
        {/* Arco luminoso lateral igual ao 'Data Overview' da imagem */}
        <svg width="28" height="28" viewBox="0 0 28 28" style={{ flexShrink: 0 }}>
          <path
            d="M 6 22 A 10 10 0 1 1 22 22"
            fill="none"
            stroke="rgba(255,255,255,0.12)"
            strokeWidth="2.5"
            strokeLinecap="round"
          />
          <path
            d="M 6 22 A 10 10 0 1 1 19 6"
            fill="none"
            stroke="#e2e8f0"
            strokeWidth="2.5"
            strokeLinecap="round"
          />
        </svg>
        <div style={{ minWidth: 0 }}>
          <div style={{ fontSize: "10px", color: "#94a3b8" }}>{label}</div>
          <div
            style={{
              fontSize: "13px",
              fontWeight: 800,
              color: "#f8fafc",
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
            }}
          >
            {value}{" "}
            {subValue && (
              <span style={{ fontSize: "11px", fontWeight: 500, color: "#64748b" }}>
                {subValue}
              </span>
            )}
          </div>
        </div>
      </div>

      {actionLabel && onAction && (
        <button
          type="button"
          onClick={onAction}
          style={{
            padding: "4px 8px",
            borderRadius: "6px",
            border: "1px solid rgba(255,255,255,0.14)",
            background: "rgba(255,255,255,0.06)",
            color: "#cbd5e1",
            fontSize: "10px",
            fontWeight: 700,
            cursor: "pointer",
            flexShrink: 0,
          }}
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function DesktopRoutesView(): React.JSX.Element {
  const [navView, setNavView] = useState<NavRailView>("topology");
  const [zoneFilter, setZoneFilter] = useState<ZoneFilter>("all");
  const [selectedProfileId, setSelectedProfileId] = useState<string | null>(
    null
  );

  const [launcherState, setLauncherState] =
    useState<FullLauncherStateDto | null>(null);
  const [backendOffline, setBackendOffline] = useState<boolean>(false);
  const [busy, setBusy] = useState<boolean>(false);
  const [toast, setToast] = useState<{
    kind: "info" | "success" | "error";
    text: string;
    allowForceProfileId?: string;
  } | null>(null);

  // Modal: + Novo Perfil
  const [showCreateModal, setShowCreateModal] = useState<boolean>(false);
  const [newName, setNewName] = useState<string>("");
  const [newEmail, setNewEmail] = useState<string>("");
  const [newPhone, setNewPhone] = useState<string>("");
  const [newChannel, setNewChannel] = useState<string>("");
  const [newGroup, setNewGroup] = useState<NetworkGroupId>("net-a");
  const [newColor, setNewColor] = useState<string>(
    PROFILE_COLOR_SWATCHES[0].hex
  );
  const [newNotes, setNewNotes] = useState<string>("");

  // Modal: Editar Perfil Selecionado
  const [showEditModal, setShowEditModal] = useState<boolean>(false);
  const [editName, setEditName] = useState<string>("");
  const [editEmail, setEditEmail] = useState<string>("");
  const [editPhone, setEditPhone] = useState<string>("");
  const [editChannel, setEditChannel] = useState<string>("");
  const [editColor, setEditColor] = useState<string>("#2563eb");
  const [editPhase, setEditPhase] = useState<LifecyclePhase>("novo");
  const [editNotes, setEditNotes] = useState<string>("");

  // Modal: Proxy Brasileira por Linha (Line 1 / Line 2 / Line 3)
  const [showProxyModal, setShowProxyModal] = useState<boolean>(false);
  const [proxyGroupTarget, setProxyGroupTarget] =
    useState<NetworkGroupId>("net-b");
  const [proxyMode, setProxyMode] = useState<"system" | "http" | "socks5">(
    "http"
  );
  const [proxyHostPort, setProxyHostPort] = useState<string>("");
  const [proxyUsername, setProxyUsername] = useState<string>("");
  const [proxyPassword, setProxyPassword] = useState<string>("");
  const [proxyProbeMsg, setProxyProbeMsg] = useState<string>("");

  // Modal: Limpar Vídeo FFmpeg
  const [showVideoModal, setShowVideoModal] = useState<boolean>(false);
  const [videoSourceInput, setVideoSourceInput] = useState<string>("");
  const [videoResult, setVideoResult] = useState<CleanVideoResultDto | null>(
    null
  );

  // Painel Orquestrador Ciclo 4G + Modo Avião
  const [showCycleDrawer, setShowCycleDrawer] = useState<boolean>(false);

  // Painel Analytics dos Canais & Último Vídeo -> Supabase
  const [showAnalyticsDrawer, setShowAnalyticsDrawer] =
    useState<boolean>(false);

  // Modal: Configurações Globais
  const [showSettingsModal, setShowSettingsModal] = useState<boolean>(false);
  const [browserExecInput, setBrowserExecInput] = useState<string>("");
  const [ffmpegExecInput, setFfmpegExecInput] = useState<string>("");
  const [blockSameIpInput, setBlockSameIpInput] = useState<boolean>(true);
  const [adbExecInput, setAdbExecInput] = useState<string>("adb");
  const [airplaneHoldInput, setAirplaneHoldInput] = useState<number>(15);
  const [preferred4gWifiInput, setPreferred4gWifiInput] =
    useState<string>("s24 plus");
  const [autoSwitch4gInput, setAutoSwitch4gInput] = useState<boolean>(true);
  const [restoreEthStop4gInput, setRestoreEthStop4gInput] =
    useState<boolean>(true);
  const [autoOpenStudioInput, setAutoOpenStudioInput] = useState<boolean>(true);
  const [recoveryAutoOpened, setRecoveryAutoOpened] = useState<boolean>(false);
  const probeInFlightRef = useRef<boolean>(false);

  const loadState = useCallback(async () => {
    try {
      const st = await getLauncherState();
      setLauncherState(st);
      setBackendOffline(false);
      setSelectedProfileId((prev) => {
        if (prev && st.profiles.some((p) => p.id === prev)) {
          return prev;
        }
        return st.profiles[0]?.id ?? null;
      });
    } catch {
      setBackendOffline(true);
    }
  }, []);

  useEffect(() => {
    void loadState();
    const timer = window.setInterval(() => {
      void loadState();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [loadState]);

  useEffect(() => {
    if (launcherState?.net4g.recoveryPending && !recoveryAutoOpened) {
      setShowCycleDrawer(true);
      setRecoveryAutoOpened(true);
    }
  }, [launcherState?.net4g.recoveryPending, recoveryAutoOpened]);

  const profiles: AccountProfileDto[] = launcherState?.profiles ?? [];
  const activeSessions: ActiveSessionDto[] =
    launcherState?.activeSessions ?? [];
  const sessionMap = new Map<string, ActiveSessionDto>(
    activeSessions.map((s) => [s.profileId, s])
  );
  const selectedProfile =
    profiles.find((p) => p.id === selectedProfileId) ?? profiles[0] ?? null;
  const selectedSession = selectedProfile
    ? sessionMap.get(selectedProfile.id)
    : undefined;

  const openProxyModalForGroup = (groupId: NetworkGroupId) => {
    setProxyGroupTarget(groupId);
    const cfg = launcherState?.groupProxies?.[groupId];
    setProxyMode(cfg?.mode ?? (groupId === "net-a" ? "system" : "http"));
    setProxyHostPort(cfg?.hostPort ?? "");
    setProxyUsername(cfg?.username ?? "");
    setProxyPassword(cfg?.password ?? "");
    setProxyProbeMsg("");
    setShowProxyModal(true);
  };

  const openEditModalForSelected = () => {
    if (!selectedProfile) return;
    setEditName(selectedProfile.displayName);
    setEditEmail(selectedProfile.googleEmailHint);
    setEditPhone(selectedProfile.recoveryPhoneHint);
    setEditChannel(selectedProfile.channelHandle);
    setEditColor(selectedProfile.colorHex);
    setEditPhase(selectedProfile.phase);
    setEditNotes(selectedProfile.notes);
    setShowEditModal(true);
  };

  const handleOpenCreateInLine = (groupId: NetworkGroupId) => {
    const inLineCount = profiles.filter((p) => p.groupId === groupId).length;
    const defaultColors = ["#2563eb", "#52f21d", "#eab308", "#ea580c", "#06b6d4"];
    setNewGroup(groupId);
    setNewColor(defaultColors[inLineCount % defaultColors.length]);
    setShowCreateModal(true);
  };

  const handleCreateAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const created = await createAccountProfile({
        displayName: newName,
        googleEmailHint: newEmail,
        recoveryPhoneHint: newPhone,
        channelHandle: newChannel,
        groupId: newGroup,
        colorHex: newColor,
        notes: newNotes,
      });
      await loadState();
      setSelectedProfileId(created.id);
      setShowCreateModal(false);
      setNewName("");
      setNewEmail("");
      setNewPhone("");
      setNewChannel("");
      setNewNotes("");
      setToast({
        kind: "success",
        text: `Caixinha "${created.displayName}" criada com pasta isolada exclusiva! Clique em ▶ para abrir.`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleOpenProfile = async (profileId: string, forceSameIp = false) => {
    // Se este perfil for exatamente o perfil da vez no Ciclo 4G pronto para abrir, usa o fluxo do Ciclo 4G!
    const cyc = launcherState?.cycle;
    if (
      cyc &&
      cyc.stage === "ready_to_open" &&
      cyc.currentProfileId === profileId
    ) {
      await handleCycleOpenCurrent();
      return;
    }

    setBusy(true);
    setToast(null);
    try {
      const sess = await openAccountBrowser(profileId, forceSameIp);
      await loadState();
      setToast({
        kind: "success",
        text: `Navegador isolado aberto (PID ${sess.pid}) • IP ${sess.egressIp}`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setToast({
        kind: "error",
        text: msg,
        allowForceProfileId: msg.includes("ALERTA DE MESMO IP")
          ? profileId
          : undefined,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCloseProfile = async (profileId: string) => {
    setBusy(true);
    try {
      await closeAccountBrowser(profileId);
      await loadState();
      setToast({
        kind: "info",
        text: "Sessão encerrada com segurança e cookies salvos.",
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleAdvanceDay = async (profileId: string) => {
    setBusy(true);
    try {
      const updated = await advanceAccountWarmupDay(profileId);
      await loadState();
      setToast({
        kind: "success",
        text: `${updated.displayName}: avançado para Dia ${updated.warmupDay} (${updated.phase.toUpperCase()})`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRefreshIp = async () => {
    setBusy(true);
    try {
      const snap = await triggerNetworkCheck();
      await loadState();
      setToast({
        kind: snap.reachable ? "success" : "error",
        text: snap.message,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveProxy = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setProxyProbeMsg("");
    try {
      await saveGroupProxy(proxyGroupTarget, {
        mode: proxyMode,
        hostPort: proxyHostPort,
        username: proxyUsername,
        password: proxyPassword,
      });
      const probe = await probeGroupNetwork(proxyGroupTarget);
      await loadState();
      setProxyProbeMsg(probe.message);
      if (probe.reachable) {
        setToast({
          kind: "success",
          text: `Linha configurada! ${probe.message}`,
        });
      }
    } catch (err) {
      setProxyProbeMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveEditModal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProfile) return;
    setBusy(true);
    try {
      await updateAccountProfile(selectedProfile.id, {
        displayName: editName,
        googleEmailHint: editEmail,
        recoveryPhoneHint: editPhone,
        channelHandle: editChannel,
        colorHex: editColor,
        phase: editPhase,
        notes: editNotes,
      });
      await loadState();
      setShowEditModal(false);
      setToast({ kind: "success", text: "Perfil atualizado." });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteSelected = async () => {
    if (!selectedProfile) return;
    setBusy(true);
    try {
      await deleteAccountProfile(selectedProfile.id);
      await loadState();
      setShowEditModal(false);
      setToast({ kind: "info", text: "Perfil removido do painel." });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRunVideoCleanModal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProfile || !videoSourceInput.trim()) return;
    setBusy(true);
    setVideoResult(null);
    try {
      const res = await cleanVideoForAccount(
        selectedProfile.id,
        videoSourceInput
      );
      setVideoResult(res);
      setVideoSourceInput("");
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await saveLauncherSettings({
        browserExecutable: browserExecInput,
        ffmpegExecutable: ffmpegExecInput,
        blockCrossGroupSameIp: blockSameIpInput,
        adbExecutable: adbExecInput,
        airplaneHoldSeconds: airplaneHoldInput,
        preferred4gWifiProfile: preferred4gWifiInput,
        autoSwitchNetworkOn4g: autoSwitch4gInput,
        restoreEthernetOnStop4g: restoreEthStop4gInput,
        autoOpenStudioOnProfileOpen: autoOpenStudioInput,
      });
      await loadState();
      setShowSettingsModal(false);
      setToast({ kind: "success", text: "Configurações globais salvas." });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  // =========================================================================
  // Comutação Física Automática 4G (Cabo Ethernet OFF -> Wi-Fi S24+)
  // =========================================================================
  const handleEnableNet4G = async (preferredProfile?: string) => {
    setBusy(true);
    setToast(null);
    try {
      const snap = await enableNet4GMode(preferredProfile);
      await loadState();
      setShowCycleDrawer(true);
      setToast({
        kind: snap.connectedToTargetHotspot ? "success" : "info",
        text: `${snap.statusHeadline} — ${snap.statusDetail}`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleDisableNet4G = async () => {
    setBusy(true);
    setToast(null);
    try {
      const snap = await disableNet4GMode();
      await loadState();
      setToast({
        kind: "info",
        text: `${snap.statusHeadline} — ${snap.statusDetail}`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleUpdateNet4GPrefs = async (prefs: {
    preferred4gWifiProfile?: string;
    autoSwitchNetworkOn4g?: boolean;
    restoreEthernetOnStop4g?: boolean;
  }) => {
    setBusy(true);
    try {
      await saveLauncherSettings(prefs);
      await loadState();
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleQuickToggleNet4G = () => {
    const n4g = launcherState?.net4g;
    if (n4g?.active || n4g?.recoveryPending) {
      void handleDisableNet4G();
    } else {
      void handleEnableNet4G();
    }
  };

  // =========================================================================
  // Ações do Modo Ciclo 4G + Rotação Modo Avião
  // =========================================================================
  const handleCycleStart = async (opts: {
    profileIds: string[];
    granularity: RotationGranularity;
    autoOpenStaging: boolean;
    advanceWarmupOnComplete: boolean;
  }) => {
    setBusy(true);
    setToast(null);
    try {
      const cyc = await start4GCycle(opts);
      await loadState();
      if (cyc.currentProfileId) {
        setSelectedProfileId(cyc.currentProfileId);
      }
      setShowCycleDrawer(true);
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCycleStop = async () => {
    setBusy(true);
    try {
      await stop4GCycle();
      await loadState();
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCycleProbeSilent = useCallback(async () => {
    if (probeInFlightRef.current) {
      return;
    }
    probeInFlightRef.current = true;
    try {
      await probe4GCycle();
      await loadState();
    } catch {
      // Silencioso durante polling automático de Modo Avião
    } finally {
      probeInFlightRef.current = false;
    }
  }, [loadState]);

  const handleCycleProbeManual = async () => {
    setBusy(true);
    try {
      const cyc = await probe4GCycle();
      await loadState();
      setToast({
        kind: cyc.stage === "ready_to_open" ? "success" : "info",
        text: cyc.rejectionReason ?? cyc.statusHeadline,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCycleRotateAdb = async () => {
    setBusy(true);
    setToast({
      kind: "info",
      text: "Alternando Modo Avião via USB (ADB)... aguarde a reconexão da torre 4G.",
    });
    try {
      const cyc = await rotate4GViaAdb();
      await loadState();
      setToast({
        kind: cyc.stage === "ready_to_open" ? "success" : "error",
        text: cyc.rejectionReason ?? cyc.statusHeadline,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCycleOpenCurrent = async () => {
    setBusy(true);
    setToast(null);
    try {
      const res = await openCurrentCycleProfile();
      await loadState();
      setSelectedProfileId(res.session.profileId);
      setToast({
        kind: "success",
        text: `Perfil aberto no 4G (PID ${res.session.pid}) • IP exclusivo ${res.session.egressIp}`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCycleCompleteCurrent = async () => {
    setBusy(true);
    try {
      const cyc = await completeCurrentCycleProfile();
      await loadState();
      if (cyc.currentProfileId) {
        setSelectedProfileId(cyc.currentProfileId);
      }
      setToast({
        kind: "info",
        text:
          cyc.stage === "completed"
            ? "✅ Ciclo 4G concluído com sucesso!"
            : "Navegador fechado 100%. Agora ative o Modo Avião por 15s no celular!",
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCycleSkipCurrent = async () => {
    setBusy(true);
    try {
      const cyc = await skipCurrentCycleProfile();
      await loadState();
      if (cyc.currentProfileId) {
        setSelectedProfileId(cyc.currentProfileId);
      }
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleBlockHomeIp = async (manualIp?: string) => {
    setBusy(true);
    try {
      const res = await blockCurrentHomeIp(manualIp);
      await loadState();
      setToast({
        kind: "success",
        text: `IP residencial ${res.blockedIp} adicionado à trava anti-vazamento do Ciclo 4G!`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleUnblockHomeIp = async (ip: string) => {
    setBusy(true);
    try {
      await unblockHomeIp(ip);
      await loadState();
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  // =========================================================================
  // Central de Analytics dos Canais & Último Vídeo -> Supabase
  // =========================================================================
  const handleSaveSupabaseConfig = async (cfg: SupabaseConfigDto) => {
    setBusy(true);
    try {
      await saveSupabaseSettings(cfg);
      await loadState();
      setToast({
        kind: "success",
        text: "Conexão com o banco Supabase salva com segurança!",
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCollectPublicForProfile = async (profileId: string) => {
    setBusy(true);
    try {
      const updated = await collectPublicProfileAnalytics(profileId);
      await loadState();
      const lv = updated.analytics?.latestVideo;
      setToast({
        kind: "success",
        text: lv
          ? `Coletado ${updated.displayName}: Último vídeo "${lv.title}" (${lv.views ?? 0} views)`
          : `Métricas públicas de ${updated.displayName} atualizadas.`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCollectPublicAll = async () => {
    setBusy(true);
    try {
      const list = await collectAllPublicAnalytics();
      await loadState();
      setToast({
        kind: "success",
        text: `Coleta pública concluída para ${list.length} canal(is).`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSyncProfileSupabase = async (profileId: string) => {
    setBusy(true);
    try {
      const res = await syncProfileToSupabase(profileId);
      await loadState();
      setToast({
        kind: "success",
        text: `${res.profileName}: ${res.message}`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSyncAllSupabase = async () => {
    setBusy(true);
    try {
      const res = await syncAllProfilesToSupabase();
      await loadState();
      setToast({
        kind: "success",
        text: `Sincronizado(s) ${res.length} canal(is) e último(s) vídeo(s) no Supabase!`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleOpenExtensionFolder = async (
    profileId: string
  ): Promise<string> => {
    try {
      const res = await openProfileExtensionFolder(profileId);
      return res.extensionPath;
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
      return "";
    }
  };

  const handleSaveManualAnalytics = async (
    profileId: string,
    snapshot: Partial<ChannelAnalyticsSnapshotDto>
  ) => {
    setBusy(true);
    try {
      const updated = await ingestProfileAnalytics(profileId, snapshot);
      await loadState();
      setToast({
        kind: "success",
        text: `Métricas de ${updated.displayName} salvas${
          updated.analytics?.lastSupabaseSyncStatus === "ok"
            ? " e enviadas ao Supabase!"
            : " no painel local!"
        }`,
      });
    } catch (err) {
      setToast({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const net = launcherState?.network;
  const cycleState = launcherState?.cycle ?? null;
  const net4gState = launcherState?.net4g ?? null;
  const isCycleVisible =
    showCycleDrawer || (cycleState !== null && cycleState.stage !== "idle");

  return (
    <div className="cyber-shell">
      {/* BARRA LATERAL FINA DE ÍCONES (igual à esquerda da imagem) */}
      <aside className="cyber-rail" aria-label="Menu Lateral">
        <div title="Antidetect • Cyber Shield">
          <AntidetectLogo color="#52f21d" size={38} glow />
        </div>

        <nav className="cyber-rail-nav">
          <button
            type="button"
            className={`cyber-rail-btn ${navView === "topology" ? "active" : ""}`}
            title="Linhas de Perfis (Dashboard Principal)"
            onClick={() => setNavView("topology")}
          >
            ⌂
          </button>

          <button
            type="button"
            className={`cyber-rail-btn ${navView === "cards" ? "active" : ""}`}
            title="Visão em Lista Detalhada"
            onClick={() => setNavView("cards")}
          >
            ⊞
          </button>

          <button
            type="button"
            className={`cyber-rail-btn ${isCycleVisible ? "active" : ""}`}
            title="Modo Ciclo de Postagem 4G + Modo Avião"
            onClick={() => {
              setNavView("topology");
              setShowCycleDrawer((v) => !v);
            }}
          >
            📶
          </button>

          <button
            type="button"
            className={`cyber-rail-btn ${showAnalyticsDrawer ? "active" : ""}`}
            title="Analytics dos Canais & Último Vídeo (Extensão Zero-Pegada → Supabase)"
            onClick={() => {
              setNavView("topology");
              setShowAnalyticsDrawer((v) => !v);
            }}
          >
            📊
          </button>

          <button
            type="button"
            className="cyber-rail-btn"
            title="Configurar Proxy Brasileira por Linha (Line 1, 2, 3)"
            onClick={() => openProxyModalForGroup("net-b")}
          >
            🌐
          </button>

          <button
            type="button"
            className="cyber-rail-btn"
            title="Sanitizador de Vídeo (FFmpeg)"
            onClick={() => {
              if (selectedProfile) {
                setVideoResult(null);
                setShowVideoModal(true);
              } else {
                setToast({
                  kind: "info",
                  text: "Crie e selecione um perfil primeiro para limpar vídeos.",
                });
              }
            }}
          >
            🎬
          </button>

          <button
            type="button"
            className={`cyber-rail-btn ${navView === "diagnostico" ? "active" : ""}`}
            title="Diagnóstico Técnico (SP-11 / Paridade)"
            onClick={() => setNavView("diagnostico")}
          >
            🛡
          </button>
        </nav>

        <button
          type="button"
          className="cyber-rail-btn"
          title="Configurações do Navegador e FFmpeg"
          onClick={() => {
            if (launcherState) {
              setBrowserExecInput(launcherState.settings.browserExecutable);
              setFfmpegExecInput(launcherState.settings.ffmpegExecutable);
              setBlockSameIpInput(launcherState.settings.blockCrossGroupSameIp);
              setAdbExecInput(launcherState.settings.adbExecutable || "adb");
              setAirplaneHoldInput(
                launcherState.settings.airplaneHoldSeconds || 15
              );
              setPreferred4gWifiInput(
                launcherState.settings.preferred4gWifiProfile || "s24 plus"
              );
              setAutoSwitch4gInput(
                launcherState.settings.autoSwitchNetworkOn4g
              );
              setRestoreEthStop4gInput(
                launcherState.settings.restoreEthernetOnStop4g
              );
              setAutoOpenStudioInput(
                launcherState.settings.autoOpenStudioOnProfileOpen ?? true
              );
            }
            setShowSettingsModal(true);
          }}
        >
          ⚙
        </button>
      </aside>

      {/* ÁREA PRINCIPAL DO DASHBOARD */}
      <div className="cyber-main">
        {/* TOPO: Seletor de Zona + Régua de Janela de Atividade Verde Neon + Botão '+' */}
        <header className="cyber-topbar">
          <div className="cyber-zone-box">
            <span className="cyber-zone-label">Select Zone</span>
            <select
              className="cyber-zone-select"
              value={zoneFilter}
              onChange={(e) => setZoneFilter(e.target.value as ZoneFilter)}
              aria-label="Selecionar Linha"
            >
              <option value="all">Todas as Linhas (3×5)</option>
              <option value="net-a">Zone - Line 01 (Local)</option>
              <option value="net-b">Zone - Line 02 (Proxy BR)</option>
              <option value="net-c">Zone - Line 03 (Proxy 02)</option>
            </select>
          </div>

          {/* Régua de Tempo com Faixa Verde Neon Brilhante */}
          <div className="cyber-timeline" aria-label="Janela de Operação">
            <div
              className="cyber-timeline-window"
              style={{ left: "26%", width: "30%" }}
            />
            {TIMELINE_TICKS.map((t, idx) => (
              <div key={t} className="cyber-timeline-tick">
                <span
                  style={{
                    width: "5px",
                    height: "5px",
                    borderRadius: "50%",
                    background:
                      idx >= 3 && idx <= 6
                        ? "#52f21d"
                        : idx % 2 === 0
                          ? "#f97316"
                          : "#475569",
                  }}
                />
                <span>{t}</span>
              </div>
            ))}
          </div>

          <button
            type="button"
            className="cyber-add-fab"
            title="Criar Novo Perfil Isolado"
            onClick={() =>
              handleOpenCreateInLine(
                zoneFilter === "all" ? "net-a" : zoneFilter
              )
            }
          >
            ✦
          </button>
        </header>

        {/* AVISOS / ALERTAS RÁPIDOS */}
        {backendOffline && (
          <div
            role="alert"
            style={{
              background: "rgba(127, 29, 29, 0.45)",
              border: "1px solid #ef4444",
              borderRadius: "10px",
              padding: "10px 14px",
              fontSize: "12px",
              color: "#fecaca",
            }}
          >
            <strong>Motor local desconectado:</strong> Abra o arquivo{" "}
            <code>Iniciar-Painel.bat</code> na pasta do projeto para ativar o
            isolamento em <code>127.0.0.1:4580</code>.
          </div>
        )}

        {toast && (
          <div
            role="status"
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: "12px",
              padding: "10px 14px",
              borderRadius: "10px",
              fontSize: "12px",
              fontWeight: 600,
              background:
                toast.kind === "error"
                  ? "rgba(127, 29, 29, 0.55)"
                  : toast.kind === "success"
                    ? "rgba(20, 83, 45, 0.55)"
                    : "rgba(30, 58, 138, 0.45)",
              border: `1px solid ${
                toast.kind === "error"
                  ? "#ef4444"
                  : toast.kind === "success"
                    ? "#52f21d"
                    : "#3b82f6"
              }`,
              color: "#f8fafc",
            }}
          >
            <span>{toast.text}</span>
            <div style={{ display: "flex", gap: "8px", flexShrink: 0 }}>
              {toast.allowForceProfileId && (
                <button
                  type="button"
                  onClick={() =>
                    void handleOpenProfile(toast.allowForceProfileId!, true)
                  }
                  style={{
                    padding: "4px 10px",
                    borderRadius: "6px",
                    border: "none",
                    background: "#ef4444",
                    color: "#ffffff",
                    fontSize: "11px",
                    fontWeight: 800,
                    cursor: "pointer",
                  }}
                >
                  Abrir Mesmo Assim
                </button>
              )}
              <button
                type="button"
                onClick={() => setToast(null)}
                style={{
                  background: "transparent",
                  border: "none",
                  color: "#cbd5e1",
                  cursor: "pointer",
                  fontWeight: 800,
                }}
              >
                ✕
              </button>
            </div>
          </div>
        )}

        {/* PAINEL DE COMANDO DO CICLO DE POSTAGEM 4G + MODO AVIÃO */}
        {isCycleVisible && cycleState && net4gState && launcherState && (
          <Cycle4GDrawer
            profiles={profiles}
            cycle={cycleState}
            net4g={net4gState}
            settings={launcherState.settings}
            currentNetworkIp={net?.egressIp ?? null}
            hasActiveSessions={activeSessions.length > 0}
            busy={busy}
            onEnableNet4G={handleEnableNet4G}
            onDisableNet4G={handleDisableNet4G}
            onUpdateNet4GPrefs={handleUpdateNet4GPrefs}
            onStartCycle={handleCycleStart}
            onStopCycle={handleCycleStop}
            onProbeCycleSilent={handleCycleProbeSilent}
            onProbeCycleManual={handleCycleProbeManual}
            onRotateViaAdb={handleCycleRotateAdb}
            onOpenCurrent={handleCycleOpenCurrent}
            onCompleteCurrent={handleCycleCompleteCurrent}
            onSkipCurrent={handleCycleSkipCurrent}
            onBlockHomeIp={handleBlockHomeIp}
            onUnblockHomeIp={handleUnblockHomeIp}
            onClosePanel={() => setShowCycleDrawer(false)}
          />
        )}

        {/* PAINEL DE ANALYTICS DOS CANAIS, ÚLTIMO VÍDEO & SUPABASE */}
        {showAnalyticsDrawer && launcherState && (
          <AnalyticsSupabaseDrawer
            profiles={profiles}
            selectedProfileId={selectedProfile?.id ?? null}
            supabaseConfig={
              launcherState.settings.supabase ?? {
                enabled: false,
                projectUrl: "",
                apiKey: "",
                channelsTable: "youtube_channel_analytics",
                videosTable: "youtube_video_analytics",
                historyTable: "youtube_analytics_history",
              }
            }
            busy={busy}
            onSelectProfile={(id) => setSelectedProfileId(id)}
            onSaveSupabaseConfig={handleSaveSupabaseConfig}
            onCollectPublicForProfile={handleCollectPublicForProfile}
            onCollectPublicAll={handleCollectPublicAll}
            onSyncProfileSupabase={handleSyncProfileSupabase}
            onSyncAllSupabase={handleSyncAllSupabase}
            onOpenExtensionFolder={handleOpenExtensionFolder}
            onSaveManualAnalytics={handleSaveManualAnalytics}
            onClose={() => setShowAnalyticsDrawer(false)}
          />
        )}

        {/* VISÃO 1 (PRINCIPAL): DASHBOARD CYBER-TELEMETRY COM AS 3 LINHAS DE CAIXINHAS */}
        {navView === "topology" && (
          <>
            <div className="cyber-upper-grid">
              {/* Centro: As 3 Linhas onde cada caixinha é um Perfil */}
              <TopologyCanvas
                profiles={profiles}
                activeSessions={sessionMap}
                groupProxies={launcherState?.groupProxies ?? {}}
                groupLastIp={launcherState?.groupLastIp ?? {}}
                cycle={cycleState}
                net4g={net4gState}
                selectedProfileId={selectedProfile?.id ?? null}
                zoneFilter={zoneFilter}
                busy={busy}
                onSelectProfile={(id) => setSelectedProfileId(id)}
                onOpenProfile={(id) => void handleOpenProfile(id, false)}
                onCloseProfile={(id) => void handleCloseProfile(id)}
                onRequestAddInLine={handleOpenCreateInLine}
                onRequestEditLineProxy={openProxyModalForGroup}
                onToggleCycleDrawer={() => setShowCycleDrawer((v) => !v)}
                onQuickToggleNet4G={handleQuickToggleNet4G}
              />

              {/* Coluna Direita: Data Overview + Mapa 3D */}
              <div
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "14px",
                }}
              >
                <section className="cyber-panel" aria-label="Resumo do Perfil">
                  <div className="cyber-panel-header">
                    <div className="cyber-panel-title-wrap">
                      <AntidetectLogo
                        color={selectedProfile?.colorHex ?? "#52f21d"}
                        size={26}
                        glow
                      />
                      <h2 className="cyber-panel-title">
                        {selectedProfile
                          ? selectedProfile.displayName
                          : "Data Overview"}
                      </h2>
                    </div>
                    <span style={{ fontSize: "11px", color: "#64748b" }}>
                      {selectedSession ? "🟢 ONLINE" : "ⓘ"}
                    </span>
                  </div>

                  <div
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: "8px",
                    }}
                  >
                    <SemiArcRow
                      label="Conta Google (E-mail)"
                      value={
                        selectedProfile?.googleEmailHint ||
                        (selectedProfile ? "Não anotado" : "Nenhum perfil")
                      }
                      actionLabel={
                        selectedProfile?.googleEmailHint ? "Copiar" : undefined
                      }
                      onAction={() => {
                        if (selectedProfile?.googleEmailHint) {
                          void navigator.clipboard?.writeText(
                            selectedProfile.googleEmailHint
                          );
                          setToast({
                            kind: "info",
                            text: "E-mail copiado para a área de transferência.",
                          });
                        }
                      }}
                    />

                    <SemiArcRow
                      label="IP Público / Latência"
                      value={
                        selectedSession?.egressIp ??
                        selectedProfile?.lastEgressIp ??
                        net?.egressIp ??
                        "Não testado"
                      }
                      subValue={net?.rttMs ? `${net.rttMs}ms` : undefined}
                      actionLabel="Testar"
                      onAction={() => void handleRefreshIp()}
                    />

                    <SemiArcRow
                      label="Aquecimento & Fase"
                      value={
                        selectedProfile
                          ? `Dia ${selectedProfile.warmupDay} • ${selectedProfile.phase.toUpperCase()}`
                          : "—"
                      }
                      actionLabel={selectedProfile ? "+1 Dia" : undefined}
                      onAction={
                        selectedProfile
                          ? () => void handleAdvanceDay(selectedProfile.id)
                          : undefined
                      }
                    />

                    <SemiArcRow
                      label="Chip 2FA / Canal"
                      value={
                        selectedProfile
                          ? [
                              selectedProfile.recoveryPhoneHint || "Sem chip",
                              selectedProfile.channelHandle || "Sem @canal",
                            ].join(" • ")
                          : "—"
                      }
                      actionLabel={selectedProfile ? "Proxy" : undefined}
                      onAction={
                        selectedProfile
                          ? () => openProxyModalForGroup(selectedProfile.groupId)
                          : undefined
                      }
                    />

                    <SemiArcRow
                      label="Último Vídeo (Analytics)"
                      value={
                        selectedProfile?.analytics?.latestVideo
                          ? `${selectedProfile.analytics.latestVideo.views?.toLocaleString("pt-BR") ?? "—"} views • CTR ${
                              selectedProfile.analytics.latestVideo.ctrPercent != null
                                ? `${selectedProfile.analytics.latestVideo.ctrPercent}%`
                                : "—"
                            }`
                          : "Sem coleta ainda"
                      }
                      subValue={
                        selectedProfile?.analytics?.latestVideo?.avgViewDuration ||
                        undefined
                      }
                      actionLabel="Analytics"
                      onAction={() => setShowAnalyticsDrawer(true)}
                    />
                  </div>
                </section>

                <IsometricSlotMap
                  profiles={profiles}
                  activeSessions={sessionMap}
                  selectedProfileId={selectedProfile?.id ?? null}
                  onSelectProfile={(id) => setSelectedProfileId(id)}
                />
              </div>
            </div>

            {/* Linha Inferior: 3 Painéis de Telemetria & Estrutura */}
            <TelemetryBottomRow
              profiles={profiles}
              activeSessions={activeSessions}
              selectedProfile={selectedProfile}
              selectedSession={selectedSession}
              networkReachable={Boolean(net?.reachable)}
              onOpenSelected={() => {
                if (selectedProfile) {
                  void handleOpenProfile(selectedProfile.id, false);
                }
              }}
              onCloseSelected={() => {
                if (selectedProfile) {
                  void handleCloseProfile(selectedProfile.id);
                }
              }}
              onOpenCleanVideoModal={() => {
                setVideoResult(null);
                setShowVideoModal(true);
              }}
              onOpenStagingFolder={() => {
                if (selectedProfile) {
                  void openAccountStagingFolder(selectedProfile.id);
                }
              }}
              onOpenEditModal={openEditModalForSelected}
            />
          </>
        )}

        {/* VISÃO 2: LISTA DETALHADA DE CARTÕES */}
        {navView === "cards" && (
          <section style={{ display: "grid", gap: "12px" }}>
            {profiles.map((prof) => (
              <AccountLauncherCard
                key={prof.id}
                profile={prof}
                activeSession={sessionMap.get(prof.id)}
                busy={busy}
                onOpen={handleOpenProfile}
                onClose={handleCloseProfile}
                onAdvanceDay={handleAdvanceDay}
                onOpenStaging={async (id) => {
                  await openAccountStagingFolder(id);
                }}
                onCleanVideo={(id, src) => cleanVideoForAccount(id, src)}
                onSaveEdit={async (id, payload: UpdateAccountProfileDto) => {
                  await updateAccountProfile(id, payload);
                  await loadState();
                }}
                onDelete={async (id) => {
                  await deleteAccountProfile(id);
                  await loadState();
                }}
              />
            ))}
          </section>
        )}

        {/* VISÃO 3: DIAGNÓSTICO TÉCNICO */}
        {navView === "diagnostico" && (
          <section>
            {DIAGNOSTIC_PROFILES.map((prof) => (
              <ProfileCard
                key={prof.id}
                profile={prof}
                networkHealth={DIAGNOSTIC_HEALTH}
                parityGate={DEFAULT_PARITY_GATE}
                onOpenProfile={() => undefined}
                onStopProfile={() => undefined}
                onUploadStagingMedia={() => undefined}
              />
            ))}
          </section>
        )}
      </div>

      {/* ================================================================= */}
      {/* MODAL 1: CRIAR NOVA CAIXINHA DE PERFIL                            */}
      {/* ================================================================= */}
      {showCreateModal && (
        <div className="cyber-modal-backdrop" role="dialog" aria-modal="true">
          <form
            className="cyber-modal"
            onSubmit={(e) => void handleCreateAccount(e)}
            style={{ display: "grid", gap: "12px" }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
              <span className="cyber-lime-badge">+</span>
              <h2 style={{ margin: 0, fontSize: "17px" }}>
                Novo Perfil Isolado (Caixinha)
              </h2>
            </div>

            <label style={{ fontSize: "12px", fontWeight: 700, color: "#cbd5e1" }}>
              Nome do Perfil / Canal *
              <input
                className="cyber-input"
                type="text"
                required
                placeholder="Ex: Canal 01 - Curiosidades"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
              />
            </label>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: "10px",
              }}
            >
              <label style={{ fontSize: "12px", fontWeight: 700, color: "#cbd5e1" }}>
                E-mail Google (Lembrete)
                <input
                  className="cyber-input"
                  type="email"
                  placeholder="canal01@gmail.com"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                />
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700, color: "#cbd5e1" }}>
                Chip / Telefone 2FA
                <input
                  className="cyber-input"
                  type="text"
                  placeholder="Vivo final 88"
                  value={newPhone}
                  onChange={(e) => setNewPhone(e.target.value)}
                />
              </label>
            </div>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: "10px",
              }}
            >
              <label style={{ fontSize: "12px", fontWeight: 700, color: "#cbd5e1" }}>
                Linha de Isolamento (Máx 5 por Linha)
                <select
                  className="cyber-input"
                  value={newGroup}
                  onChange={(e) =>
                    setNewGroup(e.target.value as NetworkGroupId)
                  }
                >
                  <option value="net-a">Line 01 — Rede Local</option>
                  <option value="net-b">Line 02 — Proxy Brasileira 01</option>
                  <option value="net-c">Line 03 — Proxy Brasileira 02</option>
                </select>
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700, color: "#cbd5e1" }}>
                @Handle do Canal (opcional)
                <input
                  className="cyber-input"
                  type="text"
                  placeholder="@meucanal01"
                  value={newChannel}
                  onChange={(e) => setNewChannel(e.target.value)}
                />
              </label>
            </div>

            <div style={{ fontSize: "12px", fontWeight: 700, color: "#cbd5e1" }}>
              Cor do Badge da Caixinha
              <div style={{ display: "flex", gap: "8px", marginTop: "6px" }}>
                {PROFILE_COLOR_SWATCHES.map((sw) => (
                  <button
                    key={sw.hex}
                    type="button"
                    onClick={() => setNewColor(sw.hex)}
                    style={{
                      width: "26px",
                      height: "26px",
                      borderRadius: "7px",
                      background: sw.hex,
                      border:
                        newColor === sw.hex
                          ? "2.5px solid #ffffff"
                          : "1px solid rgba(255,255,255,0.2)",
                      cursor: "pointer",
                    }}
                  />
                ))}
              </div>
            </div>

            <label style={{ fontSize: "12px", fontWeight: 700, color: "#cbd5e1" }}>
              Notas Rápidas
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: Nicho documentários..."
                value={newNotes}
                onChange={(e) => setNewNotes(e.target.value)}
              />
            </label>

            <div
              style={{
                display: "flex",
                justifyContent: "flex-end",
                gap: "10px",
                marginTop: "6px",
              }}
            >
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                style={{
                  padding: "9px 16px",
                  borderRadius: "8px",
                  border: "1px solid rgba(255,255,255,0.16)",
                  background: "transparent",
                  color: "#cbd5e1",
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={busy}
                style={{
                  padding: "9px 18px",
                  borderRadius: "8px",
                  border: "none",
                  background: "#52f21d",
                  color: "#061402",
                  fontWeight: 900,
                  cursor: busy ? "wait" : "pointer",
                }}
              >
                Criar Caixinha
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ================================================================= */}
      {/* MODAL 2: CONFIGURAR PROXY BRASILEIRA POR LINHA                    */}
      {/* ================================================================= */}
      {showProxyModal && (
        <div className="cyber-modal-backdrop" role="dialog" aria-modal="true">
          <form
            className="cyber-modal"
            onSubmit={(e) => void handleSaveProxy(e)}
            style={{ display: "grid", gap: "12px" }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
              <span className="cyber-lime-badge">🌐</span>
              <h2 style={{ margin: 0, fontSize: "17px" }}>
                Rede / Proxy Brasileira por Linha (5 Perfis por Linha)
              </h2>
            </div>

            <div style={{ display: "flex", gap: "8px" }}>
              {(
                [
                  { id: "net-a", label: "Line 01 (Local)" },
                  { id: "net-b", label: "Line 02 (Proxy BR 1)" },
                  { id: "net-c", label: "Line 03 (Proxy BR 2)" },
                ] as const
              ).map((g) => (
                <button
                  key={g.id}
                  type="button"
                  onClick={() => openProxyModalForGroup(g.id)}
                  style={{
                    flex: 1,
                    padding: "8px",
                    borderRadius: "8px",
                    border:
                      proxyGroupTarget === g.id
                        ? "1px solid #52f21d"
                        : "1px solid rgba(255,255,255,0.12)",
                    background:
                      proxyGroupTarget === g.id
                        ? "rgba(82, 242, 29, 0.16)"
                        : "#0e1318",
                    color: proxyGroupTarget === g.id ? "#52f21d" : "#94a3b8",
                    fontSize: "12px",
                    fontWeight: 800,
                    cursor: "pointer",
                  }}
                >
                  {g.label}
                </button>
              ))}
            </div>

            <label style={{ fontSize: "12px", fontWeight: 700, color: "#cbd5e1" }}>
              Modo de Conexão desta Linha
              <select
                className="cyber-input"
                value={proxyMode}
                onChange={(e) =>
                  setProxyMode(e.target.value as "system" | "http" | "socks5")
                }
              >
                <option value="system">
                  Internet Local / VPN ativa no Windows
                </option>
                <option value="http">
                  Proxy Brasileira Dedicada — HTTP (IP:Porta)
                </option>
                <option value="socks5">
                  Proxy Brasileira Dedicada — SOCKS5 (IP:Porta)
                </option>
              </select>
            </label>

            {proxyMode !== "system" && (
              <>
                <label
                  style={{ fontSize: "12px", fontWeight: 700, color: "#cbd5e1" }}
                >
                  Servidor e Porta da Proxy *
                  <input
                    className="cyber-input"
                    type="text"
                    required
                    placeholder="Ex: 177.54.10.20:8080"
                    value={proxyHostPort}
                    onChange={(e) => setProxyHostPort(e.target.value)}
                  />
                </label>

                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "1fr 1fr",
                    gap: "10px",
                  }}
                >
                  <label
                    style={{
                      fontSize: "12px",
                      fontWeight: 700,
                      color: "#cbd5e1",
                    }}
                  >
                    Usuário da Proxy (se exigir senha)
                    <input
                      className="cyber-input"
                      type="text"
                      placeholder="Opcional"
                      value={proxyUsername}
                      onChange={(e) => setProxyUsername(e.target.value)}
                    />
                  </label>

                  <label
                    style={{
                      fontSize: "12px",
                      fontWeight: 700,
                      color: "#cbd5e1",
                    }}
                  >
                    Senha da Proxy
                    <input
                      className="cyber-input"
                      type="password"
                      placeholder="Opcional"
                      value={proxyPassword}
                      onChange={(e) => setProxyPassword(e.target.value)}
                    />
                  </label>
                </div>

                <div style={{ fontSize: "11px", color: "#94a3b8" }}>
                  Todas as até 5 caixinhas desta linha sairão automaticamente por
                  esta proxy com proteção contra vazamento de WebRTC.
                </div>
              </>
            )}

            {proxyProbeMsg && (
              <div
                style={{
                  padding: "9px 12px",
                  borderRadius: "8px",
                  background: "#0c1116",
                  border: "1px solid rgba(82,242,29,0.35)",
                  fontSize: "12px",
                  color: "#86efac",
                }}
              >
                {proxyProbeMsg}
              </div>
            )}

            <div
              style={{
                display: "flex",
                justifyContent: "flex-end",
                gap: "10px",
                marginTop: "4px",
              }}
            >
              <button
                type="button"
                onClick={() => setShowProxyModal(false)}
                style={{
                  padding: "9px 16px",
                  borderRadius: "8px",
                  border: "1px solid rgba(255,255,255,0.16)",
                  background: "transparent",
                  color: "#cbd5e1",
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                Fechar
              </button>
              <button
                type="submit"
                disabled={busy}
                style={{
                  padding: "9px 18px",
                  borderRadius: "8px",
                  border: "none",
                  background: "#52f21d",
                  color: "#061402",
                  fontWeight: 900,
                  cursor: busy ? "wait" : "pointer",
                }}
              >
                {busy ? "Testando..." : "Salvar & Testar IP desta Linha"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ================================================================= */}
      {/* MODAL 3: EDITAR PERFIL SELECIONADO                                */}
      {/* ================================================================= */}
      {showEditModal && selectedProfile && (
        <div className="cyber-modal-backdrop" role="dialog" aria-modal="true">
          <form
            className="cyber-modal"
            onSubmit={(e) => void handleSaveEditModal(e)}
            style={{ display: "grid", gap: "11px" }}
          >
            <h2 style={{ margin: 0, fontSize: "17px" }}>
              ✏ Editar Perfil: {selectedProfile.displayName}
            </h2>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: "10px",
              }}
            >
              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                Nome da Caixinha
                <input
                  className="cyber-input"
                  type="text"
                  required
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                />
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                Fase do Canal
                <select
                  className="cyber-input"
                  value={editPhase}
                  onChange={(e) =>
                    setEditPhase(e.target.value as LifecyclePhase)
                  }
                >
                  <option value="novo">Novo (Dias 1–14)</option>
                  <option value="aquecendo">Aquecendo (Dias 15–35)</option>
                  <option value="ativo">Ativo</option>
                  <option value="resfriando">Resfriando</option>
                </select>
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                E-mail Google
                <input
                  className="cyber-input"
                  type="text"
                  value={editEmail}
                  onChange={(e) => setEditEmail(e.target.value)}
                />
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                Chip / Telefone
                <input
                  className="cyber-input"
                  type="text"
                  value={editPhone}
                  onChange={(e) => setEditPhone(e.target.value)}
                />
              </label>
            </div>

            <label style={{ fontSize: "12px", fontWeight: 700 }}>
              @Handle do Canal
              <input
                className="cyber-input"
                type="text"
                value={editChannel}
                onChange={(e) => setEditChannel(e.target.value)}
              />
            </label>

            <label style={{ fontSize: "12px", fontWeight: 700 }}>
              Notas
              <input
                className="cyber-input"
                type="text"
                value={editNotes}
                onChange={(e) => setEditNotes(e.target.value)}
              />
            </label>

            <div style={{ fontSize: "11px", color: "#64748b" }}>
              Pasta exclusiva: <code>{selectedProfile.dataDir}</code>
            </div>

            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginTop: "6px",
              }}
            >
              {!selectedSession ? (
                <button
                  type="button"
                  onClick={() => void handleDeleteSelected()}
                  style={{
                    padding: "8px 12px",
                    borderRadius: "8px",
                    border: "1px solid rgba(239,68,68,0.45)",
                    background: "rgba(127,29,29,0.3)",
                    color: "#fca5a5",
                    fontSize: "12px",
                    fontWeight: 700,
                    cursor: "pointer",
                  }}
                >
                  Remover Perfil
                </button>
              ) : (
                <span />
              )}

              <div style={{ display: "flex", gap: "8px" }}>
                <button
                  type="button"
                  onClick={() => setShowEditModal(false)}
                  style={{
                    padding: "9px 14px",
                    borderRadius: "8px",
                    border: "1px solid rgba(255,255,255,0.16)",
                    background: "transparent",
                    color: "#cbd5e1",
                    fontWeight: 700,
                    cursor: "pointer",
                  }}
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  style={{
                    padding: "9px 16px",
                    borderRadius: "8px",
                    border: "none",
                    background: "#52f21d",
                    color: "#061402",
                    fontWeight: 900,
                    cursor: "pointer",
                  }}
                >
                  Salvar
                </button>
              </div>
            </div>
          </form>
        </div>
      )}

      {/* ================================================================= */}
      {/* MODAL 4: LIMPAR METADADOS DE VÍDEO (FFMPEG)                       */}
      {/* ================================================================= */}
      {showVideoModal && selectedProfile && (
        <div className="cyber-modal-backdrop" role="dialog" aria-modal="true">
          <form
            className="cyber-modal"
            onSubmit={(e) => void handleRunVideoCleanModal(e)}
            style={{ display: "grid", gap: "12px" }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
              <span className="cyber-lime-badge">🎬</span>
              <h2 style={{ margin: 0, fontSize: "17px" }}>
                Limpar Vídeo para: {selectedProfile.displayName}
              </h2>
            </div>

            <div style={{ fontSize: "12px", color: "#94a3b8" }}>
              Preset exclusivo desta caixinha:{" "}
              <strong style={{ color: "#e2e8f0" }}>
                {selectedProfile.exportPresetLabel}
              </strong>
            </div>

            <label style={{ fontSize: "12px", fontWeight: 700 }}>
              Caminho do arquivo `.mp4` bruto no Windows
              <input
                className="cyber-input"
                type="text"
                required
                placeholder="Ex: D:\videos\edicao_bruta.mp4"
                value={videoSourceInput}
                onChange={(e) => setVideoSourceInput(e.target.value)}
              />
            </label>

            {videoResult && (
              <div
                style={{
                  padding: "10px 12px",
                  borderRadius: "8px",
                  background: "rgba(20, 83, 45, 0.4)",
                  border: "1px solid #52f21d",
                  fontSize: "12px",
                  color: "#bbf7d0",
                }}
              >
                ✅ Vídeo limpo gerado em: <code>{videoResult.outputPath}</code>
              </div>
            )}

            <div
              style={{
                display: "flex",
                justifyContent: "flex-end",
                gap: "10px",
              }}
            >
              <button
                type="button"
                onClick={() => setShowVideoModal(false)}
                style={{
                  padding: "9px 14px",
                  borderRadius: "8px",
                  border: "1px solid rgba(255,255,255,0.16)",
                  background: "transparent",
                  color: "#cbd5e1",
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                Fechar
              </button>
              <button
                type="submit"
                disabled={busy}
                style={{
                  padding: "9px 16px",
                  borderRadius: "8px",
                  border: "none",
                  background: "#52f21d",
                  color: "#061402",
                  fontWeight: 900,
                  cursor: busy ? "wait" : "pointer",
                }}
              >
                {busy ? "Processando FFmpeg..." : "Gerar Vídeo Limpo"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ================================================================= */}
      {/* MODAL 5: CONFIGURAÇÕES GLOBAIS (NAVEGADOR & FFMPEG)               */}
      {/* ================================================================= */}
      {showSettingsModal && (
        <div className="cyber-modal-backdrop" role="dialog" aria-modal="true">
          <form
            className="cyber-modal"
            onSubmit={(e) => void handleSaveSettings(e)}
            style={{ display: "grid", gap: "12px" }}
          >
            <h2 style={{ margin: 0, fontSize: "17px" }}>
              ⚙ Configurações do Motor Local
            </h2>

            <label style={{ fontSize: "12px", fontWeight: 700 }}>
              Executável do Navegador (`chrome.exe`)
              <input
                className="cyber-input"
                type="text"
                required
                value={browserExecInput}
                onChange={(e) => setBrowserExecInput(e.target.value)}
              />
            </label>

            <label style={{ fontSize: "12px", fontWeight: 700 }}>
              Executável do FFmpeg
              <input
                className="cyber-input"
                type="text"
                required
                value={ffmpegExecInput}
                onChange={(e) => setFfmpegExecInput(e.target.value)}
              />
            </label>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 150px",
                gap: "10px",
              }}
            >
              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                Executável ADB USB (Opcional p/ Modo Avião Android)
                <input
                  className="cyber-input"
                  type="text"
                  value={adbExecInput}
                  onChange={(e) => setAdbExecInput(e.target.value)}
                />
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                Modo Avião (seg)
                <input
                  className="cyber-input"
                  type="number"
                  min={5}
                  max={120}
                  value={airplaneHoldInput}
                  onChange={(e) =>
                    setAirplaneHoldInput(Number(e.target.value) || 15)
                  }
                />
              </label>
            </div>

            <div
              style={{
                background: "#0c1116",
                border: "1px solid rgba(82, 242, 29, 0.28)",
                borderRadius: "9px",
                padding: "10px 12px",
                display: "grid",
                gap: "8px",
              }}
            >
              <div
                style={{
                  fontSize: "12px",
                  fontWeight: 800,
                  color: "#86efac",
                }}
              >
                📡 Comutação Física Automática 4G (Cabo Ethernet → Wi-Fi S24+)
              </div>

              <label style={{ fontSize: "11.5px", fontWeight: 700 }}>
                Perfil Wi-Fi 4G salvo no Windows (ex.: `s24 plus` ou `S24+ de Brenda`)
                <input
                  className="cyber-input"
                  type="text"
                  required
                  value={preferred4gWifiInput}
                  onChange={(e) => setPreferred4gWifiInput(e.target.value)}
                />
              </label>

              <label
                style={{
                  display: "flex",
                  gap: "8px",
                  alignItems: "center",
                  fontSize: "11.5px",
                  color: "#cbd5e1",
                }}
              >
                <input
                  type="checkbox"
                  checked={autoSwitch4gInput}
                  onChange={(e) => setAutoSwitch4gInput(e.target.checked)}
                />
                <span>
                  Desligar cabo Ethernet e conectar no Wi-Fi S24+ automaticamente
                  ao iniciar Ciclo 4G
                </span>
              </label>

              <label
                style={{
                  display: "flex",
                  gap: "8px",
                  alignItems: "center",
                  fontSize: "11.5px",
                  color: "#cbd5e1",
                }}
              >
                <input
                  type="checkbox"
                  checked={restoreEthStop4gInput}
                  onChange={(e) => setRestoreEthStop4gInput(e.target.checked)}
                />
                <span>
                  Religar cabo Ethernet e restaurar Wi-Fis salvos ao encerrar
                  Ciclo 4G
                </span>
              </label>
            </div>

            <label
              style={{
                display: "flex",
                gap: "8px",
                alignItems: "flex-start",
                fontSize: "12px",
                color: "#cbd5e1",
                background: "#0c1116",
                padding: "10px",
                borderRadius: "8px",
              }}
            >
              <input
                type="checkbox"
                checked={autoOpenStudioInput}
                onChange={(e) => setAutoOpenStudioInput(e.target.checked)}
              />
              <span>
                Abrir <code>studio.youtube.com</code> automaticamente junto com o
                perfil (para capturar e enviar Analytics/Último Vídeo ao Supabase
                assim que entrar).
              </span>
            </label>

            <label
              style={{
                display: "flex",
                gap: "8px",
                alignItems: "flex-start",
                fontSize: "12px",
                color: "#cbd5e1",
                background: "#0c1116",
                padding: "10px",
                borderRadius: "8px",
              }}
            >
              <input
                type="checkbox"
                checked={blockSameIpInput}
                onChange={(e) => setBlockSameIpInput(e.target.checked)}
              />
              <span>
                Bloquear abertura caso duas linhas diferentes (`Line 1` vs `Line 2`)
                apresentem o mesmo IP público de saída.
              </span>
            </label>

            <div
              style={{
                display: "flex",
                justifyContent: "flex-end",
                gap: "10px",
              }}
            >
              <button
                type="button"
                onClick={() => setShowSettingsModal(false)}
                style={{
                  padding: "9px 14px",
                  borderRadius: "8px",
                  border: "1px solid rgba(255,255,255,0.16)",
                  background: "transparent",
                  color: "#cbd5e1",
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                Cancelar
              </button>
              <button
                type="submit"
                style={{
                  padding: "9px 16px",
                  borderRadius: "8px",
                  border: "none",
                  background: "#52f21d",
                  color: "#061402",
                  fontWeight: 900,
                  cursor: "pointer",
                }}
              >
                Salvar
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
