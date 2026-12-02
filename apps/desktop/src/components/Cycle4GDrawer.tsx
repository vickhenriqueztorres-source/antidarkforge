import React, { useEffect, useState } from "react";
import {
  AccountProfileDto,
  CycleStatusDto,
  LauncherSettingsDto,
  Net4GSwitchStatusDto,
  NetworkGroupId,
  RotationGranularity,
} from "../lib/api";

export interface Cycle4GDrawerProps {
  profiles: AccountProfileDto[];
  cycle: CycleStatusDto;
  net4g: Net4GSwitchStatusDto;
  settings: LauncherSettingsDto;
  currentNetworkIp: string | null;
  hasActiveSessions: boolean;
  busy: boolean;
  onEnableNet4G: (preferredProfile?: string) => Promise<void>;
  onDisableNet4G: () => Promise<void>;
  onUpdateNet4GPrefs: (prefs: {
    preferred4gWifiProfile?: string;
    autoSwitchNetworkOn4g?: boolean;
    restoreEthernetOnStop4g?: boolean;
  }) => Promise<void>;
  onStartCycle: (opts: {
    profileIds: string[];
    granularity: RotationGranularity;
    autoOpenStaging: boolean;
    advanceWarmupOnComplete: boolean;
  }) => Promise<void>;
  onStopCycle: () => Promise<void>;
  onProbeCycleSilent: () => Promise<void>;
  onProbeCycleManual: () => Promise<void>;
  onRotateViaAdb: () => Promise<void>;
  onOpenCurrent: () => Promise<void>;
  onCompleteCurrent: () => Promise<void>;
  onSkipCurrent: () => Promise<void>;
  onBlockHomeIp: (manualIp?: string) => Promise<void>;
  onUnblockHomeIp: (ip: string) => Promise<void>;
  onClosePanel?: () => void;
}

type QueueScope = "all" | NetworkGroupId | "custom";

export function Cycle4GDrawer({
  profiles,
  cycle,
  net4g,
  settings,
  currentNetworkIp,
  hasActiveSessions,
  busy,
  onEnableNet4G,
  onDisableNet4G,
  onUpdateNet4GPrefs,
  onStartCycle,
  onStopCycle,
  onProbeCycleSilent,
  onProbeCycleManual,
  onRotateViaAdb,
  onOpenCurrent,
  onCompleteCurrent,
  onSkipCurrent,
  onBlockHomeIp,
  onUnblockHomeIp,
  onClosePanel,
}: Cycle4GDrawerProps): React.JSX.Element {
  const [scope, setScope] = useState<QueueScope>("all");
  const [customIds, setCustomIds] = useState<string[]>([]);
  const [granularity, setGranularity] =
    useState<RotationGranularity>("per_profile");
  const [autoOpenStaging, setAutoOpenStaging] = useState<boolean>(true);
  const [advanceWarmup, setAdvanceWarmup] = useState<boolean>(true);
  const [manualHomeIp, setManualHomeIp] = useState<string>("");

  // Radar automático a cada 2.5s enquanto aguarda rotação do Modo Avião
  useEffect(() => {
    if (cycle.stage !== "awaiting_airplane_rotation" || busy) {
      return;
    }
    const id = window.setInterval(() => {
      void onProbeCycleSilent();
    }, 2500);
    return () => window.clearInterval(id);
  }, [cycle.stage, busy, onProbeCycleSilent]);

  const toggleCustomProfile = (id: string) => {
    setCustomIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const computeTargetProfileIds = (): string[] => {
    if (scope === "all") {
      return profiles.map((p) => p.id);
    }
    if (scope === "custom") {
      return customIds;
    }
    return profiles.filter((p) => p.groupId === scope).map((p) => p.id);
  };

  const currentQueueItem = cycle.queue[cycle.currentIndex];
  const isOfflineInAirplane =
    cycle.stage === "awaiting_airplane_rotation" &&
    cycle.lastProbe !== null &&
    !cycle.lastProbe.reachable;

  const holdTarget = Math.max(5, cycle.recommendedHoldSeconds || 15);
  const holdPct = Math.min(
    100,
    Math.round((cycle.offlineSecondsObserved / holdTarget) * 100)
  );

  const resolvedHotspotLabel =
    net4g.resolvedTargetProfile ??
    (settings.preferred4gWifiProfile.trim() || "s24 plus");

  const isPhysical4GEngaged = net4g.active || net4g.recoveryPending;
  const preferredQueryTrimmed = settings.preferred4gWifiProfile.trim();
  const hasExactSavedMatch = net4g.savedWifiProfiles.some(
    (p) => p.toLowerCase() === preferredQueryTrimmed.toLowerCase()
  );

  return (
    <section
      aria-label="Orquestrador de Ciclo de Postagem 4G"
      style={{
        background:
          "linear-gradient(180deg, rgba(20, 29, 38, 0.97) 0%, rgba(12, 18, 24, 0.99) 100%)",
        border:
          cycle.stage === "ready_to_open"
            ? "1px solid #52f21d"
            : cycle.stage === "awaiting_airplane_rotation"
              ? "1px solid #f59e0b"
              : cycle.stage === "in_profile_session"
                ? "1px solid #38bdf8"
                : "1px solid rgba(82, 242, 29, 0.35)",
        borderRadius: "14px",
        padding: "14px 18px",
        boxShadow:
          cycle.stage === "ready_to_open"
            ? "0 0 26px rgba(82, 242, 29, 0.18)"
            : "0 12px 30px rgba(0, 0, 0, 0.5)",
        display: "grid",
        gap: "12px",
      }}
    >
      {/* CABEÇALHO DO MODO CICLO 4G */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "10px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          <span
            style={{
              padding: "4px 9px",
              borderRadius: "7px",
              background: "rgba(82, 242, 29, 0.18)",
              border: "1px solid #52f21d",
              color: "#52f21d",
              fontSize: "11px",
              fontWeight: 900,
              letterSpacing: "0.4px",
            }}
          >
            📶 CICLO 4G + MODO AVIÃO
          </span>
          <span style={{ fontSize: "13px", fontWeight: 800, color: "#f8fafc" }}>
            {cycle.stage === "idle"
              ? "Preparar Fila de Postagem no 4G"
              : cycle.statusHeadline}
          </span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          {cycle.usedIpv4s.length > 0 && (
            <span
              style={{
                fontSize: "11px",
                padding: "3px 9px",
                borderRadius: "999px",
                background: "#0d1318",
                border: "1px solid rgba(255,255,255,0.1)",
                color: "#86efac",
                fontWeight: 700,
              }}
            >
              IPs 4G únicos usados: {cycle.usedIpv4s.length}
            </span>
          )}

          {cycle.stage !== "idle" && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void onStopCycle()}
              style={{
                padding: "5px 11px",
                borderRadius: "7px",
                border: "1px solid rgba(239,68,68,0.45)",
                background: "rgba(127,29,29,0.3)",
                color: "#fca5a5",
                fontSize: "11px",
                fontWeight: 800,
                cursor: busy ? "wait" : "pointer",
              }}
            >
              Encerrar Ciclo
            </button>
          )}

          {cycle.stage === "idle" && onClosePanel && (
            <button
              type="button"
              onClick={onClosePanel}
              style={{
                background: "transparent",
                border: "1px solid rgba(255,255,255,0.14)",
                borderRadius: "7px",
                color: "#94a3b8",
                padding: "4px 9px",
                fontSize: "11px",
                fontWeight: 700,
                cursor: "pointer",
              }}
            >
              Ocultar ✕
            </button>
          )}
        </div>
      </div>

      {/* =================================================================== */}
      {/* BARRA DE COMUTAÇÃO FÍSICA AUTOMÁTICA 4G (CABO OFF -> WI-FI S24+)    */}
      {/* =================================================================== */}
      <div
        style={{
          background: isPhysical4GEngaged
            ? "linear-gradient(135deg, rgba(16, 46, 29, 0.72) 0%, rgba(11, 20, 28, 0.96) 100%)"
            : "rgba(11, 17, 24, 0.94)",
          border: net4g.violationReason
            ? "1px solid #ef4444"
            : isPhysical4GEngaged && net4g.connectedToTargetHotspot
              ? "1px solid rgba(82, 242, 29, 0.55)"
              : isPhysical4GEngaged
                ? "1px solid rgba(245, 158, 11, 0.55)"
                : "1px solid rgba(56, 189, 248, 0.25)",
          borderRadius: "11px",
          padding: "11px 14px",
          display: "grid",
          gap: "10px",
        }}
      >
        {/* Banner de Recuperação Pós-Queda / Reinício com Cabo Cortado */}
        {net4g.recoveryPending && cycle.stage === "idle" && (
          <div
            role="alert"
            style={{
              padding: "8px 12px",
              borderRadius: "8px",
              background: "rgba(120, 53, 15, 0.5)",
              border: "1px solid #f59e0b",
              color: "#fef3c7",
              fontSize: "11.5px",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "8px",
            }}
          >
            <span>
              ⚡ <strong>Recuperação Automática Detectada:</strong> O painel foi
              reaberto com o isolamento físico 4G ainda ativo (cabo Ethernet
              desligado). Você pode continuar usando o 4G ou religar o cabo com
              1 clique ao lado.
            </span>
          </div>
        )}

        {/* Linha Superior: Pílulas Físicas em Tempo Real + Botão 1-Clique */}
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "10px",
          }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "8px",
            }}
          >
            {/* Badge 1: Placa de Cabo Ethernet */}
            <span
              title={
                net4g.ethernetInterfaces.length > 0
                  ? net4g.ethernetInterfaces
                      .map(
                        (i) =>
                          `${i.name}: ${i.adminEnabled ? "Ativa" : "Desligada"}`
                      )
                      .join(" | ")
                  : "Nenhuma placa Ethernet física dedicada detectada"
              }
              style={{
                padding: "4px 10px",
                borderRadius: "999px",
                fontSize: "11px",
                fontWeight: 800,
                background: net4g.ethernetPhysicallyDisabled
                  ? "rgba(20, 83, 45, 0.55)"
                  : isPhysical4GEngaged
                    ? "rgba(127, 29, 29, 0.65)"
                    : "rgba(120, 53, 15, 0.4)",
                border: net4g.ethernetPhysicallyDisabled
                  ? "1px solid #52f21d"
                  : isPhysical4GEngaged
                    ? "1px solid #ef4444"
                    : "1px solid rgba(245, 158, 11, 0.5)",
                color: net4g.ethernetPhysicallyDisabled
                  ? "#86efac"
                  : isPhysical4GEngaged
                    ? "#fecaca"
                    : "#fde68a",
              }}
            >
              {net4g.ethernetPhysicallyDisabled
                ? "🔌 CABO CORTADO ✓"
                : isPhysical4GEngaged
                  ? "🚨 CABO RELIGADO!"
                  : "⚠ CABO LIGADO"}
            </span>

            {/* Badge 2: Wi-Fi Hotspot S24+ */}
            <span
              style={{
                padding: "4px 10px",
                borderRadius: "999px",
                fontSize: "11px",
                fontWeight: 800,
                background: net4g.connectedToTargetHotspot
                  ? "rgba(20, 83, 45, 0.55)"
                  : isPhysical4GEngaged
                    ? "rgba(120, 53, 15, 0.45)"
                    : "rgba(15, 23, 42, 0.85)",
                border: net4g.connectedToTargetHotspot
                  ? "1px solid #52f21d"
                  : isPhysical4GEngaged
                    ? "1px solid #f59e0b"
                    : "1px solid rgba(148, 163, 184, 0.28)",
                color: net4g.connectedToTargetHotspot
                  ? "#86efac"
                  : isPhysical4GEngaged
                    ? "#fde68a"
                    : "#cbd5e1",
              }}
            >
              {net4g.connectedToTargetHotspot
                ? `📶 ${net4g.connectedWifiSsid ?? resolvedHotspotLabel}${
                    net4g.wifiSignalPercent !== null
                      ? ` (${net4g.wifiSignalPercent}%)`
                      : ""
                  } ✓`
                : isPhysical4GEngaged
                  ? `⏳ Aguardando sinal ${resolvedHotspotLabel}...`
                  : net4g.connectedWifiSsid
                    ? `📶 Wi-Fi: ${net4g.connectedWifiSsid} (Alvo 4G: ${resolvedHotspotLabel})`
                    : `📶 Alvo 4G salvo: ${resolvedHotspotLabel}`}
            </span>

            {/* Badge 3: Trava Anti-Wi-Fi Residencial */}
            {isPhysical4GEngaged && (
              <span
                title={
                  net4g.demotedAutoWifiProfiles.length > 0
                    ? `Auto-connect travado em: ${net4g.demotedAutoWifiProfiles.join(", ")}`
                    : "Nenhum outro Wi-Fi estava com conexão automática"
                }
                style={{
                  padding: "4px 10px",
                  borderRadius: "999px",
                  fontSize: "11px",
                  fontWeight: 700,
                  background: "rgba(14, 116, 144, 0.28)",
                  border: "1px solid rgba(56, 189, 248, 0.42)",
                  color: "#7dd3fc",
                }}
              >
                🛡 {net4g.demotedAutoWifiProfiles.length} Wi-Fi(s) auto-connect
                bloqueados
              </span>
            )}

            <span
              title={
                net4g.processElevated
                  ? "Painel rodando com token Administrador: corte e religamento do cabo Ethernet ocorrem silenciosamente."
                  : "Painel sem token Administrador: o Windows poderá exibir confirmação UAC ao cortar/religar o cabo Ethernet."
              }
              style={{
                padding: "3px 8px",
                borderRadius: "999px",
                fontSize: "10.5px",
                fontWeight: 700,
                background: "rgba(255,255,255,0.04)",
                border: "1px solid rgba(255,255,255,0.1)",
                color: net4g.processElevated ? "#86efac" : "#94a3b8",
              }}
            >
              {net4g.processElevated ? "🛡 Admin Silencioso" : "🔐 UAC Sob Demanda"}
            </span>
          </div>

          {/* Botão Direto 1-Clique Ligar / Desligar 4G no PC */}
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            {!isPhysical4GEngaged ? (
              <button
                type="button"
                disabled={busy || hasActiveSessions}
                title={
                  hasActiveSessions
                    ? "Feche todas as janelas abertas do navegador antes de cortar o cabo e ligar o 4G."
                    : `Desliga a placa Ethernet física e conecta exclusivamente no perfil Wi-Fi salvo '${resolvedHotspotLabel}'`
                }
                onClick={() => void onEnableNet4G()}
                style={{
                  padding: "8px 14px",
                  borderRadius: "8px",
                  border:
                    busy || hasActiveSessions
                      ? "1px solid rgba(148,163,184,0.2)"
                      : "1px solid #52f21d",
                  background:
                    busy || hasActiveSessions
                      ? "#1e293b"
                      : "rgba(82, 242, 29, 0.18)",
                  color: busy || hasActiveSessions ? "#64748b" : "#52f21d",
                  fontSize: "11.5px",
                  fontWeight: 900,
                  cursor:
                    busy || hasActiveSessions ? "not-allowed" : "pointer",
                }}
              >
                {hasActiveSessions
                  ? "🔒 Feche o Chrome p/ Ligar 4G"
                  : `📡 Ligar 4G no PC Agora (Cortar Cabo + ${resolvedHotspotLabel})`}
              </button>
            ) : (
              <button
                type="button"
                disabled={busy || hasActiveSessions}
                title={
                  hasActiveSessions
                    ? "Segurança Fail-Closed: feche a janela aberta do perfil antes de religar o cabo residencial!"
                    : "Restaura o cabo Ethernet físico e devolve a configuração original dos Wi-Fis salvos"
                }
                onClick={() => void onDisableNet4G()}
                style={{
                  padding: "8px 14px",
                  borderRadius: "8px",
                  border:
                    busy || hasActiveSessions
                      ? "1px solid rgba(148,163,184,0.2)"
                      : "1px solid rgba(56, 189, 248, 0.55)",
                  background:
                    busy || hasActiveSessions
                      ? "#1e293b"
                      : "rgba(14, 116, 144, 0.32)",
                  color: busy || hasActiveSessions ? "#64748b" : "#bae6fd",
                  fontSize: "11.5px",
                  fontWeight: 900,
                  cursor:
                    busy || hasActiveSessions ? "not-allowed" : "pointer",
                }}
              >
                {hasActiveSessions
                  ? "🔒 Feche o Chrome p/ Religar Cabo"
                  : "🔌 Desligar 4G & Religar Cabo Ethernet"}
              </button>
            )}
          </div>
        </div>

        {/* Violação Física Detectada (Fail-Closed) */}
        {net4g.violationReason && (
          <div
            role="alert"
            style={{
              padding: "8px 11px",
              borderRadius: "8px",
              background: "rgba(127, 29, 29, 0.5)",
              border: "1px solid rgba(239, 68, 68, 0.7)",
              color: "#fecaca",
              fontSize: "11.5px",
              fontWeight: 700,
            }}
          >
            {net4g.violationReason}
          </div>
        )}

        {/* Linha de Configuração Rápida do Perfil Salvo S24+ e Automação (no modo idle) */}
        {cycle.stage === "idle" && (
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "12px",
              paddingTop: "6px",
              borderTop: "1px solid rgba(255,255,255,0.06)",
            }}
          >
            <label
              style={{
                display: "flex",
                alignItems: "center",
                gap: "8px",
                fontSize: "11px",
                fontWeight: 700,
                color: "#cbd5e1",
                flexWrap: "wrap",
              }}
            >
              <span>Perfil Wi-Fi 4G salvo no Windows:</span>
              <select
                className="cyber-input"
                disabled={busy || hasActiveSessions}
                style={{
                  width: "auto",
                  minWidth: "220px",
                  padding: "5px 9px",
                  fontSize: "11.5px",
                }}
                value={preferredQueryTrimmed || "s24 plus"}
                onChange={(e) =>
                  void onUpdateNet4GPrefs({
                    preferred4gWifiProfile: e.target.value,
                  })
                }
              >
                {!hasExactSavedMatch && (
                  <option value={preferredQueryTrimmed || "s24 plus"}>
                    {net4g.resolvedTargetProfile
                      ? `${preferredQueryTrimmed || "s24 plus"} → ${net4g.resolvedTargetProfile} (Auto)`
                      : `${preferredQueryTrimmed || "s24 plus"} (Não encontrado)`}
                  </option>
                )}
                {net4g.savedWifiProfiles.map((prof) => (
                  <option key={prof} value={prof}>
                    {prof}
                    {net4g.resolvedTargetProfile === prof
                      ? " ★ Hotspot 4G"
                      : ""}
                  </option>
                ))}
              </select>
            </label>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "14px",
                flexWrap: "wrap",
              }}
            >
              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "6px",
                  fontSize: "11px",
                  color: "#cbd5e1",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={settings.autoSwitchNetworkOn4g}
                  onChange={(e) =>
                    void onUpdateNet4GPrefs({
                      autoSwitchNetworkOn4g: e.target.checked,
                    })
                  }
                />
                Cortar cabo e conectar no S24+ ao iniciar Ciclo 4G
              </label>

              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "6px",
                  fontSize: "11px",
                  color: "#cbd5e1",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={settings.restoreEthernetOnStop4g}
                  onChange={(e) =>
                    void onUpdateNet4GPrefs({
                      restoreEthernetOnStop4g: e.target.checked,
                    })
                  }
                />
                Religar cabo Ethernet ao encerrar Ciclo 4G
              </label>
            </div>
          </div>
        )}
      </div>

      {/* =================================================================== */}
      {/* TELA 1: CONFIGURAÇÃO PRÉ-VOO (IDLE)                                 */}
      {/* =================================================================== */}
      {cycle.stage === "idle" && (
        <div style={{ display: "grid", gap: "12px" }}>
          {/* Alerta de Higiene Operacional do Modem 4G */}
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "10px",
              padding: "9px 12px",
              borderRadius: "9px",
              background: "rgba(15, 23, 32, 0.85)",
              border: "1px solid rgba(56, 189, 248, 0.25)",
              fontSize: "11.5px",
              color: "#cbd5e1",
            }}
          >
              <span>
                <strong style={{ color: "#38bdf8" }}>Regra de Ouro 4G:</strong>{" "}
                Ao ligar o 4G, o painel{" "}
                <strong style={{ color: "#86efac" }}>
                  corta automaticamente o cabo Ethernet e trava o PC no Wi-Fi{" "}
                  {resolvedHotspotLabel}
                </strong>
                . Nunca deixe os canais logados no app YouTube Studio do celular
                que fornece o 4G.
              </span>
          </div>

          {/* Trava Anti-Vazamento de IP Fixo Residencial */}
          <div
            style={{
              background: "#0d1319",
              border: "1px solid rgba(255,255,255,0.07)",
              borderRadius: "10px",
              padding: "10px 12px",
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "10px",
            }}
          >
            <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", alignItems: "center" }}>
              <span style={{ fontSize: "11px", fontWeight: 800, color: "#94a3b8" }}>
                🛡 IP Residencial Proibido (Anti-Queda Wi-Fi):
              </span>
              {cycle.blockedHomeIps.length === 0 ? (
                <span style={{ fontSize: "11px", color: "#64748b" }}>
                  Nenhum salvo ainda
                </span>
              ) : (
                cycle.blockedHomeIps.map((ip) => (
                  <span
                    key={ip}
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "6px",
                      padding: "2px 8px",
                      borderRadius: "999px",
                      background: "rgba(127, 29, 29, 0.45)",
                      border: "1px solid rgba(239, 68, 68, 0.5)",
                      color: "#fecaca",
                      fontSize: "11px",
                      fontWeight: 700,
                    }}
                  >
                    {ip}
                    <button
                      type="button"
                      title="Remover da lista proibida"
                      onClick={() => void onUnblockHomeIp(ip)}
                      style={{
                        background: "transparent",
                        border: "none",
                        color: "#fca5a5",
                        cursor: "pointer",
                        padding: 0,
                        fontWeight: 900,
                      }}
                    >
                      ✕
                    </button>
                  </span>
                ))
              )}
            </div>

            <div style={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" }}>
              <input
                type="text"
                placeholder="Ou digite IP fixo..."
                value={manualHomeIp}
                onChange={(e) => setManualHomeIp(e.target.value)}
                style={{
                  width: "138px",
                  padding: "5px 8px",
                  borderRadius: "7px",
                  border: "1px solid rgba(255,255,255,0.14)",
                  background: "#141c24",
                  color: "#f8fafc",
                  fontSize: "11px",
                }}
              />
              {manualHomeIp.trim() ? (
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    await onBlockHomeIp(manualHomeIp.trim());
                    setManualHomeIp("");
                  }}
                  style={{
                    padding: "5px 10px",
                    borderRadius: "7px",
                    border: "1px solid rgba(255,255,255,0.2)",
                    background: "#1e293b",
                    color: "#f8fafc",
                    fontSize: "11px",
                    fontWeight: 700,
                    cursor: "pointer",
                  }}
                >
                  + Bloquear IP
                </button>
              ) : (
                <button
                  type="button"
                  disabled={busy}
                  title="Se você ainda estiver no Wi-Fi/Fibra de casa, clique aqui antes de mudar para o 4G para nunca abrir contas no IP residencial por engano"
                  onClick={() => void onBlockHomeIp()}
                  style={{
                    padding: "5px 10px",
                    borderRadius: "7px",
                    border: "1px solid rgba(245, 158, 11, 0.45)",
                    background: "rgba(120, 53, 15, 0.35)",
                    color: "#fde68a",
                    fontSize: "11px",
                    fontWeight: 700,
                    cursor: "pointer",
                  }}
                >
                  Gravar IP Atual ({currentNetworkIp ?? "detectar"}) como Proibido
                </button>
              )}
            </div>
          </div>

          {/* Seleção da Fila e Ritmo de Modo Avião */}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(230px, 1fr))",
              gap: "10px",
              alignItems: "end",
            }}
          >
            <label style={{ fontSize: "11px", fontWeight: 700, color: "#cbd5e1" }}>
              Quais perfis entram neste ciclo?
              <select
                className="cyber-input"
                style={{ marginTop: "4px", padding: "7px 10px", fontSize: "12px" }}
                value={scope}
                onChange={(e) => setScope(e.target.value as QueueScope)}
              >
                <option value="all">
                  Todos os Perfis ({profiles.length} conta
                  {profiles.length === 1 ? "" : "s"})
                </option>
                <option value="net-a">
                  Apenas Line 01 ({profiles.filter((p) => p.groupId === "net-a").length})
                </option>
                <option value="net-b">
                  Apenas Line 02 ({profiles.filter((p) => p.groupId === "net-b").length})
                </option>
                <option value="net-c">
                  Apenas Line 03 ({profiles.filter((p) => p.groupId === "net-c").length})
                </option>
                <option value="custom">Escolher caixinhas manualmente...</option>
              </select>
            </label>

            <label style={{ fontSize: "11px", fontWeight: 700, color: "#cbd5e1" }}>
              Troca de Modo Avião (Isolamento de IP)
              <select
                className="cyber-input"
                style={{ marginTop: "4px", padding: "7px 10px", fontSize: "12px" }}
                value={granularity}
                onChange={(e) =>
                  setGranularity(e.target.value as RotationGranularity)
                }
              >
                <option value="per_profile">
                  1 Modo Avião a cada Perfil (1 IP único por canal — Recomendado)
                </option>
                <option value="per_group">
                  1 Modo Avião a cada Linha (Bloco de até 5 perfis)
                </option>
              </select>
            </label>

            <div style={{ display: "flex", flexDirection: "column", gap: "5px" }}>
              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "7px",
                  fontSize: "11px",
                  color: "#cbd5e1",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={autoOpenStaging}
                  onChange={(e) => setAutoOpenStaging(e.target.checked)}
                />
                Abrir Pasta Limpa de vídeo junto com o Chrome
              </label>

              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "7px",
                  fontSize: "11px",
                  color: "#cbd5e1",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={advanceWarmup}
                  onChange={(e) => setAdvanceWarmup(e.target.checked)}
                />
                Avançar +1 Dia do canal ao concluir postagem
              </label>
            </div>

            <button
              type="button"
              disabled={busy || profiles.length === 0 || hasActiveSessions}
              onClick={() =>
                void onStartCycle({
                  profileIds: computeTargetProfileIds(),
                  granularity,
                  autoOpenStaging,
                  advanceWarmupOnComplete: advanceWarmup,
                })
              }
              style={{
                padding: "10px 18px",
                borderRadius: "9px",
                border: "none",
                background:
                  profiles.length === 0 || hasActiveSessions
                    ? "#334155"
                    : "linear-gradient(135deg, #62ff2e 0%, #3ad90b 100%)",
                color:
                  profiles.length === 0 || hasActiveSessions
                    ? "#94a3b8"
                    : "#051402",
                fontSize: "13px",
                fontWeight: 900,
                cursor:
                  busy || profiles.length === 0 || hasActiveSessions
                    ? "not-allowed"
                    : "pointer",
                boxShadow:
                  profiles.length === 0 || hasActiveSessions
                    ? "none"
                    : "0 0 18px rgba(82, 242, 29, 0.35)",
              }}
            >
              {hasActiveSessions
                ? "Feche a janela aberta antes de iniciar"
                : "🚀 Iniciar Ciclo 4G Agora"}
            </button>
          </div>

          {/* Seleção manual de perfis quando scope === 'custom' */}
          {scope === "custom" && (
            <div
              style={{
                display: "flex",
                flexWrap: "wrap",
                gap: "8px",
                padding: "8px 10px",
                borderRadius: "8px",
                background: "#0c1116",
              }}
            >
              {profiles.map((p) => {
                const checked = customIds.includes(p.id);
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => toggleCustomProfile(p.id)}
                    style={{
                      padding: "5px 10px",
                      borderRadius: "7px",
                      border: checked
                        ? "1px solid #52f21d"
                        : "1px solid rgba(255,255,255,0.12)",
                      background: checked
                        ? "rgba(82, 242, 29, 0.16)"
                        : "rgba(255,255,255,0.03)",
                      color: checked ? "#52f21d" : "#94a3b8",
                      fontSize: "11px",
                      fontWeight: 700,
                      cursor: "pointer",
                    }}
                  >
                    {checked ? "✓ " : "+ "}
                    {p.displayName}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* =================================================================== */}
      {/* TELA 2: CICLO EM EXECUÇÃO (FILA + RADAR MODO AVIÃO + AÇÃO ÚNICA)    */}
      {/* =================================================================== */}
      {cycle.stage !== "idle" && (
        <div style={{ display: "grid", gap: "11px" }}>
          {/* Trilha Horizontal da Fila de Perfis */}
          <div
            style={{
              display: "flex",
              gap: "8px",
              overflowX: "auto",
              paddingBottom: "4px",
            }}
          >
            {cycle.queue.map((item) => {
              const isCurr = item.status === "current";
              const isDone = item.status === "completed";
              const isSkip = item.status === "skipped";
              return (
                <div
                  key={item.profileId}
                  style={{
                    flexShrink: 0,
                    padding: "6px 11px",
                    borderRadius: "8px",
                    border: isCurr
                      ? "1.5px solid #52f21d"
                      : isDone
                        ? "1px solid rgba(82, 242, 29, 0.38)"
                        : "1px solid rgba(255,255,255,0.08)",
                    background: isCurr
                      ? "rgba(82, 242, 29, 0.14)"
                      : isDone
                        ? "rgba(20, 83, 45, 0.32)"
                        : "#0e141b",
                    display: "flex",
                    alignItems: "center",
                    gap: "7px",
                    fontSize: "11px",
                  }}
                >
                  <span
                    style={{
                      width: "8px",
                      height: "8px",
                      borderRadius: "50%",
                      background: item.colorHex,
                    }}
                  />
                  <strong
                    style={{
                      color: isCurr
                        ? "#ffffff"
                        : isDone
                          ? "#bbf7d0"
                          : "#94a3b8",
                    }}
                  >
                    #{item.position} {item.displayName}
                  </strong>
                  <span
                    style={{
                      fontSize: "10px",
                      fontWeight: 800,
                      color: isDone
                        ? "#52f21d"
                        : isSkip
                          ? "#f59e0b"
                          : isCurr
                            ? "#38bdf8"
                            : "#64748b",
                    }}
                  >
                    {isDone
                      ? `✓ ${item.assignedIpv4 ?? "OK"}`
                      : isSkip
                        ? "PULADO"
                        : isCurr
                          ? "VEZ ATUAL"
                          : "FILA"}
                  </span>
                </div>
              );
            })}
          </div>

          {/* Aviso de Dupla Rede simultânea (Wi-Fi + 4G) caso detectado no Windows */}
          {cycle.lastProbe?.simultaneousLanWifiDetected && (
            <div
              style={{
                padding: "8px 12px",
                borderRadius: "8px",
                background: "rgba(120, 53, 15, 0.45)",
                border: "1px solid #f59e0b",
                color: "#fde68a",
                fontSize: "11.5px",
                fontWeight: 600,
              }}
            >
              ⚠ <strong>Dupla placa de rede ativa detectada:</strong>{" "}
              {cycle.lastProbe.adapterSummary}. Desconecte o Wi-Fi/Cabo do PC
              para o Windows não cair na internet fixa durante o Modo Avião!
            </div>
          )}

          {/* Painel Central de Telemetria IP Anterior -> Novo IP 4G */}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(185px, 1fr))",
              gap: "10px",
              background: "#0b1015",
              border: "1px solid rgba(255,255,255,0.07)",
              borderRadius: "10px",
              padding: "10px 13px",
            }}
          >
            <div>
              <div style={{ fontSize: "10px", color: "#64748b" }}>
                IP da Conta Anterior
              </div>
              <div
                style={{
                  fontSize: "13px",
                  fontWeight: 800,
                  color: "#94a3b8",
                  marginTop: "2px",
                }}
              >
                {cycle.previousIpv4 ?? "— (1ª conta do ciclo)"}
              </div>
            </div>

            <div>
              <div style={{ fontSize: "10px", color: "#64748b" }}>
                IP 4G Atual Sondado
              </div>
              <div
                style={{
                  fontSize: "13px",
                  fontWeight: 800,
                  color: isOfflineInAirplane
                    ? "#f59e0b"
                    : cycle.approvedIpv4
                      ? "#52f21d"
                      : "#f8fafc",
                  marginTop: "2px",
                }}
              >
                {isOfflineInAirplane
                  ? "✈ MODO AVIÃO (Sem Sinal)"
                  : cycle.lastProbe?.ipv4 ?? "Sondando..."}
              </div>
            </div>

            <div>
              <div style={{ fontSize: "10px", color: "#64748b" }}>
                Prefixo IPv6 (/64) & DNS
              </div>
              <div
                style={{
                  fontSize: "12px",
                  fontWeight: 700,
                  color: "#cbd5e1",
                  marginTop: "2px",
                }}
              >
                {cycle.lastProbe?.ipv6Prefix64
                  ? `${cycle.lastProbe.ipv6Prefix64}::/64`
                  : "Somente IPv4 CGNAT"}{" "}
                {cycle.dnsFlushed && (
                  <span style={{ color: "#52f21d", fontWeight: 800 }}>
                    • DNS Limpo ✓
                  </span>
                )}
              </div>
            </div>

            <div>
              <div style={{ fontSize: "10px", color: "#64748b" }}>
                Progresso da Fila
              </div>
              <div
                style={{
                  fontSize: "13px",
                  fontWeight: 800,
                  color: "#f8fafc",
                  marginTop: "2px",
                }}
              >
                {cycle.completedCount} / {cycle.totalCount} postados
              </div>
            </div>
          </div>

          {/* Barra de Progresso de 15s quando o celular está em Modo Avião (Offline) */}
          {isOfflineInAirplane && (
            <div
              style={{
                padding: "10px 14px",
                borderRadius: "9px",
                background:
                  cycle.offlineSecondsObserved >= holdTarget
                    ? "rgba(20, 83, 45, 0.45)"
                    : "rgba(120, 53, 15, 0.4)",
                border:
                  cycle.offlineSecondsObserved >= holdTarget
                    ? "1px solid #52f21d"
                    : "1px solid #f59e0b",
                display: "grid",
                gap: "6px",
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  fontSize: "12px",
                  fontWeight: 800,
                  color:
                    cycle.offlineSecondsObserved >= holdTarget
                      ? "#86efac"
                      : "#fde68a",
                }}
              >
                <span>
                  {cycle.offlineSecondsObserved >= holdTarget
                    ? "✅ Tempo de antena concluído! Pode DESLIGAR o Modo Avião no celular."
                    : "✈ Modo Avião detectado! Aguarde o contador para renovar o IP na torre..."}
                </span>
                <span>
                  {cycle.offlineSecondsObserved}s / {holdTarget}s
                </span>
              </div>
              <div
                style={{
                  height: "7px",
                  borderRadius: "999px",
                  background: "rgba(0,0,0,0.45)",
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    width: `${holdPct}%`,
                    height: "100%",
                    background:
                      cycle.offlineSecondsObserved >= holdTarget
                        ? "#52f21d"
                        : "#f59e0b",
                    transition: "width 0.4s ease",
                  }}
                />
              </div>
            </div>
          )}

          {/* Dica Contextual Samsung S24+ durante Rotação de Modo Avião */}
          {cycle.stage === "awaiting_airplane_rotation" && (
            <div
              style={{
                padding: "8px 12px",
                borderRadius: "8px",
                background: "rgba(15, 23, 38, 0.85)",
                border: "1px solid rgba(56, 189, 248, 0.28)",
                color: "#cbd5e1",
                fontSize: "11.5px",
              }}
            >
              📱 <strong style={{ color: "#7dd3fc" }}>Hotspot {resolvedHotspotLabel}:</strong>{" "}
              Ao desligar o Modo Avião após os {holdTarget}s, confirme que o{" "}
              <strong style={{ color: "#f8fafc" }}>Roteador Wi-Fi</strong> do
              celular esteja ligado — o painel reconecta sozinho em{" "}
              <strong style={{ color: "#86efac" }}>{resolvedHotspotLabel}</strong>{" "}
              com o cabo Ethernet e os Wi-Fis de casa travados!
            </div>
          )}

          {/* Motivo de Bloqueio Fail-Closed (IP repetido ou IP residencial) */}
          {cycle.rejectionReason && !isOfflineInAirplane && (
            <div
              style={{
                padding: "9px 12px",
                borderRadius: "9px",
                background: "rgba(127, 29, 29, 0.42)",
                border: "1px solid rgba(239, 68, 68, 0.65)",
                color: "#fecaca",
                fontSize: "12px",
                fontWeight: 600,
              }}
            >
              {cycle.rejectionReason}
            </div>
          )}

          {/* BARRA DE COMANDO POR ESTÁGIO */}
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "10px",
            }}
          >
            <span style={{ fontSize: "12px", color: "#94a3b8" }}>
              {cycle.statusDetail}
            </span>

            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
              {/* ESTÁGIO A: AGUARDANDO MODO AVIÃO */}
              {cycle.stage === "awaiting_airplane_rotation" && (
                <>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onProbeCycleManual()}
                    style={{
                      padding: "9px 14px",
                      borderRadius: "8px",
                      border: "1px solid rgba(255,255,255,0.18)",
                      background: "#18222d",
                      color: "#e2e8f0",
                      fontSize: "12px",
                      fontWeight: 800,
                      cursor: busy ? "wait" : "pointer",
                    }}
                  >
                    🔄 Verificar Novo IP Agora
                  </button>

                  <button
                    type="button"
                    disabled={busy}
                    title="Se o celular Android estiver no cabo USB com Depuração USB ligada, o painel liga/desliga o Modo Avião por 15s sozinho"
                    onClick={() => void onRotateViaAdb()}
                    style={{
                      padding: "9px 15px",
                      borderRadius: "8px",
                      border: cycle.adbAvailable
                        ? "1px solid #52f21d"
                        : "1px solid rgba(56, 189, 248, 0.4)",
                      background: cycle.adbAvailable
                        ? "rgba(82, 242, 29, 0.18)"
                        : "rgba(14, 116, 144, 0.28)",
                      color: cycle.adbAvailable ? "#52f21d" : "#7dd3fc",
                      fontSize: "12px",
                      fontWeight: 800,
                      cursor: busy ? "wait" : "pointer",
                    }}
                  >
                    {busy
                      ? "⏳ Girando Modo Avião..."
                      : `⚡ Girar Modo Avião via USB (${holdTarget}s)`}
                  </button>

                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onSkipCurrent()}
                    style={{
                      padding: "9px 12px",
                      borderRadius: "8px",
                      border: "1px solid rgba(255,255,255,0.12)",
                      background: "transparent",
                      color: "#94a3b8",
                      fontSize: "11px",
                      fontWeight: 700,
                      cursor: "pointer",
                    }}
                  >
                    Pular Conta
                  </button>
                </>
              )}

              {/* ESTÁGIO B: NOVO IP CONFIRMADO -> PRONTO PARA ABRIR */}
              {cycle.stage === "ready_to_open" && currentQueueItem && (
                <>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onSkipCurrent()}
                    style={{
                      padding: "9px 12px",
                      borderRadius: "8px",
                      border: "1px solid rgba(255,255,255,0.12)",
                      background: "transparent",
                      color: "#94a3b8",
                      fontSize: "11px",
                      fontWeight: 700,
                      cursor: "pointer",
                    }}
                  >
                    Pular
                  </button>

                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onOpenCurrent()}
                    style={{
                      padding: "10px 20px",
                      borderRadius: "9px",
                      border: "none",
                      background:
                        "linear-gradient(135deg, #62ff2e 0%, #3ad90b 100%)",
                      color: "#051402",
                      fontSize: "13px",
                      fontWeight: 900,
                      cursor: busy ? "wait" : "pointer",
                      boxShadow: "0 0 22px rgba(82, 242, 29, 0.45)",
                    }}
                  >
                    ▶ Abrir #{currentQueueItem.position}{" "}
                    {currentQueueItem.displayName} (IP {cycle.approvedIpv4})
                  </button>
                </>
              )}

              {/* ESTÁGIO C: NAVEGADOR ABERTO POSTANDO VÍDEO */}
              {cycle.stage === "in_profile_session" && currentQueueItem && (
                <>
                  {!hasActiveSessions && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void onOpenCurrent()}
                      style={{
                        padding: "9px 14px",
                        borderRadius: "8px",
                        border: "1px solid #38bdf8",
                        background: "rgba(56, 189, 248, 0.16)",
                        color: "#7dd3fc",
                        fontSize: "12px",
                        fontWeight: 800,
                        cursor: "pointer",
                      }}
                    >
                      ▶ Reabrir Janela (mesmo IP)
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onCompleteCurrent()}
                    style={{
                      padding: "10px 20px",
                      borderRadius: "9px",
                      border: "none",
                      background:
                        "linear-gradient(135deg, #38bdf8 0%, #0284c7 100%)",
                      color: "#04131d",
                      fontSize: "13px",
                      fontWeight: 900,
                      cursor: busy ? "wait" : "pointer",
                      boxShadow: "0 0 20px rgba(56, 189, 248, 0.35)",
                    }}
                  >
                    ✓ Vídeo Postado — Fechar Conta & Trocar IP 4G
                  </button>
                </>
              )}

              {/* ESTÁGIO D: CICLO FINALIZADO */}
              {cycle.stage === "completed" && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void onStopCycle()}
                  style={{
                    padding: "9px 18px",
                    borderRadius: "8px",
                    border: "none",
                    background: "#52f21d",
                    color: "#051402",
                    fontSize: "12px",
                    fontWeight: 900,
                    cursor: "pointer",
                  }}
                >
                  Concluir & Limpar Painel
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
