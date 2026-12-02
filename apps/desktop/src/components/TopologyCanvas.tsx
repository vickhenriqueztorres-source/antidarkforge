import React, { useState } from "react";
import {
  AccountProfileDto,
  ActiveSessionDto,
  CycleStatusDto,
  GroupProxyConfigDto,
  Net4GSwitchStatusDto,
  NetworkGroupId,
} from "../lib/api";
import { AntidetectLogo } from "./AntidetectLogo";

export interface TopologyCanvasProps {
  profiles: AccountProfileDto[];
  activeSessions: Map<string, ActiveSessionDto>;
  groupProxies: Record<string, GroupProxyConfigDto>;
  groupLastIp: Record<string, string>;
  cycle?: CycleStatusDto | null;
  net4g?: Net4GSwitchStatusDto | null;
  selectedProfileId: string | null;
  zoneFilter: "all" | NetworkGroupId;
  busy: boolean;
  onSelectProfile: (profileId: string) => void;
  onOpenProfile: (profileId: string) => void;
  onCloseProfile: (profileId: string) => void;
  onRequestAddInLine: (groupId: NetworkGroupId) => void;
  onRequestEditLineProxy: (groupId: NetworkGroupId) => void;
  onToggleCycleDrawer?: () => void;
  onQuickToggleNet4G?: () => void;
}

const LINES: ReadonlyArray<{
  groupId: NetworkGroupId;
  shortName: string;
  lineNum: string;
}> = [
  { groupId: "net-a", shortName: "Line 1", lineNum: "01" },
  { groupId: "net-b", shortName: "Line 2", lineNum: "02" },
  { groupId: "net-c", shortName: "Line 3", lineNum: "03" },
];

export function TopologyCanvas({
  profiles,
  activeSessions,
  groupProxies,
  groupLastIp,
  cycle,
  net4g,
  selectedProfileId,
  zoneFilter,
  busy,
  onSelectProfile,
  onOpenProfile,
  onCloseProfile,
  onRequestAddInLine,
  onRequestEditLineProxy,
  onToggleCycleDrawer,
  onQuickToggleNet4G,
}: TopologyCanvasProps): React.JSX.Element {
  const [viewMode, setViewMode] = useState<"top" | "3d">("top");
  const [zoom, setZoom] = useState<number>(1);

  const hasOpenBrowser = activeSessions.size > 0;
  const net4gEngaged = Boolean(net4g?.active || net4g?.recoveryPending);
  const net4gTargetLabel =
    net4g?.connectedWifiSsid ??
    net4g?.resolvedTargetProfile ??
    net4g?.preferredWifiQuery ??
    "S24+";

  const visibleLines =
    zoneFilter === "all"
      ? LINES
      : LINES.filter((l) => l.groupId === zoneFilter);

  return (
    <section
      aria-label="Topologia das Linhas de Perfis"
      style={{
        position: "relative",
        background:
          "radial-gradient(circle at 50% 45%, rgba(26, 37, 48, 0.55) 0%, rgba(12, 17, 22, 0.92) 85%)",
        border: "1px solid rgba(255, 255, 255, 0.08)",
        borderRadius: "14px",
        padding: "16px 18px 20px",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        overflow: "hidden",
      }}
    >
      {/* Controles Superiores do Canvas (Top View | 3D View) */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "10px",
          zIndex: 4,
          flexWrap: "wrap",
          gap: "8px",
        }}
      >
        <div style={{ fontSize: "12px", color: "#94a3b8" }}>
          Clique em uma caixinha para inspecionar • Clique em{" "}
          <strong style={{ color: "#52f21d" }}>▶</strong> para entrar no perfil isolado
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
          {onQuickToggleNet4G && (
            <button
              type="button"
              disabled={busy || hasOpenBrowser}
              title={
                hasOpenBrowser
                  ? "Feche as janelas abertas antes de alternar o cabo Ethernet / Wi-Fi 4G."
                  : net4gEngaged
                    ? "Clique para desligar o Modo 4G e religar o cabo Ethernet"
                    : `Clique para desligar o cabo Ethernet e conectar no Wi-Fi '${net4gTargetLabel}'`
              }
              onClick={onQuickToggleNet4G}
              style={{
                padding: "5px 13px",
                fontSize: "11px",
                fontWeight: 800,
                borderRadius: "999px",
                border: net4gEngaged
                  ? net4g?.connectedToTargetHotspot
                    ? "1px solid #52f21d"
                    : "1px solid #f59e0b"
                  : "1px solid rgba(56, 189, 248, 0.45)",
                background: net4gEngaged
                  ? net4g?.connectedToTargetHotspot
                    ? "rgba(20, 83, 45, 0.55)"
                    : "rgba(120, 53, 15, 0.45)"
                  : "rgba(14, 116, 144, 0.2)",
                color:
                  busy || hasOpenBrowser
                    ? "#64748b"
                    : net4gEngaged
                      ? net4g?.connectedToTargetHotspot
                        ? "#86efac"
                        : "#fde68a"
                      : "#7dd3fc",
                cursor: busy || hasOpenBrowser ? "not-allowed" : "pointer",
                boxShadow:
                  net4gEngaged && net4g?.connectedToTargetHotspot
                    ? "0 0 14px rgba(82, 242, 29, 0.25)"
                    : "none",
              }}
            >
              {net4gEngaged
                ? net4g?.connectedToTargetHotspot
                  ? `🔌 Cabo OFF • ${net4gTargetLabel} ✓`
                  : `⏳ Cabo OFF • Aguardando ${net4gTargetLabel}`
                : `📡 Ligar 4G (${net4gTargetLabel})`}
            </button>
          )}

          {onToggleCycleDrawer && (
            <button
              type="button"
              onClick={onToggleCycleDrawer}
              style={{
                padding: "5px 13px",
                fontSize: "11px",
                fontWeight: 800,
                borderRadius: "999px",
                border:
                  cycle && cycle.stage !== "idle"
                    ? "1px solid #52f21d"
                    : "1px solid rgba(82, 242, 29, 0.4)",
                background:
                  cycle && cycle.stage !== "idle"
                    ? "rgba(82, 242, 29, 0.22)"
                    : "rgba(82, 242, 29, 0.08)",
                color: "#52f21d",
                cursor: "pointer",
                boxShadow:
                  cycle && cycle.stage !== "idle"
                    ? "0 0 14px rgba(82, 242, 29, 0.28)"
                    : "none",
              }}
            >
              📶 {cycle && cycle.stage !== "idle" ? "Ciclo 4G Ativo" : "Modo Ciclo 4G"}
            </button>
          )}

          <div
            style={{
              display: "inline-flex",
              background: "#0d1318",
              border: "1px solid rgba(255,255,255,0.12)",
              borderRadius: "999px",
              padding: "3px",
            }}
          >
          <button
            type="button"
            onClick={() => setViewMode("top")}
            style={{
              padding: "5px 14px",
              fontSize: "11px",
              fontWeight: 700,
              borderRadius: "999px",
              border: "none",
              cursor: "pointer",
              background:
                viewMode === "top"
                  ? "rgba(255, 255, 255, 0.14)"
                  : "transparent",
              color: viewMode === "top" ? "#ffffff" : "#64748b",
            }}
          >
            Top View
          </button>
          <button
            type="button"
            onClick={() => setViewMode("3d")}
            style={{
              padding: "5px 14px",
              fontSize: "11px",
              fontWeight: 700,
              borderRadius: "999px",
              border: "none",
              cursor: "pointer",
              background:
                viewMode === "3d"
                  ? "rgba(82, 242, 29, 0.2)"
                  : "transparent",
              color: viewMode === "3d" ? "#52f21d" : "#64748b",
            }}
          >
            3D View
          </button>
          </div>
        </div>
      </div>

      {/* Área das 3 Linhas Conectadas */}
      <div
        style={{
          flex: 1,
          display: "flex",
          alignItems: "center",
          overflowX: "auto",
          padding: "12px 4px 18px",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "stretch",
            width: "100%",
            transform:
              viewMode === "3d"
                ? `scale(${zoom}) perspective(1100px) rotateX(18deg) rotateZ(-2deg)`
                : `scale(${zoom})`,
            transformOrigin: "left center",
            transition: "transform 0.28s ease",
          }}
        >
          {/* Coletor / Manifold Esquerdo (igual à imagem de referência) */}
          {visibleLines.length > 1 && (
            <div
              aria-hidden="true"
              style={{
                width: "68px",
                flexShrink: 0,
                display: "flex",
                flexDirection: "column",
                justifyContent: "space-around",
                alignItems: "center",
                position: "relative",
                marginRight: "6px",
              }}
            >
              <div
                style={{
                  position: "absolute",
                  left: "0",
                  top: "50%",
                  width: "22px",
                  height: "2px",
                  background: "rgba(148,163,184,0.28)",
                }}
              />
              <div
                style={{
                  width: "16px",
                  height: "78%",
                  background: "linear-gradient(180deg, #1b242d, #12181f)",
                  border: "1px solid rgba(255,255,255,0.09)",
                  borderRadius: "8px",
                  boxShadow: "inset 0 0 10px rgba(0,0,0,0.6)",
                }}
              />
            </div>
          )}

          {/* As 3 Linhas Horizontais (Line 1, Line 2, Line 3) */}
          <div
            style={{
              flex: 1,
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-around",
              gap: "24px",
            }}
          >
            {visibleLines.map((line) => {
              const lineProfiles = profiles.filter(
                (p) => p.groupId === line.groupId
              );
              const proxyCfg = groupProxies[line.groupId];
              const lastIp = groupLastIp[line.groupId];
              const isProxyConfigured =
                proxyCfg && proxyCfg.mode !== "system" && proxyCfg.hostPort;

              return (
                <div
                  key={line.groupId}
                  style={{
                    position: "relative",
                    display: "flex",
                    alignItems: "center",
                    gap: "12px",
                    padding: "8px 10px",
                    borderRadius: "12px",
                    background: "rgba(15, 21, 27, 0.52)",
                    border: "1px solid rgba(255, 255, 255, 0.04)",
                  }}
                >
                  {/* Trilho horizontal luminoso por trás das caixinhas */}
                  <div
                    aria-hidden="true"
                    style={{
                      position: "absolute",
                      left: "110px",
                      right: "18px",
                      top: "50%",
                      height: "2px",
                      background:
                        "linear-gradient(90deg, rgba(82,242,29,0.35), rgba(148,163,184,0.18))",
                      zIndex: 0,
                    }}
                  />

                  {/* Cabeçalho da Linha (Line 1 / Proxy Status) */}
                  <div
                    style={{
                      width: "108px",
                      flexShrink: 0,
                      zIndex: 2,
                      display: "flex",
                      flexDirection: "column",
                      gap: "4px",
                    }}
                  >
                    <div
                      style={{
                        fontSize: "12px",
                        fontWeight: 800,
                        color: "#cbd5e1",
                        display: "flex",
                        alignItems: "center",
                        gap: "6px",
                      }}
                    >
                      <span
                        style={{
                          width: "7px",
                          height: "7px",
                          borderRadius: "50%",
                          background: isProxyConfigured ? "#52f21d" : "#38bdf8",
                          boxShadow: isProxyConfigured
                            ? "0 0 8px #52f21d"
                            : "0 0 8px #38bdf8",
                        }}
                      />
                      {line.shortName}
                    </div>

                    <button
                      type="button"
                      onClick={() => onRequestEditLineProxy(line.groupId)}
                      title="Configurar Proxy / Saída desta Linha"
                      style={{
                        textAlign: "left",
                        background: "rgba(255,255,255,0.04)",
                        border: "1px solid rgba(255,255,255,0.1)",
                        borderRadius: "6px",
                        padding: "3px 7px",
                        color: isProxyConfigured ? "#86efac" : "#94a3b8",
                        fontSize: "10px",
                        fontWeight: 600,
                        cursor: "pointer",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {isProxyConfigured
                        ? `${proxyCfg.mode.toUpperCase()} • ${proxyCfg.hostPort}`
                        : lastIp
                          ? `IP ${lastIp}`
                          : "Rede Local / Configurar"}
                    </button>
                  </div>

                  {/* Caixinhas de Perfil na Linha (até 5 por linha) */}
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "18px",
                      zIndex: 2,
                      flexWrap: "nowrap",
                    }}
                  >
                    {lineProfiles.map((prof, idxInLine) => {
                      const sess = activeSessions.get(prof.id);
                      const isRunning = Boolean(sess);
                      const isSelected = selectedProfileId === prof.id;
                      const queueEntry =
                        cycle && cycle.stage !== "idle"
                          ? cycle.queue.find((q) => q.profileId === prof.id)
                          : undefined;

                      let badgeLabel = isRunning ? "ONLINE" : `D${prof.warmupDay}`;
                      let badgeColor = isRunning ? "#52f21d" : "#64748b";
                      if (queueEntry) {
                        if (queueEntry.status === "completed") {
                          badgeLabel = "✓ POSTADO";
                          badgeColor = "#52f21d";
                        } else if (queueEntry.status === "skipped") {
                          badgeLabel = "PULADO";
                          badgeColor = "#f59e0b";
                        } else if (queueEntry.status === "current") {
                          if (cycle?.stage === "awaiting_airplane_rotation") {
                            badgeLabel = "✈ GIRAR 4G";
                            badgeColor = "#f59e0b";
                          } else if (cycle?.stage === "ready_to_open") {
                            badgeLabel = "● PRONTO 4G";
                            badgeColor = "#52f21d";
                          } else {
                            badgeLabel = "🎬 POSTANDO";
                            badgeColor = "#38bdf8";
                          }
                        } else {
                          badgeLabel = `FILA #${queueEntry.position}`;
                          badgeColor = "#94a3b8";
                        }
                      }

                      return (
                        <div
                          key={prof.id}
                          onClick={() => onSelectProfile(prof.id)}
                          className={[
                            "cyber-node",
                            isSelected ? "selected" : "",
                            isRunning ? "running" : "",
                            viewMode === "3d" ? "view-3d" : "",
                          ]
                            .filter(Boolean)
                            .join(" ")}
                        >
                          <span className="cyber-port-dot left" />
                          <span className="cyber-port-dot right" />

                          {/* Brilho colorido no topo da caixinha */}
                          <div
                            style={{
                              position: "absolute",
                              top: 0,
                              left: "10px",
                              right: "10px",
                              height: "2.5px",
                              borderRadius: "2px",
                              background: prof.colorHex,
                              boxShadow: `0 0 10px ${prof.colorHex}`,
                            }}
                          />

                          {/* Linha superior: Logo Antidetect do Perfil + Nome + Botão Play/Stop */}
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: "6px",
                              marginTop: "2px",
                            }}
                          >
                            <div
                              style={{
                                display: "flex",
                                alignItems: "center",
                                gap: "6px",
                                minWidth: 0,
                              }}
                            >
                              <AntidetectLogo
                                color={prof.colorHex}
                                size={20}
                                glow={isRunning || isSelected}
                              />
                              <span
                                title={`#${idxInLine + 1} • ${prof.displayName}`}
                                style={{
                                  fontSize: "12px",
                                  fontWeight: 700,
                                  color: "#f8fafc",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {prof.displayName}
                              </span>
                            </div>

                            <button
                              type="button"
                              disabled={busy}
                              title={
                                isRunning
                                  ? "Fechar navegador deste perfil"
                                  : "Entrar neste perfil (abrir navegador isolado)"
                              }
                              onClick={(e) => {
                                e.stopPropagation();
                                onSelectProfile(prof.id);
                                if (isRunning) {
                                  onCloseProfile(prof.id);
                                } else {
                                  onOpenProfile(prof.id);
                                }
                              }}
                              style={{
                                width: "22px",
                                height: "22px",
                                borderRadius: "6px",
                                border: "none",
                                background: isRunning
                                  ? "#ef4444"
                                  : "rgba(82, 242, 29, 0.18)",
                                color: isRunning ? "#ffffff" : "#52f21d",
                                fontSize: "10px",
                                fontWeight: 900,
                                display: "inline-flex",
                                alignItems: "center",
                                justifyContent: "center",
                                cursor: busy ? "wait" : "pointer",
                                flexShrink: 0,
                              }}
                            >
                              {isRunning ? "■" : "▶"}
                            </button>
                          </div>

                          {/* Sub-pílula inferior igual a 'Line / 01' da referência */}
                          <div
                            style={{
                              marginTop: "8px",
                              background: "#0e1318",
                              border: "1px solid rgba(255,255,255,0.06)",
                              borderRadius: "5px",
                              padding: "3px 7px",
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              fontSize: "10px",
                            }}
                          >
                            <span style={{ color: "#94a3b8", fontWeight: 600 }}>
                              Line /{" "}
                              <strong style={{ color: "#e2e8f0" }}>
                                {line.lineNum}
                              </strong>
                            </span>
                            <span
                              style={{
                                color: badgeColor,
                                fontWeight: 800,
                              }}
                            >
                              {badgeLabel}
                            </span>
                          </div>
                        </div>
                      );
                    })}

                    {/* Slot Fantasma '+ Novo Perfil' se a linha tiver menos de 5 perfis */}
                    {lineProfiles.length < 5 && (
                      <button
                        type="button"
                        className="cyber-ghost-slot"
                        onClick={() => onRequestAddInLine(line.groupId)}
                      >
                        <span style={{ fontSize: "16px", lineHeight: 1 }}>
                          +
                        </span>
                        <span>
                          Novo Perfil ({lineProfiles.length}/5)
                        </span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Botões Inferiores de Zoom (+ / -) idênticos à referência */}
      <div
        style={{
          display: "flex",
          justifyContent: "flex-end",
          gap: "8px",
          zIndex: 4,
        }}
      >
        <button
          type="button"
          title="Aumentar zoom"
          onClick={() => setZoom((z) => Math.min(1.15, Number((z + 0.05).toFixed(2))))}
          style={{
            width: "30px",
            height: "30px",
            borderRadius: "8px",
            border: "1px solid rgba(255,255,255,0.12)",
            background: "#161e26",
            color: "#e2e8f0",
            fontWeight: 800,
            cursor: "pointer",
          }}
        >
          +
        </button>
        <button
          type="button"
          title="Reduzir zoom"
          onClick={() => setZoom((z) => Math.max(0.85, Number((z - 0.05).toFixed(2))))}
          style={{
            width: "30px",
            height: "30px",
            borderRadius: "8px",
            border: "1px solid rgba(255,255,255,0.12)",
            background: "#161e26",
            color: "#e2e8f0",
            fontWeight: 800,
            cursor: "pointer",
          }}
        >
          −
        </button>
      </div>
    </section>
  );
}
