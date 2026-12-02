import React, { useState } from "react";
import {
  AccountProfileDto,
  ActiveSessionDto,
  formatGroupLabel,
} from "../lib/api";

export interface TelemetryBottomRowProps {
  profiles: AccountProfileDto[];
  activeSessions: ActiveSessionDto[];
  selectedProfile: AccountProfileDto | null;
  selectedSession?: ActiveSessionDto;
  networkReachable: boolean;
  onOpenSelected: () => void;
  onCloseSelected: () => void;
  onOpenCleanVideoModal: () => void;
  onOpenStagingFolder: () => void;
  onOpenEditModal: () => void;
}

function RadialGauge({
  percent,
  color,
  title,
  valueLabel,
}: {
  percent: number;
  color: string;
  title: string;
  valueLabel: string;
}): React.JSX.Element {
  const clamped = Math.max(0, Math.min(100, percent));
  const r = 15;
  const c = 2 * Math.PI * r;
  const offset = c - (clamped / 100) * c;

  return (
    <div
      style={{
        background: "#171f27",
        border: "1px solid rgba(255,255,255,0.06)",
        borderRadius: "9px",
        padding: "8px 10px",
        display: "flex",
        alignItems: "center",
        gap: "9px",
      }}
    >
      <svg width="38" height="38" viewBox="0 0 38 38" style={{ flexShrink: 0 }}>
        <circle
          cx="19"
          cy="19"
          r={r}
          fill="none"
          stroke="rgba(255,255,255,0.08)"
          strokeWidth="3.2"
        />
        <circle
          cx="19"
          cy="19"
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="3.2"
          strokeDasharray={c}
          strokeDashoffset={offset}
          strokeLinecap="round"
          transform="rotate(-90 19 19)"
        />
      </svg>
      <div style={{ minWidth: 0 }}>
        <div
          style={{
            fontSize: "10px",
            color: "#94a3b8",
            whiteSpace: "nowrap",
            overflow: "hidden",
            textOverflow: "ellipsis",
          }}
        >
          {title}
        </div>
        <div
          style={{
            fontSize: "13px",
            fontWeight: 800,
            color: "#f8fafc",
            marginTop: "2px",
          }}
        >
          {valueLabel}
        </div>
      </div>
    </div>
  );
}

export function TelemetryBottomRow({
  profiles,
  activeSessions,
  selectedProfile,
  selectedSession,
  networkReachable,
  onOpenSelected,
  onCloseSelected,
  onOpenCleanVideoModal,
  onOpenStagingFolder,
  onOpenEditModal,
}: TelemetryBottomRowProps): React.JSX.Element {
  const [rangeTab, setRangeTab] = useState<"6h" | "12h" | "1d" | "7d" | "30d">(
    "7d"
  );

  const countA = profiles.filter((p) => p.groupId === "net-a").length;
  const countB = profiles.filter((p) => p.groupId === "net-b").length;
  const countC = profiles.filter((p) => p.groupId === "net-c").length;

  const selectedDay = selectedProfile?.warmupDay ?? 1;
  const isRunning = Boolean(selectedSession);

  return (
    <div className="cyber-bottom-grid">
      {/* 1. Indicadores de Operação (espelha 'Production Indicators') */}
      <section className="cyber-panel" aria-label="Indicadores de Isolamento">
        <div className="cyber-panel-header">
          <div className="cyber-panel-title-wrap">
            <span className="cyber-lime-badge">❖</span>
            <h2 className="cyber-panel-title">Indicadores de Operação</h2>
          </div>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
            gap: "8px",
          }}
        >
          <RadialGauge
            percent={(profiles.length / 15) * 100}
            color="#52f21d"
            title="Perfis Criados"
            valueLabel={`${profiles.length} / 15`}
          />
          <RadialGauge
            percent={
              profiles.length > 0
                ? (activeSessions.length / profiles.length) * 100
                : 0
            }
            color="#eab308"
            title="Janelas Abertas"
            valueLabel={`${activeSessions.length} Ativas`}
          />
          <RadialGauge
            percent={100}
            color="#38bdf8"
            title="Isolamento ACL"
            valueLabel="100 %"
          />
          <RadialGauge
            percent={(countA / 5) * 100}
            color="#3b82f6"
            title="Line 01 (Local)"
            valueLabel={`${countA} / 5`}
          />
          <RadialGauge
            percent={(countB / 5) * 100}
            color="#52f21d"
            title="Line 02 (Proxy)"
            valueLabel={`${countB} / 5`}
          />
          <RadialGauge
            percent={networkReachable ? 100 : 15}
            color={networkReachable ? "#10b981" : "#ef4444"}
            title="Saúde de Rede"
            valueLabel={networkReachable ? "Verificada" : "Pendente"}
          />
        </div>
        {countC > 0 && (
          <div style={{ fontSize: "10px", color: "#64748b", marginTop: "6px" }}>
            Line 03: {countC}/5 perfis configurados
          </div>
        )}
      </section>

      {/* 2. Curva de Aquecimento & Consistência (espelha 'Work Flow Time Curve List') */}
      <section className="cyber-panel" aria-label="Curva de Aquecimento">
        <div className="cyber-panel-header">
          <div className="cyber-panel-title-wrap">
            <span className="cyber-lime-badge">📈</span>
            <h2 className="cyber-panel-title">Curva de Aquecimento & Ritmo</h2>
          </div>

          <div style={{ display: "flex", gap: "4px" }}>
            {(["6h", "12h", "1d", "7d", "30d"] as const).map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRangeTab(r)}
                style={{
                  padding: "2px 7px",
                  fontSize: "10px",
                  fontWeight: 700,
                  borderRadius: "5px",
                  border: "none",
                  cursor: "pointer",
                  background:
                    rangeTab === r
                      ? "rgba(255,255,255,0.16)"
                      : "rgba(255,255,255,0.04)",
                  color: rangeTab === r ? "#ffffff" : "#64748b",
                }}
              >
                {r}
              </button>
            ))}
          </div>
        </div>

        <div style={{ position: "relative", height: "112px" }}>
          <svg
            viewBox="0 0 420 105"
            width="100%"
            height="100%"
            preserveAspectRatio="none"
          >
            <defs>
              <linearGradient id="limeAreaGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#52f21d" stopOpacity="0.48" />
                <stop offset="100%" stopColor="#52f21d" stopOpacity="0.03" />
              </linearGradient>
            </defs>

            {/* Linhas horizontais sutis */}
            <line
              x1="0"
              y1="25"
              x2="420"
              y2="25"
              stroke="rgba(255,255,255,0.05)"
              strokeWidth="1"
            />
            <line
              x1="0"
              y1="55"
              x2="420"
              y2="55"
              stroke="rgba(255,255,255,0.05)"
              strokeWidth="1"
            />
            <line
              x1="0"
              y1="85"
              x2="420"
              y2="85"
              stroke="rgba(255,255,255,0.05)"
              strokeWidth="1"
            />

            {/* Área preenchida verde neon */}
            <path
              d="M0,62 L35,44 L75,48 L115,34 L155,40 L195,28 L235,36 L275,24 L315,32 L360,20 L420,26 L420,96 L0,96 Z"
              fill="url(#limeAreaGrad)"
            />
            <path
              d="M0,62 L35,44 L75,48 L115,34 L155,40 L195,28 L235,36 L275,24 L315,32 L360,20 L420,26"
              fill="none"
              stroke="#5ef728"
              strokeWidth="2.2"
            />

            {/* Linha vertical tracejada de foco */}
            <line
              x1="195"
              y1="10"
              x2="195"
              y2="96"
              stroke="#e2e8f0"
              strokeDasharray="3 3"
              strokeWidth="1.2"
            />
            <circle cx="195" cy="28" r="4" fill="#52f21d" />

            {/* Barrinhas inferiores tipo equalizador */}
            {Array.from({ length: 34 }).map((_, i) => (
              <rect
                key={i}
                x={8 + i * 12}
                y={92 - ((i * 7 + selectedDay) % 7)}
                width="3"
                height={4 + ((i * 7 + selectedDay) % 7)}
                rx="1"
                fill="#52f21d"
                opacity="0.7"
              />
            ))}
          </svg>

          {/* Callout flutuante igual à referência */}
          <div
            style={{
              position: "absolute",
              left: "47%",
              top: "24px",
              background: "rgba(20, 38, 18, 0.92)",
              border: "1px solid rgba(82, 242, 29, 0.45)",
              borderRadius: "7px",
              padding: "5px 10px",
              fontSize: "11px",
              pointerEvents: "none",
            }}
          >
            <div style={{ fontWeight: 800, color: "#f8fafc" }}>
              {selectedProfile
                ? `Dia ${selectedProfile.warmupDay} • ${selectedProfile.phase.toUpperCase()}`
                : "Selecione um perfil"}
            </div>
            <div style={{ fontSize: "10px", color: "#86efac" }}>
              {selectedProfile
                ? selectedProfile.displayName
                : "3 Linhas Isoladas"}
            </div>
          </div>
        </div>
      </section>

      {/* 3. Estrutura & Ações do Perfil Selecionado (espelha 'Structure Overview') */}
      <section className="cyber-panel" aria-label="Estrutura do Perfil">
        <div className="cyber-panel-header">
          <div className="cyber-panel-title-wrap">
            <span className="cyber-lime-badge">⑂</span>
            <h2 className="cyber-panel-title">Estrutura & Ações Rápidas</h2>
          </div>
        </div>

        {selectedProfile ? (
          <div>
            {/* Mini diagrama de 3 nós conectados */}
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "8px",
                marginBottom: "12px",
              }}
            >
              <div style={{ display: "flex", flexDirection: "column", gap: "8px", flex: 1 }}>
                <div
                  style={{
                    background: "#19222b",
                    border: "1px solid rgba(59,130,246,0.35)",
                    borderRadius: "7px",
                    padding: "6px 9px",
                    fontSize: "11px",
                    fontWeight: 700,
                  }}
                >
                  <span style={{ color: "#60a5fa", marginRight: "5px" }}>1</span>
                  Pasta ACL #{selectedProfile.slotInCohort + 1}
                </div>
                <div
                  style={{
                    background: "#19222b",
                    border: "1px solid rgba(234,179,8,0.35)",
                    borderRadius: "7px",
                    padding: "6px 9px",
                    fontSize: "11px",
                    fontWeight: 700,
                  }}
                >
                  <span style={{ color: "#facc15", marginRight: "5px" }}>2</span>
                  {formatGroupLabel(selectedProfile.groupId).split("—")[0]}
                </div>
              </div>

              <div style={{ color: "#52f21d", fontWeight: 900, fontSize: "16px" }}>
                ⟶
              </div>

              <div
                style={{
                  flex: 1,
                  background: isRunning
                    ? "rgba(82, 242, 29, 0.16)"
                    : "#19222b",
                  border: `1px solid ${
                    isRunning ? "#52f21d" : "rgba(255,255,255,0.12)"
                  }`,
                  borderRadius: "8px",
                  padding: "10px",
                  textAlign: "center",
                  fontSize: "11px",
                  fontWeight: 800,
                }}
              >
                <div style={{ color: isRunning ? "#52f21d" : "#cbd5e1" }}>
                  {isRunning
                    ? `PID ${selectedSession?.pid}`
                    : "Chrome Isolado"}
                </div>
                <div style={{ fontSize: "10px", color: "#94a3b8", marginTop: "2px" }}>
                  {isRunning ? "Sessão Aberta" : "Pronto"}
                </div>
              </div>
            </div>

            {/* Ações diretas do perfil selecionado */}
            <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
              {!isRunning ? (
                <button
                  type="button"
                  onClick={onOpenSelected}
                  style={{
                    flex: 1,
                    padding: "7px 10px",
                    borderRadius: "7px",
                    border: "none",
                    background: "#52f21d",
                    color: "#061402",
                    fontWeight: 900,
                    fontSize: "12px",
                    cursor: "pointer",
                  }}
                >
                  ▶ Abrir Perfil
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onCloseSelected}
                  style={{
                    flex: 1,
                    padding: "7px 10px",
                    borderRadius: "7px",
                    border: "none",
                    background: "#ef4444",
                    color: "#ffffff",
                    fontWeight: 800,
                    fontSize: "12px",
                    cursor: "pointer",
                  }}
                >
                  ⏹ Fechar
                </button>
              )}

              <button
                type="button"
                onClick={onOpenCleanVideoModal}
                title="Limpar metadados de vídeo com FFmpeg"
                style={{
                  padding: "7px 9px",
                  borderRadius: "7px",
                  border: "1px solid rgba(255,255,255,0.12)",
                  background: "#18212a",
                  color: "#e2e8f0",
                  fontSize: "11px",
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                🎬 Vídeo
              </button>

              <button
                type="button"
                onClick={onOpenStagingFolder}
                title="Abrir pasta de vídeos limpos"
                style={{
                  padding: "7px 9px",
                  borderRadius: "7px",
                  border: "1px solid rgba(255,255,255,0.12)",
                  background: "#18212a",
                  color: "#e2e8f0",
                  fontSize: "11px",
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                📂 Pasta
              </button>

              <button
                type="button"
                onClick={onOpenEditModal}
                title="Editar conta / anotações"
                style={{
                  padding: "7px 9px",
                  borderRadius: "7px",
                  border: "1px solid rgba(255,255,255,0.12)",
                  background: "#18212a",
                  color: "#e2e8f0",
                  fontSize: "11px",
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                ✏ Editar
              </button>
            </div>
          </div>
        ) : (
          <div style={{ fontSize: "12px", color: "#64748b", paddingTop: "12px" }}>
            Crie ou clique em uma caixinha nas linhas acima para ver sua estrutura e abrir o navegador isolado.
          </div>
        )}
      </section>
    </div>
  );
}
