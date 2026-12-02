import React from "react";
import { AccountProfileDto, ActiveSessionDto } from "../lib/api";

export interface IsometricSlotMapProps {
  profiles: AccountProfileDto[];
  activeSessions: Map<string, ActiveSessionDto>;
  selectedProfileId: string | null;
  onSelectProfile: (profileId: string) => void;
}

const GROUPS = ["net-a", "net-b", "net-c"] as const;

/**
 * Mapa Isométrico 3D de Slots (canto médio-direito, inspirado no card 'Map' com bloco 3D verde neon).
 */
export function IsometricSlotMap({
  profiles,
  activeSessions,
  selectedProfileId,
  onSelectProfile,
}: IsometricSlotMapProps): React.JSX.Element {
  return (
    <section className="cyber-panel" aria-label="Mapa 3D de Slots">
      <div className="cyber-panel-header">
        <div className="cyber-panel-title-wrap">
          <span className="cyber-lime-badge">⬡</span>
          <h2 className="cyber-panel-title">Mapa 3D de Perfis</h2>
        </div>
        <span style={{ fontSize: "11px", color: "#64748b" }}>3×5 Slots</span>
      </div>

      <div
        style={{
          position: "relative",
          height: "178px",
          background:
            "radial-gradient(circle at 50% 55%, rgba(82, 242, 29, 0.1) 0%, rgba(10, 14, 18, 0.95) 75%)",
          borderRadius: "10px",
          border: "1px solid rgba(255,255,255,0.06)",
          overflow: "hidden",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        {/* Grade Isométrica 3D */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(5, 36px)",
            gridTemplateRows: "repeat(3, 34px)",
            gap: "8px",
            transform: "rotateX(56deg) rotateZ(-38deg)",
            transformStyle: "preserve-3d",
          }}
        >
          {GROUPS.map((groupId, rowIdx) => {
            const groupProfs = profiles.filter((p) => p.groupId === groupId);
            return Array.from({ length: 5 }).map((_, colIdx) => {
              const prof = groupProfs[colIdx];
              const isSelected = Boolean(prof && prof.id === selectedProfileId);
              const isRunning = Boolean(prof && activeSessions.has(prof.id));
              const highlighted = isSelected || isRunning;

              return (
                <div
                  key={`${groupId}-${colIdx}`}
                  onClick={() => {
                    if (prof) onSelectProfile(prof.id);
                  }}
                  title={
                    prof
                      ? `${prof.displayName} (Line ${rowIdx + 1})`
                      : `Line ${rowIdx + 1} • Slot livre`
                  }
                  style={{
                    position: "relative",
                    width: "36px",
                    height: "34px",
                    borderRadius: "5px",
                    cursor: prof ? "pointer" : "default",
                    background: highlighted
                      ? "linear-gradient(135deg, #65ff30 0%, #3bd60c 100%)"
                      : prof
                        ? "linear-gradient(135deg, #273340 0%, #1a232c 100%)"
                        : "rgba(25, 34, 43, 0.42)",
                    border: highlighted
                      ? "1.5px solid #a3ff78"
                      : prof
                        ? `1px solid ${prof.colorHex}88`
                        : "1px dashed rgba(148,163,184,0.16)",
                    transform: highlighted
                      ? "translate3d(-4px, -6px, 12px)"
                      : "none",
                    boxShadow: highlighted
                      ? "4px 6px 0 #1f6e06, 0 0 18px rgba(82, 242, 29, 0.65)"
                      : prof
                        ? "2px 3px 0 #0c1116"
                        : "none",
                    transition: "all 0.2s ease",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    fontSize: "9px",
                    fontWeight: 900,
                    color: highlighted ? "#051402" : "#94a3b8",
                  }}
                >
                  {prof ? `P${prof.slotInCohort + 1}` : ""}
                </div>
              );
            });
          })}
        </div>

        {/* Legenda flutuante nos cantos */}
        <div
          style={{
            position: "absolute",
            left: "10px",
            bottom: "8px",
            fontSize: "10px",
            color: "#94a3b8",
          }}
        >
          <span style={{ color: "#52f21d", fontWeight: 800 }}>■</span> Selecionado / Ativo
        </div>
      </div>
    </section>
  );
}
