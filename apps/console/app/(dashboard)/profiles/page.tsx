import React from "react";
import {
  canOpenProfileWithParityGate,
  canPerformAdminOverride,
  canPerformWriteAction,
  canUploadInPhase,
  getConsoleSnapshot,
  type UserRole,
} from "@/lib/api";

export default function ProfilesPage({
  searchParams,
}: {
  searchParams?: { role?: string; selected?: string };
}): React.JSX.Element {
  const role: UserRole =
    searchParams?.role === "viewer" || searchParams?.role === "operator"
      ? searchParams.role
      : "admin";
  const canWrite = canPerformWriteAction(role);
  const isAdmin = canPerformAdminOverride(role);
  const { profiles, parityReport } = getConsoleSnapshot();

  return (
    <main
      style={{
        fontFamily: "system-ui, -apple-system, sans-serif",
        backgroundColor: "#020617",
        color: "#f8fafc",
        minHeight: "100vh",
        padding: "24px",
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderBottom: "1px solid #1e293b",
          paddingBottom: "16px",
          marginBottom: "24px",
        }}
      >
        <div>
          <h1 style={{ margin: 0, fontSize: "20px", fontWeight: 700 }}>
            Perfis — Fases, Personas, Staging e Trava R-PAR-07
          </h1>
          <div style={{ fontSize: "12px", color: "#94a3b8", marginTop: "4px" }}>
            Papel RBAC: <strong>{role.toUpperCase()}</strong>{" "}
            {!canWrite && "(Viewer: acoes de escrita ocultas — R-SEC-10)"}
          </div>
        </div>
        <nav style={{ display: "flex", gap: "12px", fontSize: "13px" }}>
          <a href={`/?role=${role}`} style={{ color: "#cbd5e1" }}>
            Visao Geral
          </a>
          <a href={`/profiles?role=${role}`} style={{ color: "#38bdf8" }}>
            Perfis
          </a>
          <a href={`/network?role=${role}`} style={{ color: "#cbd5e1" }}>
            Rede & Allowlist
          </a>
          <a href={`/audit?role=${role}`} style={{ color: "#cbd5e1" }}>
            Integridade da Auditoria
          </a>
        </nav>
      </header>

      <div style={{ display: "grid", gap: "16px" }}>
        {profiles.map((p) => {
          const openDecision = canOpenProfileWithParityGate(p, parityReport);
          const uploadAllowed = canUploadInPhase(p.phase);

          return (
            <article
              key={p.id}
              style={{
                border: "1px solid #1e293b",
                backgroundColor: "#0f172a",
                borderRadius: "8px",
                padding: "16px",
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: "10px",
                }}
              >
                <div>
                  <strong style={{ fontSize: "16px" }}>{p.label}</strong>{" "}
                  <span
                    style={{
                      fontSize: "11px",
                      padding: "2px 6px",
                      borderRadius: "4px",
                      backgroundColor: p.isSynthetic ? "#1e3a8a" : "#312e81",
                      marginLeft: "8px",
                    }}
                  >
                    {p.isSynthetic ? "SINTETICO" : "CONTA REAL"}
                  </span>
                </div>
                <span
                  style={{
                    fontSize: "12px",
                    fontWeight: 700,
                    padding: "2px 8px",
                    borderRadius: "4px",
                    backgroundColor: "#1e293b",
                  }}
                >
                  FASE: {p.phase.toUpperCase()} | HOST: {p.hostId} (Imutavel
                  R-ISO-02)
                </span>
              </div>

              <div
                style={{
                  fontSize: "12px",
                  color: "#cbd5e1",
                  marginBottom: "10px",
                }}
              >
                Canal: <code>{p.channelId}</code> | Grupo de Rede:{" "}
                <code>{p.groupId}</code> | Automacao:{" "}
                <code>{p.automationEnabled ? "ON" : "OFF (R-MAN-01)"}</code>
              </div>

              <div
                style={{
                  backgroundColor: "#020617",
                  border: "1px solid #1e293b",
                  borderRadius: "6px",
                  padding: "10px",
                  fontSize: "12px",
                  marginBottom: "10px",
                }}
              >
                <strong>Persona ({p.persona.personaId}):</strong> Janela{" "}
                {p.persona.activeWindowLabel} | Sessao mediana:{" "}
                {p.persona.sessionMedianMin} min | Cadencia:{" "}
                {p.persona.uploadsPerWeekMin}–{p.persona.uploadsPerWeekMax}{" "}
                uploads/sem | Editor: {p.persona.editorTool}
              </div>

              <div
                style={{
                  fontSize: "12px",
                  marginBottom: "12px",
                  color: "#94a3b8",
                }}
              >
                Checklist da Sessao: IP[{p.checklist.ipVerified ? "OK" : "PEND"}]
                {" | "}Grupo[{p.checklist.groupVerified ? "OK" : "PEND"}]{" | "}
                Fase[{p.checklist.phaseVerified ? "OK" : "PEND"}]{" | "}Midia[
                {p.checklist.mediaSanitized ? "OK" : "PEND"}]{" | "}Paridade[
                {p.checklist.parityGateGreen ? "VERDE" : "BLOQUEADA (R-PAR-07)"}
                ]
              </div>

              {!openDecision.allowed && (
                <div
                  style={{
                    fontSize: "12px",
                    color: "#fca5a5",
                    backgroundColor: "#450a0a",
                    border: "1px solid #991b1b",
                    borderRadius: "4px",
                    padding: "8px",
                    marginBottom: "12px",
                  }}
                >
                  {openDecision.reason}
                </div>
              )}

              {canWrite ? (
                <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
                  <button
                    type="button"
                    disabled={!openDecision.allowed}
                    style={{
                      padding: "6px 12px",
                      fontSize: "12px",
                      fontWeight: 600,
                      borderRadius: "4px",
                      border: "none",
                      backgroundColor: openDecision.allowed
                        ? "#2563eb"
                        : "#334155",
                      color: openDecision.allowed ? "#ffffff" : "#94a3b8",
                      cursor: openDecision.allowed ? "pointer" : "not-allowed",
                    }}
                  >
                    {openDecision.allowed
                      ? "Abrir Sessao"
                      : "Bloqueado (R-PAR-07)"}
                  </button>
                  <button
                    type="button"
                    disabled={!uploadAllowed}
                    style={{
                      padding: "6px 12px",
                      fontSize: "12px",
                      fontWeight: 600,
                      borderRadius: "4px",
                      border: "1px solid #475569",
                      backgroundColor: uploadAllowed ? "#0f172a" : "#1e293b",
                      color: uploadAllowed ? "#e2e8f0" : "#64748b",
                      cursor: uploadAllowed ? "pointer" : "not-allowed",
                    }}
                  >
                    {uploadAllowed
                      ? "Staging de Midia (Sanitizador SP-16)"
                      : `Upload Desabilitado na Fase '${p.phase}'`}
                  </button>
                  {isAdmin && (
                    <button
                      type="button"
                      style={{
                        padding: "6px 12px",
                        fontSize: "12px",
                        fontWeight: 600,
                        borderRadius: "4px",
                        border: "1px solid #7c2d12",
                        backgroundColor: "#431407",
                        color: "#fdba74",
                      }}
                    >
                      Admin Override (Exige Motivo Auditado)
                    </button>
                  )}
                </div>
              ) : (
                <div style={{ fontSize: "12px", color: "#64748b" }}>
                  Visualizacao somente leitura (R-SEC-10: nenhuma acao de
                  escrita disponivel para viewer).
                </div>
              )}
            </article>
          );
        })}
      </div>
    </main>
  );
}
