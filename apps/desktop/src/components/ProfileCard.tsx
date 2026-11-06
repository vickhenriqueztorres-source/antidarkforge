import React, { useState } from "react";
import {
  BuildParityGateDto,
  canOpenProfile,
  canUploadMediaInPhase,
  DesktopProfileDto,
  NetworkHealthDto,
} from "../lib/api";
import { NetworkStatus } from "./NetworkStatus";

export interface ProfileCardProps {
  profile: DesktopProfileDto;
  networkHealth: NetworkHealthDto;
  parityGate: BuildParityGateDto;
  onOpenProfile: (profileId: string) => void;
  onStopProfile: (profileId: string) => void;
  onUploadStagingMedia: (profileId: string, stagingAssetId: string) => void;
}

/**
 * Cartao de operacao de perfil no App Desktop (SP-11, SP-11-R2 e SP-11-R3):
 * - Mostra estado, fase (novo/aquecendo/ativo/resfriando), persona e allowlist.
 * - Mostra estado da trava de paridade da build (R-PAR-07) e desabilita abertura de perfil real quando a paridade nao e verde.
 * - Desabilita envio de video em 'novo' e 'resfriando' (R-LIF-02) e so oferece arquivos do staging saneado do proprio perfil (R-MED-01).
 * - Exige confirmacao explicita para acoes destrutivas (R-SHT-03).
 */
export function ProfileCard({
  profile,
  networkHealth,
  parityGate,
  onOpenProfile,
  onStopProfile,
  onUploadStagingMedia,
}: ProfileCardProps): React.JSX.Element {
  const [confirmingStop, setConfirmingStop] = useState<boolean>(false);
  const [selectedStagingId, setSelectedStagingId] = useState<string>(
    profile.stagingAssets[0]?.id ?? ""
  );

  const openCheck = canOpenProfile(profile, networkHealth, parityGate);
  const uploadAllowed =
    canUploadMediaInPhase(profile.phase) && profile.stagingAssets.length > 0;

  return (
    <article
      aria-label={`Perfil ${profile.name}`}
      style={{
        border: "1px solid #374151",
        borderRadius: "8px",
        padding: "16px",
        marginBottom: "16px",
        backgroundColor: "#ffffff",
        color: "#111827",
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "12px",
        }}
      >
        <div>
          <h2 style={{ margin: 0, fontSize: "18px" }}>
            {profile.name}{" "}
            <span style={{ fontSize: "13px", fontWeight: 500 }}>
              [{profile.isSynthetic ? "SYNTHETIC (R-PAR-06)" : "REAL"}]
            </span>
          </h2>
          <div style={{ fontSize: "13px", color: "#374151" }}>
            Cohort: {profile.cohortKey} | Host: {profile.hostId} | Canal:{" "}
            {profile.channelId ?? "Nao vinculado"} | Fase:{" "}
            <strong>{profile.phase.toUpperCase()}</strong> | Allowlist:{" "}
            {profile.allowlistMode}
          </div>
        </div>
        <div style={{ fontWeight: 700 }}>Status: {profile.status.toUpperCase()}</div>
      </header>

      <div
        role="region"
        aria-label="Trava de paridade da build (ALT-003 R-PAR-07)"
        style={{
          padding: "10px",
          marginBottom: "12px",
          borderRadius: "6px",
          border: "1px solid",
          borderColor: parityGate.parityStatus === "green" ? "#14532d" : "#7f1d1d",
          backgroundColor: parityGate.parityStatus === "green" ? "#f0fdf4" : "#fef2f2",
        }}
      >
        <div style={{ fontWeight: 700 }}>
          Trava de Paridade (R-PAR-07): {parityGate.gateState.toUpperCase()} | Paridade:{" "}
          {parityGate.parityStatus.toUpperCase()} | Caminho:{" "}
          {parityGate.identityPath === "fork_a"
            ? "Caminho A — Fork Corrigido (D-19)"
            : "Caminho B — Terceiro"}
        </div>
        <div style={{ fontSize: "13px", marginTop: "4px" }}>
          X-Client-Data (D-20): {parityGate.xClientDataStatus} | Diferencas bloqueantes:{" "}
          {parityGate.diffs.length}
        </div>
      </div>

      <NetworkStatus health={networkHealth} />

      <section
        aria-label="Persona do perfil"
        style={{
          padding: "10px",
          backgroundColor: "#f9fafb",
          border: "1px solid #d1d5db",
          borderRadius: "6px",
          marginBottom: "12px",
          fontSize: "13px",
        }}
      >
        <strong>Persona fixa (R-PER-01):</strong> Janela {profile.persona.activityWindow} ({profile.persona.timezone}) | Padrao de arquivo:{" "}
        <code>{profile.persona.filenamePattern}</code> | Exportacao:{" "}
        {profile.persona.exportProfileLabel}
      </section>

      <div style={{ display: "flex", gap: "12px", alignItems: "center", flexWrap: "wrap" }}>
        <button
          type="button"
          disabled={!openCheck.allowed}
          onClick={() => onOpenProfile(profile.id)}
          aria-disabled={!openCheck.allowed}
          title={openCheck.reason}
          style={{
            padding: "8px 14px",
            fontWeight: 600,
            backgroundColor: openCheck.allowed ? "#1d4ed8" : "#9ca3af",
            color: "#ffffff",
            border: "none",
            borderRadius: "4px",
            cursor: openCheck.allowed ? "pointer" : "not-allowed",
          }}
        >
          Abrir perfil
        </button>

        {!confirmingStop ? (
          <button
            type="button"
            onClick={() => setConfirmingStop(true)}
            style={{
              padding: "8px 14px",
              fontWeight: 600,
              backgroundColor: "#b91c1c",
              color: "#ffffff",
              border: "none",
              borderRadius: "4px",
              cursor: "pointer",
            }}
          >
            Encerrar sessao
          </button>
        ) : (
          <div role="alertdialog" aria-label="Confirmar encerramento da sessao">
            <span style={{ marginRight: "8px", fontWeight: 600 }}>
              Confirmar encerramento (R-SHT-03)?
            </span>
            <button
              type="button"
              onClick={() => {
                setConfirmingStop(false);
                onStopProfile(profile.id);
              }}
              style={{ marginRight: "6px", padding: "6px 10px" }}
            >
              Confirmar
            </button>
            <button
              type="button"
              onClick={() => setConfirmingStop(false)}
              style={{ padding: "6px 10px" }}
            >
              Cancelar
            </button>
          </div>
        )}

        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          <label htmlFor={`staging-select-${profile.id}`} style={{ fontSize: "13px", fontWeight: 600 }}>
            Staging saneado (R-MED-01):
          </label>
          <select
            id={`staging-select-${profile.id}`}
            value={selectedStagingId}
            onChange={(e) => setSelectedStagingId(e.target.value)}
            disabled={!uploadAllowed}
          >
            {profile.stagingAssets.map((asset) => (
              <option key={asset.id} value={asset.id}>
                {asset.sanitizedFilename}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!uploadAllowed}
            aria-disabled={!uploadAllowed}
            onClick={() => onUploadStagingMedia(profile.id, selectedStagingId)}
            style={{
              padding: "8px 14px",
              fontWeight: 600,
              backgroundColor: uploadAllowed ? "#15803d" : "#9ca3af",
              color: "#ffffff",
              border: "none",
              borderRadius: "4px",
              cursor: uploadAllowed ? "pointer" : "not-allowed",
            }}
          >
            Enviar video (staging)
          </button>
        </div>
      </div>

      {!openCheck.allowed && (
        <p style={{ marginTop: "8px", marginBottom: 0, fontSize: "13px", color: "#991b1b", fontWeight: 600 }}>
          Bloqueio de abertura: {openCheck.reason}
        </p>
      )}
    </article>
  );
}
