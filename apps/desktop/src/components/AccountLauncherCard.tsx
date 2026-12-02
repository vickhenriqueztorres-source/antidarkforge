import React, { useState } from "react";
import {
  AccountProfileDto,
  ActiveSessionDto,
  CleanVideoResultDto,
  formatGroupLabel,
  LifecyclePhase,
  PROFILE_COLOR_SWATCHES,
  UpdateAccountProfileDto,
} from "../lib/api";
import { AntidetectLogo } from "./AntidetectLogo";

export interface AccountLauncherCardProps {
  profile: AccountProfileDto;
  activeSession?: ActiveSessionDto;
  busy: boolean;
  onOpen: (profileId: string, forceSameIp?: boolean) => Promise<void>;
  onClose: (profileId: string) => Promise<void>;
  onAdvanceDay: (profileId: string) => Promise<void>;
  onOpenStaging: (profileId: string) => Promise<void>;
  onCleanVideo: (
    profileId: string,
    sourcePath: string
  ) => Promise<CleanVideoResultDto>;
  onSaveEdit: (
    profileId: string,
    payload: UpdateAccountProfileDto
  ) => Promise<void>;
  onDelete: (profileId: string) => Promise<void>;
}

function phaseBadgeText(phase: LifecyclePhase, day: number): {
  title: string;
  hint: string;
  bg: string;
  fg: string;
} {
  switch (phase) {
    case "novo":
      return {
        title: `Aquecimento Inicial — Dia ${day}/14`,
        hint: "Apenas assistir vídeos e navegar no nicho (não envie vídeos ainda)",
        bg: "#fef3c7",
        fg: "#92400e",
      };
    case "aquecendo":
      return {
        title: `Aquecendo — Dia ${day}/35`,
        hint: "Liberado configurar canal e publicar até 1 vídeo limpo por semana",
        bg: "#e0f2fe",
        fg: "#075985",
      };
    case "ativo":
      return {
        title: `Canal Ativo — Dia ${day}`,
        hint: "Liberado para publicação normal usando a pasta limpa deste perfil",
        bg: "#dcfce7",
        fg: "#166534",
      };
    case "resfriando":
      return {
        title: `Resfriando — Dia ${day}`,
        hint: "Pausa preventiva de uploads por 7 dias",
        bg: "#fee2e2",
        fg: "#991b1b",
      };
  }
}

export function AccountLauncherCard({
  profile,
  activeSession,
  busy,
  onOpen,
  onClose,
  onAdvanceDay,
  onOpenStaging,
  onCleanVideo,
  onSaveEdit,
  onDelete,
}: AccountLauncherCardProps): React.JSX.Element {
  const [showVideoPanel, setShowVideoPanel] = useState(false);
  const [videoPathInput, setVideoPathInput] = useState("");
  const [videoCleanResult, setVideoCleanResult] =
    useState<CleanVideoResultDto | null>(null);
  const [videoCleaning, setVideoCleaning] = useState(false);

  const [editing, setEditing] = useState(false);
  const [editName, setEditName] = useState(profile.displayName);
  const [editEmail, setEditEmail] = useState(profile.googleEmailHint);
  const [editPhone, setEditPhone] = useState(profile.recoveryPhoneHint);
  const [editChannel, setEditChannel] = useState(profile.channelHandle);
  const [editColor, setEditColor] = useState(profile.colorHex);
  const [editPhase, setEditPhase] = useState<LifecyclePhase>(profile.phase);
  const [editNotes, setEditNotes] = useState(profile.notes);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [copiedEmail, setCopiedEmail] = useState(false);

  const isRunning = Boolean(activeSession);
  const phaseInfo = phaseBadgeText(profile.phase, profile.warmupDay);

  const handleCopyEmail = () => {
    if (!profile.googleEmailHint) return;
    void navigator.clipboard?.writeText(profile.googleEmailHint);
    setCopiedEmail(true);
    setTimeout(() => setCopiedEmail(false), 1800);
  };

  const handleRunVideoClean = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!videoPathInput.trim()) return;
    setVideoCleaning(true);
    setVideoCleanResult(null);
    try {
      const res = await onCleanVideo(profile.id, videoPathInput);
      setVideoCleanResult(res);
      setVideoPathInput("");
    } finally {
      setVideoCleaning(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    await onSaveEdit(profile.id, {
      displayName: editName,
      googleEmailHint: editEmail,
      recoveryPhoneHint: editPhone,
      channelHandle: editChannel,
      colorHex: editColor,
      phase: editPhase,
      notes: editNotes,
    });
    setEditing(false);
  };

  return (
    <article
      style={{
        display: "flex",
        backgroundColor: "#ffffff",
        border: isRunning ? `2px solid #16a34a` : "1px solid #cbd5e1",
        borderRadius: "12px",
        overflow: "hidden",
        boxShadow: isRunning
          ? "0 4px 14px rgba(22, 163, 74, 0.16)"
          : "0 1px 3px rgba(15, 23, 42, 0.06)",
      }}
    >
      {/* Faixa lateral colorida exclusiva da conta */}
      <div
        style={{
          width: "10px",
          backgroundColor: profile.colorHex,
          flexShrink: 0,
        }}
      />

      <div style={{ padding: "16px 18px", flex: 1, minWidth: 0 }}>
        {/* Cabeçalho do Cartão */}
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "flex-start",
            gap: "12px",
            marginBottom: "12px",
            flexWrap: "wrap",
          }}
        >
          <div>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "8px",
                flexWrap: "wrap",
              }}
            >
              <AntidetectLogo
                color={profile.colorHex}
                size={28}
                glow={isRunning}
              />
              <span
                style={{
                  backgroundColor: profile.colorHex,
                  color: "#ffffff",
                  fontWeight: 800,
                  fontSize: "12px",
                  padding: "2px 8px",
                  borderRadius: "999px",
                }}
              >
                #{String(profile.slotInCohort + 1).padStart(2, "0")}
              </span>
              <h3
                style={{
                  margin: 0,
                  fontSize: "18px",
                  fontWeight: 800,
                  color: "#0f172a",
                }}
              >
                {profile.displayName}
              </h3>
              <span
                style={{
                  fontSize: "12px",
                  fontWeight: 700,
                  backgroundColor: "#f1f5f9",
                  color: "#334155",
                  border: "1px solid #cbd5e1",
                  padding: "2px 8px",
                  borderRadius: "6px",
                }}
              >
                {formatGroupLabel(profile.groupId)}
              </span>
            </div>
          </div>

          <div
            style={{
              padding: "4px 10px",
              borderRadius: "999px",
              fontSize: "12px",
              fontWeight: 800,
              backgroundColor: isRunning ? "#dcfce7" : "#f1f5f9",
              color: isRunning ? "#15803d" : "#475569",
              border: `1px solid ${isRunning ? "#86efac" : "#cbd5e1"}`,
            }}
          >
            {isRunning
              ? `🟢 JANELA ABERTA (PID ${activeSession?.pid})`
              : "⚪ FECHADO"}
          </div>
        </div>

        {/* Grade de Identificação da Conta (Anti-Confusão) */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))",
            gap: "10px",
            backgroundColor: "#f8fafc",
            border: "1px solid #e2e8f0",
            borderRadius: "8px",
            padding: "10px 12px",
            marginBottom: "12px",
            fontSize: "13px",
          }}
        >
          <div>
            <div style={{ color: "#64748b", fontSize: "11px", fontWeight: 700 }}>
              CONTA GOOGLE (E-MAIL)
            </div>
            <div
              style={{
                fontWeight: 700,
                color: "#0f172a",
                display: "flex",
                alignItems: "center",
                gap: "6px",
                marginTop: "2px",
              }}
            >
              <span style={{ wordBreak: "break-all" }}>
                {profile.googleEmailHint || "Não anotado"}
              </span>
              {profile.googleEmailHint && (
                <button
                  type="button"
                  onClick={handleCopyEmail}
                  style={{
                    fontSize: "11px",
                    padding: "1px 6px",
                    borderRadius: "4px",
                    border: "1px solid #cbd5e1",
                    backgroundColor: "#ffffff",
                    cursor: "pointer",
                  }}
                >
                  {copiedEmail ? "Copiado!" : "Copiar"}
                </button>
              )}
            </div>
          </div>

          <div>
            <div style={{ color: "#64748b", fontSize: "11px", fontWeight: 700 }}>
              CHIP / RECUPERAÇÃO
            </div>
            <div style={{ fontWeight: 700, color: "#0f172a", marginTop: "2px" }}>
              {profile.recoveryPhoneHint || "Não anotado"}
            </div>
          </div>

          <div>
            <div style={{ color: "#64748b", fontSize: "11px", fontWeight: 700 }}>
              CANAL YOUTUBE
            </div>
            <div style={{ fontWeight: 700, color: "#0f172a", marginTop: "2px" }}>
              {profile.channelHandle || "Ainda não criado"}
            </div>
          </div>

          <div>
            <div style={{ color: "#64748b", fontSize: "11px", fontWeight: 700 }}>
              ÚLTIMO IP NESTA CONTA
            </div>
            <div style={{ fontWeight: 700, color: "#0f172a", marginTop: "2px" }}>
              {activeSession?.egressIp ?? profile.lastEgressIp ?? "Nunca aberta"}
            </div>
          </div>
        </div>

        {/* Faixa de Fase / Aquecimento */}
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: "10px",
            backgroundColor: phaseInfo.bg,
            color: phaseInfo.fg,
            padding: "8px 12px",
            borderRadius: "8px",
            marginBottom: "12px",
            fontSize: "12px",
            flexWrap: "wrap",
          }}
        >
          <div>
            <strong>{phaseInfo.title}:</strong> {phaseInfo.hint}
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void onAdvanceDay(profile.id)}
            style={{
              padding: "4px 10px",
              fontSize: "12px",
              fontWeight: 700,
              borderRadius: "6px",
              border: "1px solid rgba(0,0,0,0.18)",
              backgroundColor: "rgba(255,255,255,0.8)",
              color: phaseInfo.fg,
              cursor: busy ? "wait" : "pointer",
            }}
          >
            +1 Dia Concluído
          </button>
        </div>

        {profile.analytics && (
          <div
            style={{
              fontSize: "12px",
              color: "#0f172a",
              marginBottom: "12px",
              backgroundColor: "#f0fdf4",
              border: "1px solid #bbf7d0",
              padding: "8px 12px",
              borderRadius: "8px",
              display: "flex",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: "8px",
            }}
          >
            <div>
              <strong>📊 Analytics:</strong>{" "}
              {profile.analytics.subscribers != null
                ? `${profile.analytics.subscribers.toLocaleString("pt-BR")} inscritos`
                : "Inscritos —"}{" "}
              •{" "}
              {profile.analytics.views28d != null
                ? `${profile.analytics.views28d.toLocaleString("pt-BR")} views (28d)`
                : profile.analytics.totalViews != null
                  ? `${profile.analytics.totalViews.toLocaleString("pt-BR")} views totais`
                  : "Views —"}
              {profile.analytics.latestVideo && (
                <>
                  {" | "}
                  <strong>🎬 Último vídeo:</strong>{" "}
                  {profile.analytics.latestVideo.title} (
                  {profile.analytics.latestVideo.views?.toLocaleString("pt-BR") ?? "—"} views
                  {profile.analytics.latestVideo.ctrPercent != null
                    ? `, CTR ${profile.analytics.latestVideo.ctrPercent}%`
                    : ""}
                  {profile.analytics.latestVideo.avgViewDuration
                    ? `, Ret. ${profile.analytics.latestVideo.avgViewDuration}`
                    : ""}
                  )
                </>
              )}
            </div>
            <div style={{ fontSize: "11px", color: "#15803d", fontWeight: 700 }}>
              {profile.analytics.lastSupabaseSyncStatus === "ok"
                ? "☁ Supabase OK"
                : `Fonte: ${profile.analytics.source}`}
            </div>
          </div>
        )}

        {profile.notes && !editing && (
          <div
            style={{
              fontSize: "12px",
              color: "#475569",
              marginBottom: "12px",
              backgroundColor: "#f8fafc",
              padding: "6px 10px",
              borderRadius: "6px",
              borderLeft: `3px solid ${profile.colorHex}`,
            }}
          >
            <strong>Nota:</strong> {profile.notes}
          </div>
        )}

        {/* Botões Principais de Ação */}
        <div
          style={{
            display: "flex",
            gap: "8px",
            flexWrap: "wrap",
            alignItems: "center",
          }}
        >
          {!isRunning ? (
            <button
              type="button"
              disabled={busy}
              onClick={() => void onOpen(profile.id, false)}
              style={{
                padding: "10px 18px",
                fontSize: "14px",
                fontWeight: 800,
                backgroundColor: profile.colorHex,
                color: "#ffffff",
                border: "none",
                borderRadius: "8px",
                cursor: busy ? "wait" : "pointer",
              }}
            >
              ▶ Entrar no Perfil (Abrir Navegador)
            </button>
          ) : (
            <button
              type="button"
              disabled={busy}
              onClick={() => void onClose(profile.id)}
              style={{
                padding: "10px 18px",
                fontSize: "14px",
                fontWeight: 800,
                backgroundColor: "#dc2626",
                color: "#ffffff",
                border: "none",
                borderRadius: "8px",
                cursor: busy ? "wait" : "pointer",
              }}
            >
              ⏹ Fechar Navegador com Segurança
            </button>
          )}

          <button
            type="button"
            onClick={() => setShowVideoPanel((v) => !v)}
            style={{
              padding: "9px 12px",
              fontSize: "13px",
              fontWeight: 700,
              backgroundColor: "#f1f5f9",
              color: "#0f172a",
              border: "1px solid #cbd5e1",
              borderRadius: "8px",
              cursor: "pointer",
            }}
          >
            🎬 Limpar Vídeo
          </button>

          <button
            type="button"
            onClick={() => void onOpenStaging(profile.id)}
            style={{
              padding: "9px 12px",
              fontSize: "13px",
              fontWeight: 700,
              backgroundColor: "#f1f5f9",
              color: "#0f172a",
              border: "1px solid #cbd5e1",
              borderRadius: "8px",
              cursor: "pointer",
            }}
          >
            📂 Pasta Limpa
          </button>

          <button
            type="button"
            onClick={() => setEditing((v) => !v)}
            style={{
              padding: "9px 12px",
              fontSize: "13px",
              fontWeight: 600,
              backgroundColor: "#ffffff",
              color: "#475569",
              border: "1px solid #cbd5e1",
              borderRadius: "8px",
              cursor: "pointer",
            }}
          >
            {editing ? "Fechar Edição" : "✏ Editar / Notas"}
          </button>
        </div>

        {/* Painel Rápido de Limpeza de Vídeo (FFmpeg sem metadados) */}
        {showVideoPanel && (
          <form
            onSubmit={(e) => void handleRunVideoClean(e)}
            style={{
              marginTop: "12px",
              padding: "12px",
              backgroundColor: "#f8fafc",
              border: "1px solid #cbd5e1",
              borderRadius: "8px",
            }}
          >
            <div
              style={{
                fontSize: "12px",
                fontWeight: 700,
                color: "#0f172a",
                marginBottom: "6px",
              }}
            >
              Limpar Metadados e Recodificar para Este Canal ({profile.exportPresetLabel})
            </div>
            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <input
                type="text"
                placeholder="Cole o caminho do vídeo bruto (ex: D:\videos\meu_video.mp4)"
                value={videoPathInput}
                onChange={(e) => setVideoPathInput(e.target.value)}
                style={{
                  flex: 1,
                  minWidth: "240px",
                  padding: "8px 10px",
                  borderRadius: "6px",
                  border: "1px solid #94a3b8",
                  fontSize: "13px",
                }}
              />
              <button
                type="submit"
                disabled={videoCleaning || !videoPathInput.trim()}
                style={{
                  padding: "8px 14px",
                  fontWeight: 700,
                  backgroundColor: "#15803d",
                  color: "#ffffff",
                  border: "none",
                  borderRadius: "6px",
                  cursor: videoCleaning ? "wait" : "pointer",
                }}
              >
                {videoCleaning ? "Limpando com FFmpeg..." : "Gerar Vídeo Limpo"}
              </button>
            </div>
            {videoCleanResult && (
              <div
                style={{
                  marginTop: "8px",
                  fontSize: "12px",
                  color: "#166534",
                  fontWeight: 700,
                }}
              >
                ✅ Vídeo pronto sem metadados: <code>{videoCleanResult.outputPath}</code>
              </div>
            )}
          </form>
        )}

        {/* Painel Inline de Edição da Conta */}
        {editing && (
          <form
            onSubmit={(e) => void handleSave(e)}
            style={{
              marginTop: "12px",
              padding: "14px",
              backgroundColor: "#f8fafc",
              border: "1px solid #94a3b8",
              borderRadius: "8px",
              display: "grid",
              gap: "10px",
            }}
          >
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
                gap: "10px",
              }}
            >
              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                Nome da Conta / Apelido
                <input
                  type="text"
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  style={{
                    display: "block",
                    width: "100%",
                    marginTop: "4px",
                    padding: "7px",
                    borderRadius: "6px",
                    border: "1px solid #cbd5e1",
                  }}
                />
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                E-mail Google (Lembrete)
                <input
                  type="text"
                  value={editEmail}
                  onChange={(e) => setEditEmail(e.target.value)}
                  style={{
                    display: "block",
                    width: "100%",
                    marginTop: "4px",
                    padding: "7px",
                    borderRadius: "6px",
                    border: "1px solid #cbd5e1",
                  }}
                />
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                Chip / Telefone de Recuperação
                <input
                  type="text"
                  value={editPhone}
                  onChange={(e) => setEditPhone(e.target.value)}
                  style={{
                    display: "block",
                    width: "100%",
                    marginTop: "4px",
                    padding: "7px",
                    borderRadius: "6px",
                    border: "1px solid #cbd5e1",
                  }}
                />
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                Canal (@handle ou ID)
                <input
                  type="text"
                  value={editChannel}
                  onChange={(e) => setEditChannel(e.target.value)}
                  style={{
                    display: "block",
                    width: "100%",
                    marginTop: "4px",
                    padding: "7px",
                    borderRadius: "6px",
                    border: "1px solid #cbd5e1",
                  }}
                />
              </label>

              <label style={{ fontSize: "12px", fontWeight: 700 }}>
                Fase do Canal
                <select
                  value={editPhase}
                  onChange={(e) => setEditPhase(e.target.value as LifecyclePhase)}
                  style={{
                    display: "block",
                    width: "100%",
                    marginTop: "4px",
                    padding: "7px",
                    borderRadius: "6px",
                    border: "1px solid #cbd5e1",
                  }}
                >
                  <option value="novo">Novo (Dias 1–14)</option>
                  <option value="aquecendo">Aquecendo (Dias 15–35)</option>
                  <option value="ativo">Ativo (Normal)</option>
                  <option value="resfriando">Resfriando (Pausa)</option>
                </select>
              </label>

              <div style={{ fontSize: "12px", fontWeight: 700 }}>
                Cor de Identificação
                <div style={{ display: "flex", gap: "6px", marginTop: "6px" }}>
                  {PROFILE_COLOR_SWATCHES.map((sw) => (
                    <button
                      key={sw.hex}
                      type="button"
                      title={sw.label}
                      onClick={() => setEditColor(sw.hex)}
                      style={{
                        width: "24px",
                        height: "24px",
                        borderRadius: "999px",
                        backgroundColor: sw.hex,
                        border:
                          editColor === sw.hex
                            ? "3px solid #0f172a"
                            : "1px solid rgba(0,0,0,0.2)",
                        cursor: "pointer",
                      }}
                    />
                  ))}
                </div>
              </div>
            </div>

            <label style={{ fontSize: "12px", fontWeight: 700 }}>
              Notas da Conta
              <input
                type="text"
                value={editNotes}
                onChange={(e) => setEditNotes(e.target.value)}
                placeholder="Ex: Conta criada em 09/11, nicho documentários..."
                style={{
                  display: "block",
                  width: "100%",
                  marginTop: "4px",
                  padding: "7px",
                  borderRadius: "6px",
                  border: "1px solid #cbd5e1",
                }}
              />
            </label>

            <div
              style={{
                fontSize: "11px",
                color: "#64748b",
              }}
            >
              Pasta isolada de cookies: <code>{profile.dataDir}</code>
            </div>

            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: "8px",
              }}
            >
              <button
                type="submit"
                style={{
                  padding: "8px 16px",
                  fontWeight: 700,
                  backgroundColor: "#0f172a",
                  color: "#ffffff",
                  border: "none",
                  borderRadius: "6px",
                  cursor: "pointer",
                }}
              >
                Salvar Alterações
              </button>

              {!isRunning && (
                <div>
                  {!confirmDelete ? (
                    <button
                      type="button"
                      onClick={() => setConfirmDelete(true)}
                      style={{
                        padding: "6px 12px",
                        fontSize: "12px",
                        color: "#b91c1c",
                        backgroundColor: "#fef2f2",
                        border: "1px solid #fca5a5",
                        borderRadius: "6px",
                        cursor: "pointer",
                      }}
                    >
                      Remover do Painel
                    </button>
                  ) : (
                    <span>
                      <strong style={{ fontSize: "12px", color: "#991b1b", marginRight: "6px" }}>
                        Remover mesmo?
                      </strong>
                      <button
                        type="button"
                        onClick={() => void onDelete(profile.id)}
                        style={{
                          padding: "5px 10px",
                          fontSize: "12px",
                          backgroundColor: "#dc2626",
                          color: "#ffffff",
                          border: "none",
                          borderRadius: "4px",
                          marginRight: "6px",
                          cursor: "pointer",
                        }}
                      >
                        Sim, remover
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmDelete(false)}
                        style={{
                          padding: "5px 10px",
                          fontSize: "12px",
                          cursor: "pointer",
                        }}
                      >
                        Cancelar
                      </button>
                    </span>
                  )}
                </div>
              )}
            </div>
          </form>
        )}
      </div>
    </article>
  );
}
