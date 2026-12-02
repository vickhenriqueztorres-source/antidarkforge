import React, { useEffect, useState } from "react";
import {
  AccountProfileDto,
  ChannelAnalyticsSnapshotDto,
  getSupabaseSqlSchema,
  SupabaseConfigDto,
} from "../lib/api";

export interface AnalyticsSupabaseDrawerProps {
  profiles: AccountProfileDto[];
  selectedProfileId: string | null;
  supabaseConfig: SupabaseConfigDto;
  busy: boolean;
  onSelectProfile: (profileId: string) => void;
  onSaveSupabaseConfig: (cfg: SupabaseConfigDto) => Promise<void>;
  onCollectPublicForProfile: (profileId: string) => Promise<void>;
  onCollectPublicAll: () => Promise<void>;
  onSyncProfileSupabase: (profileId: string) => Promise<void>;
  onSyncAllSupabase: () => Promise<void>;
  onOpenExtensionFolder: (profileId: string) => Promise<string>;
  onSaveManualAnalytics: (
    profileId: string,
    snapshot: Partial<ChannelAnalyticsSnapshotDto>
  ) => Promise<void>;
  onClose: () => void;
}

function formatNumberPt(val?: number | null): string {
  if (val === undefined || val === null) return "—";
  return val.toLocaleString("pt-BR");
}

export function AnalyticsSupabaseDrawer({
  profiles,
  selectedProfileId,
  supabaseConfig,
  busy,
  onSelectProfile,
  onSaveSupabaseConfig,
  onCollectPublicForProfile,
  onCollectPublicAll,
  onSyncProfileSupabase,
  onSyncAllSupabase,
  onOpenExtensionFolder,
  onSaveManualAnalytics,
  onClose,
}: AnalyticsSupabaseDrawerProps): React.JSX.Element {
  const [activeTab, setActiveTab] = useState<
    "overview" | "supabase" | "manual" | "ext_guide"
  >("overview");

  // Estado do formulário Supabase
  const [supaEnabled, setSupaEnabled] = useState<boolean>(
    supabaseConfig.enabled
  );
  const [supaUrl, setSupaUrl] = useState<string>(supabaseConfig.projectUrl);
  const [supaKey, setSupaKey] = useState<string>(supabaseConfig.apiKey);
  const [supaChannelsTbl, setSupaChannelsTbl] = useState<string>(
    supabaseConfig.channelsTable || "youtube_channel_analytics"
  );
  const [supaVideosTbl, setSupaVideosTbl] = useState<string>(
    supabaseConfig.videosTable || "youtube_video_analytics"
  );
  const [supaHistoryTbl, setSupaHistoryTbl] = useState<string>(
    supabaseConfig.historyTable || "youtube_analytics_history"
  );
  const [sqlSchema, setSqlSchema] = useState<string>("");
  const [showSqlBox, setShowSqlBox] = useState<boolean>(false);
  const [copiedSql, setCopiedSql] = useState<boolean>(false);
  const [copiedExtPath, setCopiedExtPath] = useState<string | null>(null);

  const selectedProfile =
    profiles.find((p) => p.id === selectedProfileId) ?? profiles[0] ?? null;

  // Estado para edição/lançamento rápido do Último Vídeo & Canal
  const [manSubscribers, setManSubscribers] = useState<string>("");
  const [manViews28d, setManViews28d] = useState<string>("");
  const [manWatchHours28d, setManWatchHours28d] = useState<string>("");
  const [manRealtime48h, setManRealtime48h] = useState<string>("");
  const [manRevenue28d, setManRevenue28d] = useState<string>("");
  const [manVidId, setManVidId] = useState<string>("");
  const [manVidTitle, setManVidTitle] = useState<string>("");
  const [manVidPublished, setManVidPublished] = useState<string>("");
  const [manVidViews, setManVidViews] = useState<string>("");
  const [manVidCtr, setManVidCtr] = useState<string>("");
  const [manVidAvgDur, setManVidAvgDur] = useState<string>("");
  const [manVidAvgPct, setManVidAvgPct] = useState<string>("");
  const [manVidImpressions, setManVidImpressions] = useState<string>("");
  const [manVidWatchHours, setManVidWatchHours] = useState<string>("");
  const [manVidLikes, setManVidLikes] = useState<string>("");
  const [manVidComments, setManVidComments] = useState<string>("");
  const [manVidRanking, setManVidRanking] = useState<string>("");

  useEffect(() => {
    setSupaEnabled(supabaseConfig.enabled);
    setSupaUrl(supabaseConfig.projectUrl);
    setSupaKey(supabaseConfig.apiKey);
    setSupaChannelsTbl(
      supabaseConfig.channelsTable || "youtube_channel_analytics"
    );
    setSupaVideosTbl(supabaseConfig.videosTable || "youtube_video_analytics");
    setSupaHistoryTbl(
      supabaseConfig.historyTable || "youtube_analytics_history"
    );
  }, [supabaseConfig]);

  useEffect(() => {
    const a = selectedProfile?.analytics;
    const lv = a?.latestVideo;
    setManSubscribers(a?.subscribers != null ? String(a.subscribers) : "");
    setManViews28d(a?.views28d != null ? String(a.views28d) : "");
    setManWatchHours28d(
      a?.watchTimeHours28d != null ? String(a.watchTimeHours28d) : ""
    );
    setManRealtime48h(
      a?.realtimeViews48h != null ? String(a.realtimeViews48h) : ""
    );
    setManRevenue28d(a?.estimatedRevenue28d ?? "");
    setManVidId(lv?.videoId ?? "");
    setManVidTitle(lv?.title ?? "");
    setManVidPublished(lv?.publishedAt ?? "");
    setManVidViews(lv?.views != null ? String(lv.views) : "");
    setManVidCtr(lv?.ctrPercent != null ? String(lv.ctrPercent) : "");
    setManVidAvgDur(lv?.avgViewDuration ?? "");
    setManVidAvgPct(
      lv?.avgPercentageViewed != null ? String(lv.avgPercentageViewed) : ""
    );
    setManVidImpressions(lv?.impressions != null ? String(lv.impressions) : "");
    setManVidWatchHours(
      lv?.watchTimeHours != null ? String(lv.watchTimeHours) : ""
    );
    setManVidLikes(lv?.likes != null ? String(lv.likes) : "");
    setManVidComments(lv?.comments != null ? String(lv.comments) : "");
    setManVidRanking(lv?.rankingByViews ?? "");
  }, [selectedProfile]);

  const handleLoadSql = async () => {
    try {
      const res = await getSupabaseSqlSchema();
      setSqlSchema(res.sql);
      setShowSqlBox(true);
    } catch {
      // ignora
    }
  };

  const handleCopySql = async () => {
    let text = sqlSchema;
    if (!text) {
      const res = await getSupabaseSqlSchema();
      text = res.sql;
      setSqlSchema(text);
    }
    await navigator.clipboard?.writeText(text);
    setCopiedSql(true);
    setTimeout(() => setCopiedSql(false), 2200);
  };

  const handleOpenAndCopyExt = async (profileId: string) => {
    const path = await onOpenExtensionFolder(profileId);
    if (path) {
      await navigator.clipboard?.writeText(path);
      setCopiedExtPath(path);
      setTimeout(() => setCopiedExtPath(null), 3500);
    }
  };

  const handleSaveSupabaseForm = async (e: React.FormEvent) => {
    e.preventDefault();
    await onSaveSupabaseConfig({
      enabled: supaEnabled,
      projectUrl: supaUrl.trim(),
      apiKey: supaKey.trim(),
      channelsTable: supaChannelsTbl.trim() || "youtube_channel_analytics",
      videosTable: supaVideosTbl.trim() || "youtube_video_analytics",
      historyTable: supaHistoryTbl.trim() || "youtube_analytics_history",
    });
  };

  const handleSubmitManual = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProfile) return;

    const parseOptInt = (s: string): number | undefined => {
      const clean = s.trim().replace(/[^\d]/g, "");
      if (!clean) return undefined;
      const n = parseInt(clean, 10);
      return Number.isFinite(n) ? n : undefined;
    };
    const parseOptFloat = (s: string): number | undefined => {
      const clean = s.trim().replace(",", ".");
      if (!clean) return undefined;
      const n = parseFloat(clean);
      return Number.isFinite(n) ? n : undefined;
    };

    const hasLatestVideo =
      manVidTitle.trim() !== "" ||
      manVidId.trim() !== "" ||
      manVidViews.trim() !== "" ||
      manVidCtr.trim() !== "";

    await onSaveManualAnalytics(selectedProfile.id, {
      collectedAt: new Date().toISOString(),
      source: "manual",
      subscribers: parseOptInt(manSubscribers),
      views28d: parseOptInt(manViews28d),
      watchTimeHours28d: parseOptFloat(manWatchHours28d),
      realtimeViews48h: parseOptInt(manRealtime48h),
      estimatedRevenue28d: manRevenue28d.trim() || undefined,
      latestVideo: hasLatestVideo
        ? {
            videoId: manVidId.trim() || "latest",
            title: manVidTitle.trim() || "Último Vídeo",
            publishedAt: manVidPublished.trim() || undefined,
            views: parseOptInt(manVidViews),
            ctrPercent: parseOptFloat(manVidCtr),
            avgViewDuration: manVidAvgDur.trim() || undefined,
            avgPercentageViewed: parseOptFloat(manVidAvgPct),
            impressions: parseOptInt(manVidImpressions),
            watchTimeHours: parseOptFloat(manVidWatchHours),
            likes: parseOptInt(manVidLikes),
            comments: parseOptInt(manVidComments),
            rankingByViews: manVidRanking.trim() || undefined,
          }
        : undefined,
    });
    setActiveTab("overview");
  };

  const isSupaReady =
    Boolean(supabaseConfig.projectUrl?.trim()) &&
    Boolean(supabaseConfig.apiKey?.trim());

  return (
    <section
      className="cyber-panel"
      aria-label="Central de Analytics dos Canais & Supabase"
      style={{
        border: "1px solid rgba(82, 242, 29, 0.45)",
        boxShadow: "0 10px 32px rgba(0, 0, 0, 0.55)",
      }}
    >
      {/* CABEÇALHO SUPERIOR */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: "12px",
          flexWrap: "wrap",
          borderBottom: "1px solid rgba(255,255,255,0.08)",
          paddingBottom: "10px",
          marginBottom: "12px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          <span className="cyber-lime-badge">📊</span>
          <div>
            <h2
              style={{
                margin: 0,
                fontSize: "15px",
                fontWeight: 900,
                color: "#f8fafc",
              }}
            >
              Central de Analytics &amp; Último Vídeo (Zero-Pegada → Supabase)
            </h2>
            <div style={{ fontSize: "11px", color: "#94a3b8" }}>
              Método 100% passivo (Isolated World + Coletor Público no Motor
              Rust) • O navegador Chrome nunca faz conexões externas ao banco.
            </div>
          </div>
        </div>

        <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
          <button
            type="button"
            onClick={() => setActiveTab("overview")}
            style={{
              padding: "6px 11px",
              borderRadius: "7px",
              border:
                activeTab === "overview"
                  ? "1px solid #52f21d"
                  : "1px solid rgba(255,255,255,0.12)",
              background:
                activeTab === "overview"
                  ? "rgba(82, 242, 29, 0.16)"
                  : "#141c24",
              color: activeTab === "overview" ? "#52f21d" : "#cbd5e1",
              fontSize: "11.5px",
              fontWeight: 800,
              cursor: "pointer",
            }}
          >
            🎬 Canais &amp; Último Vídeo
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("supabase")}
            style={{
              padding: "6px 11px",
              borderRadius: "7px",
              border:
                activeTab === "supabase"
                  ? "1px solid #52f21d"
                  : "1px solid rgba(255,255,255,0.12)",
              background:
                activeTab === "supabase"
                  ? "rgba(82, 242, 29, 0.16)"
                  : "#141c24",
              color: activeTab === "supabase" ? "#52f21d" : "#cbd5e1",
              fontSize: "11.5px",
              fontWeight: 800,
              cursor: "pointer",
            }}
          >
            🗄️ Banco Supabase {isSupaReady ? "🟢" : "⚪"}
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("ext_guide")}
            style={{
              padding: "6px 11px",
              borderRadius: "7px",
              border:
                activeTab === "ext_guide"
                  ? "1px solid #52f21d"
                  : "1px solid rgba(255,255,255,0.12)",
              background:
                activeTab === "ext_guide"
                  ? "rgba(82, 242, 29, 0.16)"
                  : "#141c24",
              color: activeTab === "ext_guide" ? "#52f21d" : "#cbd5e1",
              fontSize: "11.5px",
              fontWeight: 800,
              cursor: "pointer",
            }}
          >
            🧩 Extensão Passiva (Zero-Pegada)
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("manual")}
            style={{
              padding: "6px 11px",
              borderRadius: "7px",
              border:
                activeTab === "manual"
                  ? "1px solid #52f21d"
                  : "1px solid rgba(255,255,255,0.12)",
              background:
                activeTab === "manual"
                  ? "rgba(82, 242, 29, 0.16)"
                  : "#141c24",
              color: activeTab === "manual" ? "#52f21d" : "#cbd5e1",
              fontSize: "11.5px",
              fontWeight: 800,
              cursor: "pointer",
            }}
          >
            ✍ Editar Métricas
          </button>

          <button
            type="button"
            onClick={onClose}
            style={{
              padding: "6px 10px",
              borderRadius: "7px",
              border: "1px solid rgba(255,255,255,0.14)",
              background: "transparent",
              color: "#94a3b8",
              fontSize: "11.5px",
              fontWeight: 800,
              cursor: "pointer",
            }}
          >
            ✕ Fechar
          </button>
        </div>
      </div>

      {copiedExtPath && (
        <div
          style={{
            marginBottom: "10px",
            padding: "8px 12px",
            borderRadius: "8px",
            background: "rgba(20, 83, 45, 0.55)",
            border: "1px solid #52f21d",
            fontSize: "12px",
            color: "#bbf7d0",
          }}
        >
          ✅ Pasta da Extensão aberta e caminho copiado:{" "}
          <code>{copiedExtPath}</code> — No navegador do perfil, abra{" "}
          <code>chrome://extensions</code>, ative <strong>Modo do desenvolvedor</strong> e clique em{" "}
          <strong>Carregar sem compactação</strong>!
        </div>
      )}

      {/* ABA 1: VISÃO CONSOLIDADA DOS CANAIS & ÚLTIMO VÍDEO */}
      {activeTab === "overview" && (
        <div style={{ display: "grid", gap: "12px" }}>
          {/* Barra de Ações Globais */}
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: "8px",
              flexWrap: "wrap",
              background: "#0d1319",
              padding: "9px 12px",
              borderRadius: "9px",
              border: "1px solid rgba(255,255,255,0.06)",
            }}
          >
            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <button
                type="button"
                disabled={busy}
                onClick={() => void onCollectPublicAll()}
                style={{
                  padding: "7px 12px",
                  borderRadius: "7px",
                  border: "1px solid rgba(56, 189, 248, 0.45)",
                  background: "rgba(14, 116, 144, 0.25)",
                  color: "#7dd3fc",
                  fontSize: "11.5px",
                  fontWeight: 800,
                  cursor: busy ? "wait" : "pointer",
                }}
              >
                🔄 Coletar Público de Todos os Canais (@handle)
              </button>

              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  if (!isSupaReady) {
                    setActiveTab("supabase");
                  } else {
                    void onSyncAllSupabase();
                  }
                }}
                style={{
                  padding: "7px 13px",
                  borderRadius: "7px",
                  border: "none",
                  background: "#52f21d",
                  color: "#061402",
                  fontSize: "11.5px",
                  fontWeight: 900,
                  cursor: busy ? "wait" : "pointer",
                }}
              >
                ☁ Enviar Todos os Canais p/ Supabase Agora
              </button>
            </div>

            <div style={{ fontSize: "11px", color: "#94a3b8" }}>
              Auto-Sync Supabase:{" "}
              <strong
                style={{
                  color:
                    supabaseConfig.enabled && isSupaReady
                      ? "#52f21d"
                      : "#facc15",
                }}
              >
                {supabaseConfig.enabled && isSupaReady
                  ? "ATIVO (Automático)"
                  : "Configurar em 'Banco Supabase'"}
              </strong>
            </div>
          </div>

          {/* Lista de Cards de Analytics por Canal + Destaque do Último Vídeo */}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))",
              gap: "10px",
            }}
          >
            {profiles.map((prof) => {
              const a = prof.analytics;
              const lv = a?.latestVideo;
              const isSel = prof.id === selectedProfile?.id;

              return (
                <div
                  key={prof.id}
                  onClick={() => onSelectProfile(prof.id)}
                  style={{
                    background: "#121921",
                    border: isSel
                      ? `1.5px solid ${prof.colorHex}`
                      : "1px solid rgba(255,255,255,0.08)",
                    borderRadius: "10px",
                    padding: "12px",
                    display: "flex",
                    flexDirection: "column",
                    gap: "10px",
                    cursor: "pointer",
                  }}
                >
                  {/* Topo do Canal */}
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: "8px",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                      }}
                    >
                      <span
                        style={{
                          width: "10px",
                          height: "10px",
                          borderRadius: "50%",
                          background: prof.colorHex,
                          display: "inline-block",
                        }}
                      />
                      <strong style={{ fontSize: "13.5px", color: "#f8fafc" }}>
                        {prof.displayName}
                      </strong>
                      <span
                        style={{
                          fontSize: "11px",
                          color: "#94a3b8",
                        }}
                      >
                        {prof.channelHandle ||
                          a?.channelHandle ||
                          a?.channelId ||
                          "Sem @canal"}
                      </span>
                    </div>

                    <span
                      style={{
                        fontSize: "10px",
                        padding: "2px 7px",
                        borderRadius: "99px",
                        background:
                          a?.lastSupabaseSyncStatus === "ok"
                            ? "rgba(82,242,29,0.14)"
                            : "rgba(255,255,255,0.06)",
                        color:
                          a?.lastSupabaseSyncStatus === "ok"
                            ? "#86efac"
                            : "#94a3b8",
                        fontWeight: 700,
                      }}
                    >
                      {a?.lastSupabaseSyncStatus === "ok"
                        ? "☁ Supabase OK"
                        : a
                          ? `Fonte: ${a.source}`
                          : "Sem coleta ainda"}
                    </span>
                  </div>

                  {/* Métricas Gerais do Canal */}
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
                      gap: "6px",
                      background: "#0c1117",
                      padding: "8px",
                      borderRadius: "8px",
                      fontSize: "11px",
                    }}
                  >
                    <div>
                      <div style={{ color: "#64748b", fontSize: "9.5px" }}>
                        INSCRITOS
                      </div>
                      <div style={{ fontWeight: 800, color: "#f8fafc" }}>
                        {formatNumberPt(a?.subscribers)}
                      </div>
                    </div>
                    <div>
                      <div style={{ color: "#64748b", fontSize: "9.5px" }}>
                        VIEWS (28D)
                      </div>
                      <div style={{ fontWeight: 800, color: "#f8fafc" }}>
                        {formatNumberPt(a?.views28d ?? a?.totalViews)}
                      </div>
                    </div>
                    <div>
                      <div style={{ color: "#64748b", fontSize: "9.5px" }}>
                        TEMPO REAL 48H
                      </div>
                      <div style={{ fontWeight: 800, color: "#52f21d" }}>
                        {formatNumberPt(a?.realtimeViews48h)}
                      </div>
                    </div>
                    <div>
                      <div style={{ color: "#64748b", fontSize: "9.5px" }}>
                        HORAS (28D)
                      </div>
                      <div style={{ fontWeight: 800, color: "#38bdf8" }}>
                        {a?.watchTimeHours28d != null
                          ? `${a.watchTimeHours28d}h`
                          : "—"}
                      </div>
                    </div>
                  </div>

                  {/* DESTAQUE PRINCIPAL: ÚLTIMO VÍDEO DO CANAL */}
                  <div
                    style={{
                      background: "rgba(82, 242, 29, 0.05)",
                      border: "1px solid rgba(82, 242, 29, 0.28)",
                      borderRadius: "8px",
                      padding: "9px 10px",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        marginBottom: "4px",
                      }}
                    >
                      <span
                        style={{
                          fontSize: "10px",
                          fontWeight: 900,
                          color: "#86efac",
                          textTransform: "uppercase",
                        }}
                      >
                        🎬 Desempenho do Último Vídeo
                      </span>
                      {lv?.rankingByViews && (
                        <span
                          style={{
                            fontSize: "10px",
                            fontWeight: 800,
                            color: "#facc15",
                          }}
                        >
                          Ranking: {lv.rankingByViews}
                        </span>
                      )}
                    </div>

                    {lv ? (
                      <>
                        <div
                          style={{
                            fontSize: "12.5px",
                            fontWeight: 800,
                            color: "#f8fafc",
                            marginBottom: "6px",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                          title={lv.title}
                        >
                          {lv.title}
                        </div>

                        <div
                          style={{
                            display: "grid",
                            gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
                            gap: "6px",
                            fontSize: "11px",
                          }}
                        >
                          <div>
                            <div style={{ color: "#94a3b8", fontSize: "9.5px" }}>
                              VIEWS VÍDEO
                            </div>
                            <div style={{ fontWeight: 800, color: "#ffffff" }}>
                              {formatNumberPt(lv.views)}
                            </div>
                          </div>

                          <div>
                            <div style={{ color: "#94a3b8", fontSize: "9.5px" }}>
                              CTR (CLIQUES)
                            </div>
                            <div style={{ fontWeight: 800, color: "#52f21d" }}>
                              {lv.ctrPercent != null ? `${lv.ctrPercent}%` : "—"}
                            </div>
                          </div>

                          <div>
                            <div style={{ color: "#94a3b8", fontSize: "9.5px" }}>
                              RETENÇÃO MÉDIA
                            </div>
                            <div style={{ fontWeight: 800, color: "#38bdf8" }}>
                              {lv.avgViewDuration ||
                                (lv.avgPercentageViewed != null
                                  ? `${lv.avgPercentageViewed}%`
                                  : "—")}
                            </div>
                          </div>

                          <div>
                            <div style={{ color: "#94a3b8", fontSize: "9.5px" }}>
                              LIKES / IMPR.
                            </div>
                            <div style={{ fontWeight: 800, color: "#facc15" }}>
                              {lv.likes != null
                                ? `${formatNumberPt(lv.likes)} 👍`
                                : lv.impressions != null
                                  ? `${formatNumberPt(lv.impressions)} imp`
                                  : "—"}
                            </div>
                          </div>
                        </div>
                      </>
                    ) : (
                      <div style={{ fontSize: "11px", color: "#64748b" }}>
                        Abra o YouTube Studio neste perfil (com a extensão ativa)
                        ou clique em <strong>🔄 Coletar Público</strong> abaixo.
                      </div>
                    )}
                  </div>

                  {/* Botões de Ação Rápida do Perfil */}
                  <div
                    style={{
                      display: "flex",
                      gap: "6px",
                      flexWrap: "wrap",
                    }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void onCollectPublicForProfile(prof.id)}
                      style={{
                        flex: 1,
                        padding: "6px 8px",
                        borderRadius: "6px",
                        border: "1px solid rgba(56,189,248,0.35)",
                        background: "#16222f",
                        color: "#bae6fd",
                        fontSize: "11px",
                        fontWeight: 700,
                        cursor: busy ? "wait" : "pointer",
                      }}
                    >
                      🔄 Coletar Público
                    </button>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleOpenAndCopyExt(prof.id)}
                      title="Abre a pasta da Extensão Passiva deste perfil e copia o caminho para a área de transferência"
                      style={{
                        padding: "6px 8px",
                        borderRadius: "6px",
                        border: "1px solid rgba(255,255,255,0.14)",
                        background: "#18212a",
                        color: "#e2e8f0",
                        fontSize: "11px",
                        fontWeight: 700,
                        cursor: "pointer",
                      }}
                    >
                      🧩 Extensão
                    </button>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => {
                        if (!isSupaReady) {
                          setActiveTab("supabase");
                        } else {
                          void onSyncProfileSupabase(prof.id);
                        }
                      }}
                      style={{
                        padding: "6px 9px",
                        borderRadius: "6px",
                        border: "1px solid rgba(82,242,29,0.4)",
                        background: "rgba(82,242,29,0.14)",
                        color: "#86efac",
                        fontSize: "11px",
                        fontWeight: 800,
                        cursor: busy ? "wait" : "pointer",
                      }}
                    >
                      ☁ Supabase
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ABA 2: CONFIGURAÇÃO DIRETA DO BANCO SUPABASE + GERADOR SQL */}
      {activeTab === "supabase" && (
        <form
          onSubmit={(e) => void handleSaveSupabaseForm(e)}
          style={{ display: "grid", gap: "12px" }}
        >
          <div
            style={{
              background: "#0d1319",
              border: "1px solid rgba(82, 242, 29, 0.3)",
              borderRadius: "9px",
              padding: "10px 12px",
              fontSize: "12px",
              color: "#cbd5e1",
              lineHeight: 1.5,
            }}
          >
            <strong style={{ color: "#86efac" }}>
              🔒 Blindagem Antidetect na Conexão com o Supabase:
            </strong>{" "}
            As credenciais do Supabase ficam salvas exclusivamente no seu{" "}
            <code>painel.exe</code> local. O navegador Chrome dos perfis{" "}
            <u>jamais</u> conhece ou acessa a URL do Supabase — quem envia os
            dados via HTTPS PostgREST é o motor Rust local fora do navegador.
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
              gap: "10px",
            }}
          >
            <label style={{ fontSize: "12px", fontWeight: 700 }}>
              URL do Projeto Supabase *
              <input
                className="cyber-input"
                type="url"
                required
                placeholder="https://seu-projeto.supabase.co"
                value={supaUrl}
                onChange={(e) => setSupaUrl(e.target.value)}
              />
            </label>

            <label style={{ fontSize: "12px", fontWeight: 700 }}>
              Supabase API Key (`anon` ou `service_role`) *
              <input
                className="cyber-input"
                type="password"
                required
                placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
                value={supaKey}
                onChange={(e) => setSupaKey(e.target.value)}
              />
            </label>
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
              gap: "10px",
            }}
          >
            <label style={{ fontSize: "11.5px", fontWeight: 700 }}>
              Tabela Principal de Canais (+ Último Vídeo)
              <input
                className="cyber-input"
                type="text"
                value={supaChannelsTbl}
                onChange={(e) => setSupaChannelsTbl(e.target.value)}
              />
            </label>

            <label style={{ fontSize: "11.5px", fontWeight: 700 }}>
              Tabela de Vídeos Detalhados
              <input
                className="cyber-input"
                type="text"
                value={supaVideosTbl}
                onChange={(e) => setSupaVideosTbl(e.target.value)}
              />
            </label>

            <label style={{ fontSize: "11.5px", fontWeight: 700 }}>
              Tabela de Histórico de Coletas
              <input
                className="cyber-input"
                type="text"
                value={supaHistoryTbl}
                onChange={(e) => setSupaHistoryTbl(e.target.value)}
              />
            </label>
          </div>

          <label
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              fontSize: "12px",
              color: "#f8fafc",
              fontWeight: 700,
            }}
          >
            <input
              type="checkbox"
              checked={supaEnabled}
              onChange={(e) => setSupaEnabled(e.target.checked)}
            />
            <span>
              Enviar automaticamente para o Supabase a cada leitura da Extensão
              Passiva no YouTube Studio ou coleta pública
            </span>
          </label>

          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: "10px",
              flexWrap: "wrap",
            }}
          >
            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <button
                type="button"
                onClick={() => void handleCopySql()}
                style={{
                  padding: "8px 13px",
                  borderRadius: "8px",
                  border: "1px solid #38bdf8",
                  background: "rgba(14, 116, 144, 0.25)",
                  color: "#bae6fd",
                  fontSize: "12px",
                  fontWeight: 800,
                  cursor: "pointer",
                }}
              >
                {copiedSql
                  ? "✅ SQL Copiado! Cole no SQL Editor do Supabase"
                  : "📋 Copiar SQL para Criar Tabelas no Supabase"}
              </button>

              <button
                type="button"
                onClick={() => void handleLoadSql()}
                style={{
                  padding: "8px 12px",
                  borderRadius: "8px",
                  border: "1px solid rgba(255,255,255,0.16)",
                  background: "#141c24",
                  color: "#cbd5e1",
                  fontSize: "12px",
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                {showSqlBox ? "Ocultar SQL" : "👁 Visualizar SQL"}
              </button>
            </div>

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
                fontSize: "12.5px",
                cursor: busy ? "wait" : "pointer",
              }}
            >
              Salvar Conexão Supabase
            </button>
          </div>

          {showSqlBox && sqlSchema && (
            <pre
              style={{
                margin: 0,
                padding: "10px",
                background: "#090d11",
                border: "1px solid rgba(255,255,255,0.12)",
                borderRadius: "8px",
                color: "#86efac",
                fontSize: "11px",
                maxHeight: "220px",
                overflowY: "auto",
              }}
            >
              {sqlSchema}
            </pre>
          )}
        </form>
      )}

      {/* ABA 3: COMO ATIVAR A EXTENSÃO PASSIVA ZERO-PEGADA */}
      {activeTab === "ext_guide" && (
        <div style={{ display: "grid", gap: "10px", fontSize: "12px" }}>
          <div
            style={{
              background: "#0d1319",
              border: "1px solid rgba(82, 242, 29, 0.35)",
              borderRadius: "9px",
              padding: "12px 14px",
              lineHeight: 1.6,
              color: "#e2e8f0",
            }}
          >
            <strong style={{ color: "#52f21d", fontSize: "13px" }}>
              Por que esta Extensão Passiva é o Método Mais Seguro do Mundo para
              Antidetect?
            </strong>
            <ol style={{ margin: "8px 0 0 18px", padding: 0 }}>
              <li>
                <strong>Zero Automação (Sem CDP / Sem Playwright):</strong> O
                navegador abre sem <code>--remote-debugging-port</code> e sem
                clicar sozinho em nada. Você navega normalmente.
              </li>
              <li>
                <strong>Zero OAuth Compartilhado:</strong> Você não precisa
                logar seus 15 canais em um mesmo projeto da Google Cloud API (o
                que vincularia as contas no Google).
              </li>
              <li>
                <strong>Isolated World &amp; Sem Recursos Expostos:</strong> A
                extensão não possui <code>web_accessible_resources</code> e não
                altera nenhuma tag HTML da página do YouTube Studio. Quando você
                abre o Studio, ela apenas lê os números da tela (especialmente{" "}
                <strong>Desempenho do vídeo mais recente</strong>: Views, CTR %,
                Retenção, Impressões, Tempo Real 48h, Inscritos) e envia via{" "}
                <code>127.0.0.1</code> para o Painel + Supabase!
              </li>
            </ol>
          </div>

          <div
            style={{
              background: "#121921",
              border: "1px solid rgba(255,255,255,0.08)",
              borderRadius: "9px",
              padding: "12px 14px",
              color: "#cbd5e1",
            }}
          >
            <strong>Como ativar (apenas 1 única vez por perfil):</strong>
            <div style={{ marginTop: "6px" }}>
              1. Clique no botão <strong>🧩 Extensão</strong> no card do perfil
              (ou no botão da página inicial quando o Chrome abrir) — o caminho
              da pasta exclusiva será copiado automaticamente.
              <br />
              2. No Chrome aberto daquele perfil, digite{" "}
              <code>chrome://extensions</code> na barra de endereços, ative a
              chavinha <strong>Modo do desenvolvedor</strong> (canto superior
              direito), clique em <strong>Carregar sem compactação</strong> e
              cole o caminho. Pronto: o Chrome salvará a extensão para sempre
              naquela conta!
            </div>
          </div>
        </div>
      )}

      {/* ABA 4: LANÇAMENTO / EDIÇÃO MANUAL DE MÉTRICAS DO ÚLTIMO VÍDEO */}
      {activeTab === "manual" && selectedProfile && (
        <form
          onSubmit={(e) => void handleSubmitManual(e)}
          style={{ display: "grid", gap: "10px" }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "8px",
            }}
          >
            <label style={{ fontSize: "12px", fontWeight: 800 }}>
              Perfil Selecionado:{" "}
              <select
                className="cyber-input"
                style={{ width: "auto", display: "inline-block", marginLeft: "8px" }}
                value={selectedProfile.id}
                onChange={(e) => onSelectProfile(e.target.value)}
              >
                {profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.displayName}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))",
              gap: "8px",
            }}
          >
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Inscritos do Canal
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 12500"
                value={manSubscribers}
                onChange={(e) => setManSubscribers(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Views do Canal (28d)
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 84000"
                value={manViews28d}
                onChange={(e) => setManViews28d(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Horas Exibição (28d)
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 4120.5"
                value={manWatchHours28d}
                onChange={(e) => setManWatchHours28d(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Views Tempo Real (48h)
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 3450"
                value={manRealtime48h}
                onChange={(e) => setManRealtime48h(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Receita Estimada (28d)
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: R$ 1.850,00"
                value={manRevenue28d}
                onChange={(e) => setManRevenue28d(e.target.value)}
              />
            </label>
          </div>

          <div
            style={{
              fontSize: "11.5px",
              fontWeight: 900,
              color: "#86efac",
              marginTop: "4px",
            }}
          >
            🎬 Métricas do Último Vídeo ({selectedProfile.displayName})
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "2fr 1fr 1fr",
              gap: "8px",
            }}
          >
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Título do Último Vídeo
              <input
                className="cyber-input"
                type="text"
                placeholder="Título do último vídeo publicado"
                value={manVidTitle}
                onChange={(e) => setManVidTitle(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Video ID (opcional)
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: dQw4w9WgXcQ"
                value={manVidId}
                onChange={(e) => setManVidId(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Ranking (Ex: 1 de 10)
              <input
                className="cyber-input"
                type="text"
                placeholder="1 de 10"
                value={manVidRanking}
                onChange={(e) => setManVidRanking(e.target.value)}
              />
            </label>
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(135px, 1fr))",
              gap: "8px",
            }}
          >
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Views do Último Vídeo
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 15400"
                value={manVidViews}
                onChange={(e) => setManVidViews(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              CTR Impressões (%)
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 9.4"
                value={manVidCtr}
                onChange={(e) => setManVidCtr(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Duração Média (MM:SS)
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 05:18"
                value={manVidAvgDur}
                onChange={(e) => setManVidAvgDur(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Retenção Média (%)
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 56.2"
                value={manVidAvgPct}
                onChange={(e) => setManVidAvgPct(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Impressões do Vídeo
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 142000"
                value={manVidImpressions}
                onChange={(e) => setManVidImpressions(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Horas Exibição Vídeo
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 1240.5"
                value={manVidWatchHours}
                onChange={(e) => setManVidWatchHours(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Likes do Vídeo
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 1320"
                value={manVidLikes}
                onChange={(e) => setManVidLikes(e.target.value)}
              />
            </label>
            <label style={{ fontSize: "11px", fontWeight: 700 }}>
              Comentários
              <input
                className="cyber-input"
                type="text"
                placeholder="Ex: 185"
                value={manVidComments}
                onChange={(e) => setManVidComments(e.target.value)}
              />
            </label>
          </div>

          <div style={{ display: "flex", justifyContent: "flex-end" }}>
            <button
              type="submit"
              disabled={busy}
              style={{
                padding: "8px 18px",
                borderRadius: "8px",
                border: "none",
                background: "#52f21d",
                color: "#061402",
                fontWeight: 900,
                fontSize: "12px",
                cursor: busy ? "wait" : "pointer",
              }}
            >
              Salvar &amp; Sincronizar com Supabase
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
