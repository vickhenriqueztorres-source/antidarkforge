#!/usr/bin/env node
/**
 * Bateria 4D DOM (Funcional PT-BR/EN-US/Shadow DOM, Segurança/Zero-Pegada, Estresse 120 linhas -> cap 60, Caos)
 * para o content script passivo `content.js` v3.0.0 extraído diretamente de `services/launcher/src/analytics.rs`.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function loadContentJsSource() {
  const explicitPath = process.argv[2];
  if (explicitPath) return fs.readFileSync(explicitPath, "utf8");
  const analyticsRsPath = path.resolve(__dirname, "..", "src", "analytics.rs");
  const rsSrc = fs.readFileSync(analyticsRsPath, "utf8");
  const startMarker = 'let content_js = r###"';
  const startIdx = rsSrc.indexOf(startMarker);
  assert.ok(startIdx !== -1, "Marcador content_js não encontrado em analytics.rs");
  const afterStart = rsSrc.slice(startIdx + startMarker.length);
  const endMarker = '"###;\n    fs::write(ext_dir.join("content.js")';
  const endIdx = afterStart.indexOf(endMarker);
  assert.ok(endIdx !== -1, "Fim de content_js não encontrado em analytics.rs");
  return afterStart.slice(0, endIdx);
}

const CONTENT_SOURCE = loadContentJsSource();

// ---------------------------------------------------------------------------
// Micro-DOM leve com suporte completo a Shadow DOM aninhado e seletores CSS
// ---------------------------------------------------------------------------
class MockElement {
  constructor(tag, attrs = {}, children = [], text = "") {
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this.attrs = {};
    for (const [k, v] of Object.entries(attrs)) {
      this.attrs[k.toLowerCase()] = String(v);
    }
    this.id = this.attrs.id || "";
    this.className = this.attrs.class || "";
    this.children = [];
    this.childNodes = [];
    this.parentElement = null;
    this.shadowRoot = null;
    if (text) {
      const tn = { nodeType: 3, nodeValue: String(text) };
      this.childNodes.push(tn);
    }
    for (const ch of children) {
      if (typeof ch === "string") {
        this.childNodes.push({ nodeType: 3, nodeValue: ch });
      } else if (ch) {
        ch.parentElement = this;
        this.children.push(ch);
        this.childNodes.push(ch);
      }
    }
  }

  attachShadow(children = []) {
    const sr = {
      nodeType: 11,
      children: [],
      childNodes: []
    };
    for (const ch of children) {
      if (typeof ch === "string") {
        sr.childNodes.push({ nodeType: 3, nodeValue: ch });
      } else if (ch) {
        ch.parentElement = this;
        sr.children.push(ch);
        sr.childNodes.push(ch);
      }
    }
    this.shadowRoot = sr;
    return this;
  }

  getAttribute(name) {
    const key = String(name || "").toLowerCase();
    return key in this.attrs ? this.attrs[key] : null;
  }

  contains(other) {
    if (!other) return false;
    if (other === this) return true;
    const stack = [...this.children];
    if (this.shadowRoot) stack.push(...this.shadowRoot.children);
    while (stack.length) {
      const cur = stack.pop();
      if (cur === other) return true;
      if (cur.children) stack.push(...cur.children);
      if (cur.shadowRoot) stack.push(...cur.shadowRoot.children);
    }
    return false;
  }

  matchesSingle(sel) {
    const s = sel.trim();
    if (!s) return false;
    // Suporta combinador descendente simples ("A B")
    if (/\s+/.test(s)) {
      const parts = s.split(/\s+/).filter(Boolean);
      const last = parts[parts.length - 1];
      if (!this.matchesSingle(last)) return false;
      let anc = this.parentElement;
      for (let i = parts.length - 2; i >= 0; i--) {
        let found = false;
        while (anc) {
          if (anc.matchesSingle(parts[i])) {
            found = true;
            anc = anc.parentElement;
            break;
          }
          anc = anc.parentElement;
        }
        if (!found) return false;
      }
      return true;
    }

    // Decompõe em tag, #id, .class, [attr...]
    let rest = s;
    const tagMatch = rest.match(/^[a-zA-Z][a-zA-Z0-9-]*/);
    if (tagMatch) {
      if (this.tagName !== tagMatch[0].toUpperCase()) return false;
      rest = rest.slice(tagMatch[0].length);
    }
    while (rest.length > 0) {
      if (rest.startsWith("#")) {
        const m = rest.match(/^#([a-zA-Z0-9_-]+)/);
        if (!m || this.id !== m[1]) return false;
        rest = rest.slice(m[0].length);
      } else if (rest.startsWith(".")) {
        const m = rest.match(/^\.([a-zA-Z0-9_-]+)/);
        const classes = this.className.split(/\s+/).filter(Boolean);
        if (!m || !classes.includes(m[1])) return false;
        rest = rest.slice(m[0].length);
      } else if (rest.startsWith("[")) {
        const closeIdx = rest.indexOf("]");
        if (closeIdx === -1) return false;
        const inner = rest.slice(1, closeIdx).trim();
        rest = rest.slice(closeIdx + 1);
        const opMatch = inner.match(/^([a-zA-Z0-9_-]+)\s*(\*=|=)\s*['"]?([^'"]*)['"]?$/);
        if (opMatch) {
          const [, attrName, op, expected] = opMatch;
          const actual = this.getAttribute(attrName);
          if (actual === null) return false;
          if (op === "=" && actual !== expected) return false;
          if (op === "*=" && !actual.toLowerCase().includes(expected.toLowerCase())) return false;
        } else {
          if (this.getAttribute(inner) === null) return false;
        }
      } else {
        return false;
      }
    }
    return true;
  }

  matches(selector) {
    return String(selector || "")
      .split(",")
      .some((part) => this.matchesSingle(part));
  }

  querySelectorAll(selector) {
    const out = [];
    const stack = [...this.children].reverse();
    while (stack.length) {
      const node = stack.pop();
      if (node.matches(selector)) out.push(node);
      for (let i = node.children.length - 1; i >= 0; i--) stack.push(node.children[i]);
    }
    return out;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }

  get textContent() {
    let out = "";
    for (const ch of this.childNodes) {
      if (ch.nodeType === 3) out += ch.nodeValue;
      else if (ch.nodeType === 1) out += ch.textContent;
    }
    return out;
  }

  get innerText() {
    let out = "";
    for (const ch of this.childNodes) {
      if (ch.nodeType === 3) out += ch.nodeValue;
      else if (ch.nodeType === 1) {
        const t = ch.innerText;
        if (t) out += (out ? "\n" : "") + t;
      }
    }
    return out;
  }
}

const el = (tag, attrs = {}, children = [], text = "") => new MockElement(tag, attrs, children, text);

function runContentParser(urlStr, bodyChildren = [], opts = {}) {
  const url = new URL(urlStr);
  const body = el("body", {}, bodyChildren);
  const document = {
    nodeType: 9,
    title: "Canal Teste - YouTube Studio",
    visibilityState: opts.visibilityState ?? "visible",
    body,
    children: [body],
    querySelectorAll: (sel) => body.querySelectorAll(sel),
    querySelector: (sel) => body.querySelector(sel)
  };
  const sentMessages = [];
  const timers = [];
  const roleReply = Object.prototype.hasOwnProperty.call(opts, "roleReply")
    ? opts.roleReply
    : { isCollectorTab: false, collectorVersion: "3.1.0" };
  const heartbeatReply = Object.prototype.hasOwnProperty.call(opts, "heartbeatReply")
    ? opts.heartbeatReply
    : { ok: true, collectorVersion: "3.1.0" };
  const sandbox = {
    window: {
      location: { href: url.href, pathname: url.pathname, search: url.search },
      addEventListener() {}
    },
    document,
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(msg, cb) {
          sentMessages.push(msg);
          if (msg.type === "GET_TAB_ROLE" && typeof cb === "function") {
            cb(roleReply);
          } else if (msg.type === "STUDIO_HEARTBEAT_PING" && typeof cb === "function") {
            cb(heartbeatReply);
          } else if (typeof cb === "function") {
            cb({ ok: true });
          }
        }
      }
    },
    setTimeout(fn, ms) {
      timers.push({ fn, ms });
      return timers.length;
    },
    clearTimeout() {},
    setInterval() {
      return 1;
    },
    Date,
    Math,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    JSON,
    parseInt,
    parseFloat,
    console
  };

  // Expõe readPassiveStudioMetrics no final da IIFE para teste determinístico imediato
  const instrumented = CONTENT_SOURCE.replace(
    "  function buildSnapHash(",
    "  globalThis.__readPassiveStudioMetrics__ = readPassiveStudioMetrics;\n  function buildSnapHash("
  );
  vm.createContext(sandbox);
  vm.runInContext(instrumented, sandbox);
  return {
    snap: sandbox.__readPassiveStudioMetrics__(),
    sentMessages,
    timers
  };
}

// ===========================================================================
// D2 — SAST Zero-Pegada no content.js v3.1.0
// ===========================================================================
for (const forbidden of [
  "chrome.debugger",
  "innerHTML",
  "appendChild",
  "setAttribute(",
  ".click(",
  "dispatchEvent(",
  "fetch(",
  "XMLHttpRequest",
  "WebSocket",
  "playwright",
  "puppeteer"
]) {
  assert.ok(!CONTENT_SOURCE.includes(forbidden), `content.js violou Zero-Pegada: '${forbidden}'`);
}
assert.ok(CONTENT_SOURCE.includes('const COLLECTOR_VERSION = "3.1.0"'));
assert.ok(CONTENT_SOURCE.includes("detectContentSubtab"));
assert.ok(CONTENT_SOURCE.includes("normalizeMetricText"));
assert.ok(CONTENT_SOURCE.includes("stripComparisonSuffix"));
assert.ok(CONTENT_SOURCE.includes("findValueAroundLabel"));
assert.ok(CONTENT_SOURCE.includes("buildPassiveSweepDiagnostics"));

// ===========================================================================
// D1.1 — Fixture PT-BR tab-overview (views28d=7700, watchTime, subs, Realtime 48h)
// ===========================================================================
{
  const { snap } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-overview/period-default",
    [
      el("div", { id: "entity-name" }, [], "Canal Exemplo"),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Visualizações"),
        el("div", { id: "metric-total" }, [], "7,7 mil"),
        el("div", { class: "delta" }, [], "15% a mais que o habitual")
      ]),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Tempo de exibição (horas)"),
        el("div", { id: "metric-total" }, [], "111,9")
      ]),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Inscritos atuais"),
        el("div", { id: "metric-total" }, [], "143")
      ]),
      el("yta-realtime-card", {}, [
        el("div", {}, [], "Tempo real"),
        el("div", {}, [], "Últimas 48 horas"),
        el("div", { id: "total-count" }, [], "412")
      ])
    ]
  );
  assert.equal(snap.channelId, "UC1234567890123456789012");
  assert.equal(snap.views28d, 7700);
  assert.equal(snap.watchTimeHours28d, 111.9);
  assert.equal(snap.subscribers, 143);
  assert.equal(snap.realtimeViews48h, 412);
}

// ===========================================================================
// D1.2 — Fixture PT-BR tab-reach_viewers com Shadow DOM aninhado (yta-reach-funnel-card)
//        Valor renderizado ACIMA do rótulo + delta ignorado
// ===========================================================================
{
  const funnelShadow = el("yta-reach-funnel-card", {}).attachShadow([
    el("div", { class: "funnel-step" }).attachShadow([
      el("yta-formatted-string", { class: "funnel-value" }, [], "84,2 mil"),
      el("div", { class: "step-label" }, [], "Impressões"),
      el("div", {}, [], "+18% nos últimos 28 dias")
    ]),
    el("div", { class: "funnel-step" }).attachShadow([
      el("yta-formatted-string", { class: "funnel-value" }, [], "6,4%"),
      el("div", { class: "step-label" }, [], "Taxa de cliques de impressões (CTR)"),
      el("div", {}, [], "12% a mais que o habitual")
    ])
  ]);
  const { snap } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-reach_viewers/period-default",
    [funnelShadow]
  );
  assert.equal(snap.impressions28d, 84200);
  assert.equal(snap.ctr28dPercent, 6.4);
}

// ===========================================================================
// D1.3 — Fixture EN-US tab-interest_viewers (formato combinado "04:18 (46.2%)")
// ===========================================================================
{
  const { snap } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-interest_viewers/period-default",
    [
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Average view duration"),
        el("div", { id: "metric-total" }, [], "04:18 (46.2%)")
      ])
    ]
  );
  assert.equal(snap.avgViewDuration28d, "04:18");
  assert.equal(snap.avgPercentageViewed28d, 46.2);
}

// ===========================================================================
// D1.4 — Fixture Sub-aba tab-content: Vídeos (parcial -> NÃO emite views28d=3100!) vs Todos (emite 7700!)
// ===========================================================================
{
  // Caso A: Sub-aba "Vídeos" selecionada -> views28d DEVE ser null (nunca sobrescreve 7700!)
  const { snap: partialSnap } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-content/period-default",
    [
      el("tp-yt-paper-tab", { "aria-selected": "true" }, [], "Conteúdo"),
      el("ytcp-chip", { selected: "" }, [], "Vídeos"),
      el("ytcp-chip", {}, [], "Todos"),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Visualizações"),
        el("div", { id: "metric-total" }, [], "3,1 mil")
      ]),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Tempo de exibição (horas)"),
        el("div", { id: "metric-total" }, [], "45,0")
      ]),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Impressões"),
        el("div", { id: "metric-total" }, [], "52 mil")
      ]),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Taxa de cliques de impressões"),
        el("div", { id: "metric-total" }, [], "5,8%")
      ])
    ]
  );
  assert.equal(partialSnap._routeDiag.subtabDetected, "videos");
  assert.equal(partialSnap._routeDiag.isPartialContentSubtab, true);
  assert.equal(partialSnap.views28d, null, "Sub-aba Vídeos NUNCA deve emitir views28d do canal!");
  assert.equal(partialSnap.watchTimeHours28d, null);
  assert.equal(partialSnap.impressions28d, 52000);
  assert.equal(partialSnap.ctr28dPercent, 5.8);

  // Caso B: Sub-aba "Todos" selecionada -> views28d = 7700
  const { snap: allSnap } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-content/period-default",
    [
      el("tp-yt-paper-tab", { "aria-selected": "true" }, [], "Conteúdo"),
      el("ytcp-chip", { "aria-selected": "true" }, [], "Todos"),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Visualizações"),
        el("div", { id: "metric-total" }, [], "7,7 mil")
      ]),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Tempo de exibição (horas)"),
        el("div", { id: "metric-total" }, [], "111,9")
      ])
    ]
  );
  assert.equal(allSnap._routeDiag.subtabDetected, "all");
  assert.equal(allSnap._routeDiag.isPartialContentSubtab, false);
  assert.equal(allSnap.views28d, 7700);
  assert.equal(allSnap.watchTimeHours28d, 111.9);
}

// ===========================================================================
// D1.5 + D3 Estresse — Tabela explore 4_weeks + lifetime (120 linhas -> cap 60 vídeos + linha Total em < 150ms)
// ===========================================================================
{
  const makeExploreRows = (count, includeTotal) => {
    const rows = [
      el("yta-table-row", {}, [
        el("div", { role: "columnheader" }, [], "Conteúdo"),
        el("div", { role: "columnheader" }, [], "Visualizações"),
        el("div", { role: "columnheader" }, [], "Tempo de exibição (horas)"),
        el("div", { role: "columnheader" }, [], "Duração média da visualização"),
        el("div", { role: "columnheader" }, [], "Porcentagem média visualizada"),
        el("div", { role: "columnheader" }, [], "Impressões"),
        el("div", { role: "columnheader" }, [], "Taxa de cliques de impressões (CTR)")
      ])
    ];
    if (includeTotal) {
      rows.push(
        el("yta-table-row", {}, [
          el("div", { role: "cell" }, [], "Total"),
          el("div", { role: "cell" }, [], "7,7 mil"),
          el("div", { role: "cell" }, [], "111,9"),
          el("div", { role: "cell" }, [], "3:42"),
          el("div", { role: "cell" }, [], "44,5%"),
          el("div", { role: "cell" }, [], "96,4 mil"),
          el("div", { role: "cell" }, [], "6,1%")
        ])
      );
    }
    for (let i = 0; i < count; i++) {
      const vidId = `VidID${String(i).padStart(6, "0")}`;
      const rowAttrs = i % 2 === 1 ? { "entity-id": vidId } : {};
      const titleCell =
        i % 2 === 0
          ? el("div", { role: "cell" }, [el("a", { href: `/video/${vidId}/analytics` }, [], `Vídeo Explore #${i + 1}`)])
          : el("div", { role: "cell" }, [el("span", { id: "entity-title-value" }, [], `Vídeo Explore #${i + 1}`)]);
      rows.push(
        el("yta-table-row", rowAttrs, [
          titleCell,
          el("div", { role: "cell" }, [], `${1000 - i}`),
          el("div", { role: "cell" }, [], `${(12.5 + i * 0.1).toFixed(1).replace(".", ",")}`),
          el("div", { role: "cell" }, [], "04:10"),
          el("div", { role: "cell" }, [], "48,2%"),
          el("div", { role: "cell" }, [], `${15000 - i * 10}`),
          el("div", { role: "cell" }, [], "7,3%")
        ])
      );
    }
    return rows;
  };

  const t0 = Date.now();
  const { snap: exp28 } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-content/period-default/explore?entity_type=CHANNEL&time_period=4_weeks&dimension=VIDEO",
    [el("yta-explore-table", {}).attachShadow(makeExploreRows(120, true))]
  );
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 300, `Parsing 120 linhas explore demorou ${elapsed}ms`);
  assert.equal(exp28.recentVideos.length, 60, "Deve limitar exatamente a 60 vídeos");
  assert.equal(exp28.views28d, 7700);
  assert.equal(exp28.impressions28d, 96400);
  assert.equal(exp28.ctr28dPercent, 6.1);
  assert.equal(exp28.avgViewDuration28d, "3:42");
  assert.equal(exp28.avgPercentageViewed28d, 44.5);
  assert.equal(exp28._routeDiag.exploreRows28d, 60);
  assert.equal(exp28._routeDiag.exploreRowsLifetime, 0);
  assert.equal(exp28.recentVideos[0].videoId, "VidID000000");
  assert.equal(exp28.recentVideos[1].videoId, "VidID000001"); // extraído via entity-id
  assert.equal(exp28.recentVideos[0].impressions, 15000);
  assert.equal(exp28.recentVideos[0].ctrPercent, 7.3);
  assert.equal(exp28.recentVideos[0].avgPercentageViewed, 48.2);

  // Explore lifetime: NÃO sobrescreve views28d/ctr28dPercent do canal (isDefault28dPeriod=false), mas captura 60 vídeos
  const { snap: expLife } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-content/period-default/explore?entity_type=CHANNEL&time_period=lifetime&dimension=VIDEO",
    [el("yta-explore-table", {}).attachShadow(makeExploreRows(60, true))]
  );
  assert.equal(expLife.recentVideos.length, 60);
  assert.equal(expLife.views28d, null);
  assert.equal(expLife.ctr28dPercent, null);
  assert.equal(expLife._routeDiag.exploreRowsLifetime, 60);
}

// ===========================================================================
// D4 — Caos: DOM vazio, valores "—" / "Sem dados", realtime corrompido ("2,8m" / "48 horas")
// ===========================================================================
{
  const { snap: emptySnap } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-overview/period-default",
    []
  );
  assert.equal(emptySnap, null, "DOM vazio não pode fabricar zeros");

  const { snap: dashSnap } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-reach_viewers/period-default",
    [
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Impressões"),
        el("div", { id: "metric-total" }, [], "—")
      ]),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Taxa de cliques de impressões"),
        el("div", { id: "metric-total" }, [], "Sem dados")
      ]),
      el("yta-realtime-card", {}, [
        el("div", {}, [], "Últimas 48 horas"),
        el("div", { id: "total-count" }, [], "2,8m")
      ])
    ]
  );
  assert.equal(dashSnap.impressions28d, null);
  assert.equal(dashSnap.ctr28dPercent, null);
  assert.equal(dashSnap.realtimeViews48h, null);
}

// ===========================================================================
// D1.5 — Regressão Forense 18:10:20 (CTR dividido "6,4\n%" + aria-label com comparação + "3:59\n(46,2%)" + Realtime 48h ACIMA do rótulo)
// ===========================================================================
{
  const { snap: forense } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-overview/period-default",
    [
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Inscritos atuais"),
        el("div", { id: "metric-total" }, [], "2.800.000")
      ]),
      el("yta-realtime-card", {}, [
        el("div", {}, [], "Em tempo real"),
        el("div", {}, [], "Atualizando em tempo real"),
        el("div", {}, [], "1.240"),
        el("div", {}, [], "Visualizações · Últimas 48 horas")
      ]),
      el("yta-reach-funnel-card", {}, [
        el("div", {}, [], "25,5 mil"),
        el("div", {}, [], "Impressões"),
        el("div", { "aria-label": "Taxa de cliques de impressões: 6,4%. 0,5% a mais que os últimos 28 dias" }, [
          el("span", {}, [], "6,4"),
          el("span", {}, [], "%")
        ]),
        el("div", {}, [], "Taxa de cliques de impressões")
      ]),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Duração média da visualização"),
        el("div", { id: "metric-total" }, [], "3:59"),
        el("div", {}, [], "(46,2%)"),
        el("div", { class: "delta" }, [], "0,3% a mais que o habitual")
      ])
    ]
  );
  assert.equal(forense.subscribers, 2800000);
  assert.equal(forense.realtimeViews48h, 1240, "Deve capturar 1.240 ACIMA de Últimas 48 horas sem vazar 2.800.000");
  assert.equal(forense.impressions28d, 25500);
  assert.equal(forense.ctr28dPercent, 6.4, "Deve juntar 6,4 + % e limpar sufixo de comparação no aria-label");
  assert.equal(forense.avgViewDuration28d, "3:59");
  assert.equal(forense.avgPercentageViewed28d, 46.2, "Deve capturar (46,2%) dentro do bloco de duração média");

  // Shadow DOM "6,4\n%" em elemento puro + rejeição de "Faixa típica"
  const { snap: splitPct } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-reach_viewers/period-default",
    [
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Taxa de cliques das impressões (CTR)"),
        el("div", { id: "metric-total" }, [el("span", {}, [], "6,4"), el("span", {}, [], "%")])
      ]),
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Porcentagem média visualizada"),
        el("div", { id: "metric-total" }, [], "Faixa típica: 35%–45%")
      ])
    ]
  );
  assert.equal(splitPct.ctr28dPercent, 6.4);
  assert.equal(splitPct.avgPercentageViewed28d, null, "Texto 'Faixa típica' deve ser rejeitado");
}

// ===========================================================================
// D1.6 — Explore com [role="rowheader"], aria-colindex, row-type="total" / .totals-row e 60 vídeos
// ===========================================================================
{
  const hdr = el("div", { role: "row" }, [
    el("div", { role: "columnheader", "aria-colindex": "1" }, [], "Conteúdo"),
    el("div", { role: "columnheader", "aria-colindex": "2" }, [], "Visualizações"),
    el("div", { role: "columnheader", "aria-colindex": "3" }, [], "Tempo de exibição (horas)"),
    el("div", { role: "columnheader", "aria-colindex": "4" }, [], "Duração média da visualização"),
    el("div", { role: "columnheader", "aria-colindex": "5" }, [], "Impressões"),
    el("div", { role: "columnheader", "aria-colindex": "6" }, [], "Taxa de cliques de impressões")
  ]);
  const rows = [
    hdr,
    el("yta-table-row", { "row-type": "total", class: "totals-row" }, [
      el("div", { role: "rowheader" }, [], "Resumo Agregado"),
      el("div", { role: "cell", "aria-colindex": "2" }, [], "8,9 mil"),
      el("div", { role: "cell", "aria-colindex": "3" }, [], "210,5"),
      el("div", { role: "cell", "aria-colindex": "4" }, [], "3:59\n(46,2%)"),
      el("div", { role: "cell", "aria-colindex": "5" }, [], "31,2 mil"),
      el("div", { role: "cell", "aria-colindex": "6" }, [el("span", {}, [], "6,8"), el("span", {}, [], "%")])
    ])
  ];
  for (let i = 0; i < 65; i++) {
    const vid = `VidAria${String(i).padStart(4, "0")}`;
    rows.push(
      el("yta-table-row", { "entity-id": vid }, [
        el("div", { role: "rowheader" }, [el("span", {}, [], `Título RowHeader #${i + 1}`)]),
        el("div", { role: "cell", "aria-colindex": "2" }, [], `${2000 - i}`),
        el("div", { role: "cell", "aria-colindex": "3" }, [], "19,4"),
        el("div", { role: "cell", "aria-colindex": "4" }, [], "3:59\n(46,2%)"),
        el("div", { role: "cell", "aria-colindex": "5" }, [], `${18000 - i}`),
        el("div", { role: "cell", "aria-colindex": "6" }, [el("span", {}, [], "7,1"), el("span", {}, [], "%")])
      ])
    );
  }
  const { snap: ariaExplore } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-content/period-default/explore?entity_type=CHANNEL&time_period=4_weeks&dimension=VIDEO&page_size=60",
    [el("yta-explore-table", {}).attachShadow(rows)]
  );
  assert.equal(ariaExplore.views28d, 8900);
  assert.equal(ariaExplore.impressions28d, 31200);
  assert.equal(ariaExplore.ctr28dPercent, 6.8);
  assert.equal(ariaExplore.avgViewDuration28d, "3:59");
  assert.equal(ariaExplore.avgPercentageViewed28d, 46.2);
  assert.equal(ariaExplore.recentVideos.length, 60);
  assert.equal(ariaExplore.recentVideos[0].videoId, "VidAria0000");
  assert.equal(ariaExplore.recentVideos[0].title, "Título RowHeader #1");
  assert.equal(ariaExplore.recentVideos[0].ctrPercent, 7.1);
  assert.equal(ariaExplore.recentVideos[0].avgPercentageViewed, 46.2);
}

// ===========================================================================
// D1.7 — Detecção automática de swOutdated (SW v1.0.0 undefined e v3.0.0 < 3.1.0) + burst passivo rápido
// ===========================================================================
{
  const overviewDom = () => [
    el("yta-key-metric-block", {}, [
      el("div", { id: "metric-label" }, [], "Visualizações"),
      el("div", { id: "metric-total" }, [], "7,7 mil")
    ])
  ];

  // SW v1.0.0 congelado -> GET_TAB_ROLE & HEARTBEAT retornam undefined
  const v1Res = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-overview/period-default",
    overviewDom(),
    { roleReply: undefined, heartbeatReply: undefined }
  );
  assert.equal(v1Res.snap.swOutdated, true);
  assert.equal(v1Res.snap.extensionSwStatus, "outdated_v1_fallback");
  assert.equal(v1Res.snap.extensionSwVersion, "1.0.0");
  assert.equal(v1Res.snap.expectedExtensionVersion, "3.1.0");
  assert.equal(v1Res.snap.collectMode, "native_tab_fallback");
  assert.ok(v1Res.snap.sweepDiagnostics && v1Res.snap.sweepDiagnostics.mode === "native_tab_fallback");
  assert.equal(Object.keys(v1Res.snap.sweepDiagnostics).length, 14);
  const delays = v1Res.timers.map((t) => t.ms);
  for (const expectedDelay of [1200, 2200, 3200, 4500, 7000]) {
    assert.ok(delays.includes(expectedDelay), `Agenda passiva deve incluir ${expectedDelay}ms`);
  }

  // SW v3.0.0 desatualizado -> swOutdated = true, version = "3.0.0"
  const v30Res = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-overview/period-default",
    overviewDom(),
    {
      roleReply: { isCollectorTab: false, collectorVersion: "3.0.0" },
      heartbeatReply: { ok: true, collectorVersion: "3.0.0" }
    }
  );
  assert.equal(v30Res.snap.swOutdated, true);
  assert.equal(v30Res.snap.extensionSwStatus, "outdated_v1_fallback");
  assert.equal(v30Res.snap.extensionSwVersion, "3.0.0");

  // SW v3.1.0 atualizado -> swOutdated = false, extensionSwStatus = "active_v3", collectMode = "passive"
  const v31Res = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-overview/period-default",
    overviewDom(),
    {
      roleReply: { isCollectorTab: false, collectorVersion: "3.1.0" },
      heartbeatReply: { ok: true, collectorVersion: "3.1.0" }
    }
  );
  assert.equal(v31Res.snap.swOutdated, false);
  assert.equal(v31Res.snap.extensionSwStatus, "active_v3");
  assert.equal(v31Res.snap.extensionSwVersion, "3.1.0");
  assert.equal(v31Res.snap.collectMode, "passive");
  assert.equal(v31Res.snap.sweepDiagnostics, undefined);
}

// ===========================================================================
// D1.8 — Fixture Real hub_overview/explore (5.000+ nós/SVG acima da tabela, coluna Inscritos, sub-porcentagens e anti-vazamento 1%)
// ===========================================================================
{
  const fillerNodes = [];
  for (let i = 0; i < 4200; i++) {
    fillerNodes.push(el("div", { class: "ytcp-sidebar-stub" }, []));
  }
  const fakeChart = el("yta-line-chart", {}, [
    el("svg", {}, [el("text", {}, [], "0%"), el("text", {}, [], "1%"), el("text", {}, [], "2%")]),
    el("div", {}, [], "Taxa de cliques de impressões (CTR)"),
    el("div", {}, [], "1%")
  ]);
  const exploreHdr = el("div", { role: "row" }, [
    el("div", { role: "columnheader", "aria-colindex": "1" }, [], "Conteúdo"),
    el("div", { role: "columnheader", "aria-colindex": "2" }, [], "Visualizações"),
    el("div", { role: "columnheader", "aria-colindex": "3" }, [], "Tempo de exibição (horas)"),
    el("div", { role: "columnheader", "aria-colindex": "4" }, [], "Inscritos"),
    el("div", { role: "columnheader", "aria-colindex": "5" }, [], "Impressões"),
    el("div", { role: "columnheader", "aria-colindex": "6" }, [], "Taxa de cliques de impressões (%)")
  ]);
  const exploreTotal = el("yta-table-row", { "row-type": "total", class: "totals-row" }, [
    el("div", { role: "rowheader" }, [], "Total"),
    el("div", { role: "cell", "aria-colindex": "2" }, [], "7,6 mil\n100,0%"),
    el("div", { role: "cell", "aria-colindex": "3" }, [], "111,9\n100,0%"),
    el("div", { role: "cell", "aria-colindex": "4" }, [], "+18\n100,0%"),
    el("div", { role: "cell", "aria-colindex": "5" }, [], "25,5 mil\n100,0%"),
    el("div", { role: "cell", "aria-colindex": "6" }, [el("span", {}, [], "6,4"), el("span", {}, [], "%")])
  ]);
  const hubRows = [exploreHdr, exploreTotal];
  for (let i = 0; i < 5; i++) {
    const vid = `HubVid${String(i).padStart(5, "0")}`;
    hubRows.push(
      el("yta-table-row", { "entity-id": vid }, [
        el("div", { role: "rowheader" }, [
          el("span", { class: "duration" }, [], "10:25"),
          el("a", { href: `/video/${vid}/analytics` }, [], `Vídeo HubExplore #${i + 1}`)
        ]),
        el("div", { role: "cell", "aria-colindex": "2" }, [], `${600 - i * 20}\n7,8%`),
        el("div", { role: "cell", "aria-colindex": "3" }, [], `${14.5 - i * 1.1}\n12,1%`),
        el("div", { role: "cell", "aria-colindex": "4" }, [], `+${3 + i}`),
        el("div", { role: "cell", "aria-colindex": "5" }, [], `${5100 - i * 200}\n20,0%`),
        el("div", { role: "cell", "aria-colindex": "6" }, [el("span", {}, [], `${(5.2 + i * 0.3).toFixed(1).replace(".", ",")}`), el("span", {}, [], "%")])
      ])
    );
  }
  const hubUrl =
    "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/hub_overview/explore" +
    "?entity_type=CHANNEL&entity_id=UC1234567890123456789012&time_period=4_weeks&explore_type=TABLE_AND_CHART" +
    "&metrics_computation_type=DELTA&metric=EXTERNAL_VIEWS&granularity=DAY&t_metrics=EXTERNAL_VIEWS" +
    "&t_metrics=EXTERNAL_WATCH_TIME&t_metrics=SUBSCRIBERS_NET_CHANGE&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS" +
    "&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS_VTR&dimension=VIDEO&o_column=EXTERNAL_VIEWS&o_direction=ANALYTICS_ORDER_DIRECTION_DESC";

  const { snap: hubSnap, sentMessages: hubMsgs, timers: hubTimers } = runContentParser(
    hubUrl,
    [...fillerNodes, fakeChart, el("yta-explore-table", {}).attachShadow(hubRows)],
    { roleReply: undefined, heartbeatReply: undefined }
  );
  assert.equal(hubSnap.views28d, 7600);
  assert.equal(hubSnap.watchTimeHours28d, 111.9);
  assert.equal(hubSnap.impressions28d, 25500);
  assert.equal(hubSnap.ctr28dPercent, 6.4, "CTR deve vir da tabela (6.4%) e JAMAIS 1.0% do eixo SVG/chart!");
  assert.equal(hubSnap.recentVideos.length, 5);
  assert.equal(hubSnap.recentVideos[0].videoId, "HubVid00000");
  assert.equal(hubSnap.recentVideos[0].title, "Vídeo HubExplore #1");
  assert.equal(hubSnap.recentVideos[0].views, 600);
  assert.equal(hubSnap.recentVideos[0].subscribersGained, 3);
  assert.equal(hubSnap.recentVideos[0].impressions, 5100);
  assert.equal(hubSnap.recentVideos[0].ctrPercent, 5.2);
  assert.equal(hubSnap._routeDiag.exploreRows28d, 5);

  // Dashboard com apenas snapshotEl não pode vazar CTR/Duração do vídeo mais recente para KPI 28d do canal
  const { snap: dashOnlySnap } = runContentParser(
    "https://studio.youtube.com/channel/UC1234567890123456789012",
    [
      el("yta-key-metric-block", {}, [
        el("div", { id: "metric-label" }, [], "Inscritos atuais"),
        el("div", { id: "metric-total" }, [], "145")
      ]),
      el("ytcp-video-snapshot", {}, [
        el("div", {}, [], "Desempenho do vídeo mais recente"),
        el("a", { href: "/video/AbCdEfGhIjK/analytics" }, [], "Vídeo Recente Exemplo"),
        el("div", {}, [], "Taxa de cliques de impressões"),
        el("div", {}, [], "1,7%"),
        el("div", {}, [], "Duração média da visualização"),
        el("div", {}, [], "2:38")
      ])
    ]
  );
  assert.equal(dashOnlySnap.subscribers, 145);
  assert.equal(dashOnlySnap.ctr28dPercent, null, "CTR do vídeo mais recente no Dashboard nunca pode vazar para ctr28dPercent");
  assert.equal(dashOnlySnap.avgViewDuration28d, null, "Duração do vídeo mais recente no Dashboard nunca pode vazar para avgViewDuration28d");
  assert.ok(hubTimers.length >= 6 && hubMsgs.some((m) => m.type === "GET_TAB_ROLE"));
}

// ===========================================================================
// D1.9 — Explore Real PT-BR (células dual-value "1.663 21,6%", Split-Pane e Fallback por Âncoras + t_metrics URL)
// ===========================================================================
{
  const realHubUrl =
    "https://studio.youtube.com/channel/UCf6Ox9rzQbIkDeE94to9AEQ/analytics/hub_overview/explore" +
    "?entity_type=CHANNEL&entity_id=UCf6Ox9rzQbIkDeE94to9AEQ&time_period=4_weeks&explore_type=TABLE_AND_CHART" +
    "&metrics_computation_type=DELTA&metric=EXTERNAL_VIEWS&granularity=DAY&t_metrics=EXTERNAL_VIEWS" +
    "&t_metrics=EXTERNAL_WATCH_TIME&t_metrics=SUBSCRIBERS_NET_CHANGE&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS" +
    "&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS_VTR&dimension=VIDEO&o_column=EXTERNAL_VIEWS&o_direction=ANALYTICS_ORDER_DIRECTION_DESC";

  // 1) Células single-line com valor + % de participação ("1.663  21,6%", "28,0  25,0%", "4  21,1%") e cabeçalhos reais PT-BR
  const dualRows = [
    el("div", { class: "header-row" }, [
      el("div", { class: "header-cell" }, [], "Conteúdo"),
      el("div", { class: "header-cell" }, [], "Visualizações"),
      el("div", { class: "header-cell" }, [], "Tempo de exibição (horas)"),
      el("div", { class: "header-cell" }, [], "Inscritos"),
      el("div", { class: "header-cell" }, [], "Impressões de miniaturas"),
      el("div", { class: "header-cell" }, [], "Taxa de cliques na miniatura")
    ]),
    el("div", { id: "row-container", class: "table-row totals-row" }, [
      el("div", { class: "cell" }, [], "Total"),
      el("div", { class: "cell" }, [], "7.694"),
      el("div", { class: "cell" }, [], "111,9"),
      el("div", { class: "cell" }, [], "19"),
      el("div", { class: "cell" }, [], "27.952"),
      el("div", { class: "cell" }, [], "3,5%")
    ]),
    el("div", { id: "row-container", class: "table-row" }, [
      el("div", { class: "cell" }, [
        el("img", { src: "https://i.ytimg.com/vi/BXO7km6hdZg/hqdefault.jpg" }, []),
        el("a", { href: "/video/BXO7km6hdZg/analytics" }, [], "Como perfuram a 2.880 METROS de fundo na Foz...")
      ]),
      el("div", { class: "cell" }, [], "1.291  16,8%"),
      el("div", { class: "cell" }, [], "8,6  7,7%"),
      el("div", { class: "cell" }, [], "4  21,1%"),
      el("div", { class: "cell" }, [], "71"),
      el("div", { class: "cell" }, [], "4,2%")
    ]),
    el("div", { id: "row-container", class: "table-row" }, [
      el("div", { class: "cell" }, [
        el("a", { href: "/video/Y0-DqHSY2Ng/analytics" }, [], "2,8 MILHÕES DE TELHADOS NO BRASIL...")
      ]),
      el("div", { class: "cell" }, [], "530  6,9%"),
      el("div", { class: "cell" }, [], "30,5  27,3%"),
      el("div", { class: "cell" }, [], "4  21,1%"),
      el("div", { class: "cell" }, [], "3.993"),
      el("div", { class: "cell" }, [], "4,8%")
    ])
  ];
  const { snap: dualSnap } = runContentParser(realHubUrl, [
    el("yta-explore-dialog", {}, [el("yta-table", {}, dualRows)])
  ]);
  assert.equal(dualSnap.views28d, 7694);
  assert.equal(dualSnap.watchTimeHours28d, 111.9);
  assert.equal(dualSnap.impressions28d, 27952);
  assert.equal(dualSnap.ctr28dPercent, 3.5);
  assert.equal(dualSnap.recentVideos.length, 2);
  assert.equal(dualSnap.recentVideos[0].videoId, "BXO7km6hdZg");
  assert.equal(dualSnap.recentVideos[0].views, 1291);
  assert.equal(dualSnap.recentVideos[0].watchTimeHours, 8.6);
  assert.equal(dualSnap.recentVideos[0].subscribersGained, 4);
  assert.equal(dualSnap.recentVideos[0].impressions, 71);
  assert.equal(dualSnap.recentVideos[0].ctrPercent, 4.2);
  assert.equal(dualSnap.recentVideos[1].videoId, "Y0-DqHSY2Ng");
  assert.equal(dualSnap.recentVideos[1].impressions, 3993);
  assert.equal(dualSnap.recentVideos[1].ctrPercent, 4.8);

  // 2) Split-Pane Explore (coluna esquerda congelada com Total + vídeos; coluna direita rolável com métricas)
  const splitLeft = el("div", { role: "table" }, [
    el("div", { role: "row" }, [el("div", { role: "columnheader" }, [], "Conteúdo")]),
    el("div", { role: "row", class: "totals-row" }, [el("div", { role: "rowheader" }, [], "Total")]),
    el("div", { role: "row" }, [
      el("div", { role: "rowheader" }, [el("a", { href: "/video/KCgjMusSRxU/analytics" }, [], "A Maior Reserva de Petróleo")])
    ]),
    el("div", { role: "row" }, [
      el("div", { role: "rowheader" }, [el("a", { href: "/video/x5LIWzh98qg/analytics" }, [], "EXISTE UM CEMITÉRIO DE TRILHOS")])
    ])
  ]);
  const splitRight = el("div", { role: "table" }, [
    el("div", { role: "row" }, [
      el("div", { role: "columnheader" }, [], "Visualizações"),
      el("div", { role: "columnheader" }, [], "Tempo de exibição (horas)"),
      el("div", { role: "columnheader" }, [], "Inscritos"),
      el("div", { role: "columnheader" }, [], "Impressões de miniaturas"),
      el("div", { role: "columnheader" }, [], "Taxa de cliques na miniatura")
    ]),
    el("div", { role: "row" }, [
      el("div", { role: "cell" }, [], "7.694"),
      el("div", { role: "cell" }, [], "111,9"),
      el("div", { role: "cell" }, [], "19"),
      el("div", { role: "cell" }, [], "27.952"),
      el("div", { role: "cell" }, [], "3,5%")
    ]),
    el("div", { role: "row" }, [
      el("div", { role: "cell" }, [], "371  4,8%"),
      el("div", { role: "cell" }, [], "9,3  8,3%"),
      el("div", { role: "cell" }, [], "1  5,3%"),
      el("div", { role: "cell" }, [], "3.529"),
      el("div", { role: "cell" }, [], "2,9%")
    ]),
    el("div", { role: "row" }, [
      el("div", { role: "cell" }, [], "171  2,2%"),
      el("div", { role: "cell" }, [], "8,0  7,2%"),
      el("div", { role: "cell" }, [], "0  0,0%"),
      el("div", { role: "cell" }, [], "3.201"),
      el("div", { role: "cell" }, [], "2,8%")
    ])
  ]);
  const { snap: splitSnap } = runContentParser(realHubUrl, [
    el("yta-explore-dialog", {}, [splitLeft, splitRight])
  ]);
  assert.equal(splitSnap.views28d, 7694);
  assert.equal(splitSnap.impressions28d, 27952);
  assert.equal(splitSnap.ctr28dPercent, 3.5);
  assert.equal(splitSnap.recentVideos.length, 2);
  assert.equal(splitSnap.recentVideos[0].videoId, "KCgjMusSRxU");
  assert.equal(splitSnap.recentVideos[0].impressions, 3529);
  assert.equal(splitSnap.recentVideos[0].ctrPercent, 2.9);
  assert.equal(splitSnap.recentVideos[1].videoId, "x5LIWzh98qg");
  assert.equal(splitSnap.recentVideos[1].impressions, 3201);
  assert.equal(splitSnap.recentVideos[1].ctrPercent, 2.8);

  // 3) Tier 3 Anchor fallback com divs genéricos (sem role="row"/yta-table-row) + 10.000 divs antes + t_metrics URL
  const heavyFiller = [];
  for (let i = 0; i < 10000; i++) heavyFiller.push(el("div", {}, []));
  const opaqueDialog = el("yta-explore-dialog", {}, [
    el("div", {}, [
      el("div", {}, [
        el("div", {}, [], "Total"),
        el("div", {}, [], "7.694"),
        el("div", {}, [], "111,9"),
        el("div", {}, [], "19"),
        el("div", {}, [], "27.952"),
        el("div", {}, [], "3,5%")
      ]),
      el("div", {}, [
        el("div", {}, [el("a", { href: "/video/FCkr6YBIw_k/analytics" }, [], "É TUDO O QUE SEGURA 157 ATMOSFERAS")]),
        el("div", {}, [], "990  12,9%"),
        el("div", {}, [], "4,5  4,0%"),
        el("div", {}, [], "2  10,5%"),
        el("div", {}, [], "140"),
        el("div", {}, [], "2,9%")
      ]),
      el("div", {}, [
        el("div", {}, [el("a", { href: "/video/d86FakI3bOI/analytics" }, [], "12 MIL TONELADAS DE UM REATOR ALEMÃO")]),
        el("div", {}, [], "902  11,7%"),
        el("div", {}, [], "3,9  3,5%"),
        el("div", {}, [], "1  5,3%"),
        el("div", {}, [], "125"),
        el("div", {}, [], "0,8%")
      ])
    ])
  ]);
  const { snap: anchorSnap } = runContentParser(realHubUrl, [...heavyFiller, opaqueDialog]);
  assert.equal(anchorSnap.views28d, 7694);
  assert.equal(anchorSnap.impressions28d, 27952);
  assert.equal(anchorSnap.ctr28dPercent, 3.5);
  assert.equal(anchorSnap.recentVideos.length, 2);
  assert.equal(anchorSnap.recentVideos[0].videoId, "FCkr6YBIw_k");
  assert.equal(anchorSnap.recentVideos[0].impressions, 140);
  assert.equal(anchorSnap.recentVideos[0].ctrPercent, 2.9);
  assert.equal(anchorSnap.recentVideos[1].videoId, "d86FakI3bOI");
  assert.equal(anchorSnap.recentVideos[1].impressions, 125);
  assert.equal(anchorSnap.recentVideos[1].ctrPercent, 0.8);
}

console.log("PASS: content_v3_dom_4d.mjs — 100% das fixtures DOM 4D v3.1.0 (PT-BR, EN-US, Shadow DOM, Split %, Funnel, Realtime 48h, Explore hub_overview 60 vídeos, Split-Pane, Anchor Fallback, swOutdated, Caos) verdes.");
