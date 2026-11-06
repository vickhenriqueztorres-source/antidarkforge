//! Baseline de latência (RTT) por host e por grupo de rede (§6.13 / R-RN-35..39, R-NX-04).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Amostra de latência RTT coletada para um host e opcionalmente um `group_id` (`net-a`, `net-b`, `net-c` — R-NX-04).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RttSampleRecord {
    pub host_id: Uuid,
    pub group_id: Option<String>,
    pub target: String,
    pub rtt_ms: f64,
    pub loss_pct: f64,
    pub sampled_at: DateTime<Utc>,
}

/// Resumo estatístico do baseline de RTT por host/grupo (§6.13, R-NX-04).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RttBaselineSummary {
    pub host_id: Uuid,
    pub group_id: Option<String>,
    pub sample_count: usize,
    pub median_rtt_ms: f64,
    pub p95_rtt_ms: f64,
    pub avg_loss_pct: f64,
}

/// Calcula o baseline (mediana e p95) de amostras de RTT para um host e `group_id` (§6.13, R-NX-04).
pub fn compute_rtt_baseline(
    host_id: Uuid,
    group_id: Option<&str>,
    samples: &[RttSampleRecord],
) -> Option<RttBaselineSummary> {
    let filtered: Vec<&RttSampleRecord> = samples
        .iter()
        .filter(|s| s.host_id == host_id && s.group_id.as_deref() == group_id)
        .collect();

    if filtered.is_empty() {
        return None;
    }

    let mut rtts: Vec<f64> = filtered.iter().map(|s| s.rtt_ms).collect();
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let n = rtts.len();
    let median_rtt_ms = if n % 2 == 1 {
        rtts[n / 2]
    } else {
        (rtts[n / 2 - 1] + rtts[n / 2]) / 2.0
    };

    let p95_idx = ((n as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let p95_rtt_ms = rtts[p95_idx];

    let avg_loss_pct = filtered.iter().map(|s| s.loss_pct).sum::<f64>() / (n as f64);

    Some(RttBaselineSummary {
        host_id,
        group_id: group_id.map(str::to_string),
        sample_count: n,
        median_rtt_ms,
        p95_rtt_ms,
        avg_loss_pct,
    })
}
