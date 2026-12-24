//! Local web console (`127.0.0.1:47190` by default): a single embedded page plus
//! a small JSON API. State-changing requests require the `X-Vigil: 1` header,
//! which browsers will not send cross-origin without a CORS pre-flight we never
//! approve — a cheap CSRF guard for a loopback-only tool.

use crate::ingest::IngestStats;
use crate::store::Store;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const INDEX: &str = include_str!("../ui/index.html");

const COMPONENTS: [&str; 4] = [
    "vigil-mon",
    "vigil-guard",
    "vigil-sentinel",
    "vigil-respond",
];

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Mutex<Store>>,
    pub stats: Arc<Mutex<IngestStats>>,
    pub rules: Arc<Vec<serde_json::Value>>,
    pub integrations: crate::integrations::SharedStats,
}

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

type R<T> = Result<Json<T>, ApiError>;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(|| async { Html(INDEX) }))
        .route("/api/summary", get(summary))
        .route("/api/health", get(health))
        .route("/api/search", get(search))
        .route("/api/record/{id}", get(record))
        .route("/api/story", get(story))
        .route("/api/incidents", get(incidents))
        .route("/api/incidents/{id}", get(incident).post(update_incident))
        .route("/api/rules", get(rules))
        .route("/api/response", get(response))
        .route("/api/stream", get(stream))
        .route("/metrics", get(metrics))
        .with_state(state)
}

async fn summary(State(s): State<AppState>) -> R<serde_json::Value> {
    let st = s.store.lock().unwrap();
    Ok(Json(
        serde_json::to_value(st.summary()?).unwrap_or_default(),
    ))
}

async fn health(State(s): State<AppState>) -> R<serde_json::Value> {
    let beats: serde_json::Map<String, serde_json::Value> = COMPONENTS
        .iter()
        .map(|n| (n.to_string(), json!(vigil_core::config::heartbeat_age(n))))
        .collect();
    let stats = s.stats.lock().unwrap().clone();
    Ok(Json(
        json!({ "heartbeat_age_secs": beats, "ingest": stats, "correlation_rules": s.rules.len() }),
    ))
}

#[derive(Deserialize)]
struct SearchQ {
    #[serde(default)]
    q: String,
    #[serde(default = "lim")]
    limit: i64,
    #[serde(default)]
    offset: i64,
}
fn lim() -> i64 {
    100
}

async fn search(State(s): State<AppState>, Query(q): Query<SearchQ>) -> R<serde_json::Value> {
    let st = s.store.lock().unwrap();
    let limit = q.limit.clamp(1, 1000);
    let records = st.search(&q.q, limit, q.offset.max(0))?;
    let count = st.count(&q.q)?;
    Ok(Json(json!({ "count": count, "records": records })))
}

async fn record(State(s): State<AppState>, Path(id): Path<i64>) -> R<serde_json::Value> {
    let st = s.store.lock().unwrap();
    match st.get(id)? {
        Some(r) => Ok(Json(serde_json::to_value(r).unwrap_or_default())),
        None => Err(ApiError(StatusCode::NOT_FOUND, format!("no record {id}"))),
    }
}

#[derive(Deserialize)]
struct StoryQ {
    pid: i64,
    ts: i64,
    #[serde(default = "story_win")]
    window_secs: i64,
}
fn story_win() -> i64 {
    900
}

async fn story(State(s): State<AppState>, Query(q): Query<StoryQ>) -> R<serde_json::Value> {
    let st = s.store.lock().unwrap();
    let recs = st.process_story(q.pid, q.ts, q.window_secs.clamp(1, 86_400) * 1000)?;
    Ok(Json(json!({ "records": recs })))
}

#[derive(Deserialize)]
struct IncQ {
    #[serde(default)]
    status: Option<String>,
}

async fn incidents(State(s): State<AppState>, Query(q): Query<IncQ>) -> R<serde_json::Value> {
    let st = s.store.lock().unwrap();
    Ok(Json(
        json!({ "incidents": st.incidents(q.status.as_deref(), 500)? }),
    ))
}

async fn incident(State(s): State<AppState>, Path(id): Path<i64>) -> R<serde_json::Value> {
    let st = s.store.lock().unwrap();
    let Some(i) = st.incident(id)? else {
        return Err(ApiError(StatusCode::NOT_FOUND, format!("no incident {id}")));
    };
    let evidence = st.get_many(&i.evidence)?;
    Ok(Json(json!({ "incident": i, "evidence": evidence })))
}

#[derive(Deserialize)]
struct IncUpdate {
    status: String,
    #[serde(default)]
    note: Option<String>,
}

async fn update_incident(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(u): Json<IncUpdate>,
) -> R<serde_json::Value> {
    if headers.get("x-vigil").and_then(|v| v.to_str().ok()) != Some("1") {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "missing X-Vigil header".into(),
        ));
    }
    let st = s.store.lock().unwrap();
    st.set_incident_status(id, &u.status, u.note.as_deref())?;
    Ok(Json(json!({ "ok": true })))
}

async fn rules(State(s): State<AppState>) -> R<serde_json::Value> {
    Ok(Json(json!({ "rules": s.rules.as_ref() })))
}

/// The snapshot vigil-respond maintains, or `null` when it is not running.
fn response_snapshot() -> serde_json::Value {
    let running = vigil_core::config::heartbeat_age("vigil-respond").is_some_and(|a| a < 60);
    std::fs::read(vigil_core::respond::status_path())
        .ok()
        .filter(|_| running)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

async fn response() -> Json<serde_json::Value> {
    Json(response_snapshot())
}

/// Server-sent events: `data` when records or incidents changed, `response`
/// (with the new snapshot) when containment state changed. Checked every second.
async fn stream(
    State(s): State<AppState>,
) -> Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>> {
    let start = (s, String::new(), String::new(), true);
    let events = futures_util::stream::unfold(start, |(s, mut data, mut resp, first)| async move {
        if !first {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        loop {
            // End the stream on shutdown, or graceful shutdown would wait for it.
            if vigil_core::signals::terminating() {
                return None;
            }
            let r = response_snapshot().to_string();
            if r != resp {
                resp = r;
                let e = SseEvent::default().event("response").data(&resp);
                return Some((Ok(e), (s, data, resp, true)));
            }
            let d = s.store.lock().unwrap().version().unwrap_or_default();
            if d != data {
                data = d;
                let e = SseEvent::default().event("data").data(&data);
                return Some((Ok(e), (s, data, resp, false)));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    Sse::new(events).keep_alive(KeepAlive::default())
}

/// Prometheus text exposition (scrape `http://127.0.0.1:47190/metrics`).
async fn metrics(State(s): State<AppState>) -> Result<Response, ApiError> {
    use std::fmt::Write as _;
    let mut o = String::new();
    let mut gauge = |name: &str, help: &str, kind: &str, rows: Vec<(String, f64)>| {
        let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}");
        for (labels, v) in rows {
            let _ = writeln!(o, "{name}{labels} {v}");
        }
    };
    let st = s.stats.lock().unwrap().clone();
    gauge(
        "vigil_sentinel_ingested_total",
        "Records ingested since start, by source.",
        "counter",
        st.ingested
            .iter()
            .map(|(k, v)| (format!("{{source=\"{}\"}}", k.replace('"', "")), *v as f64))
            .collect(),
    );
    gauge(
        "vigil_sentinel_parse_errors_total",
        "Unparseable source lines.",
        "counter",
        vec![(String::new(), st.parse_errors as f64)],
    );
    gauge(
        "vigil_sentinel_enriched_total",
        "Network alerts attributed to a process.",
        "counter",
        vec![(String::new(), st.enriched as f64)],
    );
    gauge(
        "vigil_sentinel_incidents_created_total",
        "Incidents created since start.",
        "counter",
        vec![(String::new(), st.incidents_created as f64)],
    );
    let summary = serde_json::to_value(s.store.lock().unwrap().summary()?)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let by = |key: &str, label: &str| -> Vec<(String, f64)> {
        summary[key]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|p| {
                        Some((
                            format!("{{{label}=\"{}\"}}", p[0].as_str()?),
                            p[1].as_f64()?,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    gauge(
        "vigil_sentinel_records_24h",
        "Records stored in the last 24 h, by severity.",
        "gauge",
        by("by_severity", "severity"),
    );
    gauge(
        "vigil_sentinel_open_incidents",
        "Open incidents, by severity.",
        "gauge",
        by("open_incidents", "severity"),
    );
    gauge(
        "vigil_guard_verdicts_24h",
        "vigil-guard decisions in the last 24 h.",
        "gauge",
        by("guard_verdicts", "verdict"),
    );
    gauge(
        "vigil_heartbeat_age_seconds",
        "Seconds since each component last wrote its heartbeat (absent = never).",
        "gauge",
        COMPONENTS
            .iter()
            .filter_map(|n| {
                Some((
                    format!("{{component=\"{n}\"}}"),
                    vigil_core::config::heartbeat_age(n)? as f64,
                ))
            })
            .collect(),
    );
    let resp = response_snapshot();
    gauge(
        "vigil_response_actions_total",
        "vigil-respond actions by outcome, since installation.",
        "counter",
        resp["counters"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| Some((format!("{{outcome=\"{k}\"}}"), v.as_f64()?)))
            .collect(),
    );
    gauge(
        "vigil_response_current",
        "vigil-respond actions waiting for approval or in force.",
        "gauge",
        ["pending", "active"]
            .iter()
            .filter_map(|k| {
                let n = resp[*k].as_array()?.len() as f64;
                Some((format!("{{state=\"{k}\"}}"), n))
            })
            .collect(),
    );
    let i = s.integrations.lock().unwrap().clone();
    gauge(
        "vigil_integration_events_total",
        "Integration deliveries by integration and outcome.",
        "counter",
        [
            ("webhook", "sent", i.webhook_sent),
            ("webhook", "failed", i.webhook_failed),
            ("syslog", "sent", i.syslog_sent),
            ("syslog", "failed", i.syslog_failed),
            ("crowdsec", "banned", i.crowdsec_bans),
            ("crowdsec", "dry_run", i.crowdsec_dry_run),
            ("crowdsec", "skipped", i.crowdsec_skipped),
            ("queue", "dropped", i.queue_dropped),
        ]
        .iter()
        .map(|(a, b, v)| {
            (
                format!("{{integration=\"{a}\",outcome=\"{b}\"}}"),
                *v as f64,
            )
        })
        .collect(),
    );
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        o,
    )
        .into_response())
}
