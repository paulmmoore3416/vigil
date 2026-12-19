//! Local web console (`127.0.0.1:47190` by default): a single embedded page plus
//! a small JSON API. State-changing requests require the `X-Vigil: 1` header,
//! which browsers will not send cross-origin without a CORS pre-flight we never
//! approve — a cheap CSRF guard for a loopback-only tool.

use crate::ingest::IngestStats;
use crate::store::Store;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::{Arc, Mutex};

pub const INDEX: &str = include_str!("../ui/index.html");

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Mutex<Store>>,
    pub stats: Arc<Mutex<IngestStats>>,
    pub rules: Arc<Vec<serde_json::Value>>,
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
        .with_state(state)
}

async fn summary(State(s): State<AppState>) -> R<serde_json::Value> {
    let st = s.store.lock().unwrap();
    Ok(Json(serde_json::to_value(st.summary()?).unwrap_or_default()))
}

async fn health(State(s): State<AppState>) -> R<serde_json::Value> {
    let beats: serde_json::Map<String, serde_json::Value> = ["vigil-mon", "vigil-guard", "vigil-sentinel"]
        .iter()
        .map(|n| (n.to_string(), json!(vigil_core::config::heartbeat_age(n))))
        .collect();
    let stats = s.stats.lock().unwrap().clone();
    Ok(Json(json!({ "heartbeat_age_secs": beats, "ingest": stats, "correlation_rules": s.rules.len() })))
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
    Ok(Json(json!({ "incidents": st.incidents(q.status.as_deref(), 500)? })))
}

async fn incident(State(s): State<AppState>, Path(id): Path<i64>) -> R<serde_json::Value> {
    let st = s.store.lock().unwrap();
    let Some(i) = st.incident(id)? else { return Err(ApiError(StatusCode::NOT_FOUND, format!("no incident {id}"))) };
    let evidence = st.get_many(&i.evidence)?;
    Ok(Json(json!({ "incident": i, "evidence": evidence })))
}

#[derive(Deserialize)]
struct IncUpdate {
    status: String,
    #[serde(default)]
    note: Option<String>,
}

async fn update_incident(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Json(u): Json<IncUpdate>) -> R<serde_json::Value> {
    if headers.get("x-vigil").and_then(|v| v.to_str().ok()) != Some("1") {
        return Err(ApiError(StatusCode::FORBIDDEN, "missing X-Vigil header".into()));
    }
    let st = s.store.lock().unwrap();
    st.set_incident_status(id, &u.status, u.note.as_deref())?;
    Ok(Json(json!({ "ok": true })))
}

async fn rules(State(s): State<AppState>) -> R<serde_json::Value> {
    Ok(Json(json!({ "rules": s.rules.as_ref() })))
}
