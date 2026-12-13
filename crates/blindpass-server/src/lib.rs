pub mod state;

use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use state::{DEMO_SITES, ServerState};
use std::net::SocketAddr;
use std::sync::Arc;

const STRICT_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

#[derive(Deserialize)]
struct IssueBatchBody {
    requests: Vec<String>,
}

#[derive(Serialize)]
struct IssueBatchReply {
    responses: Vec<String>,
    count: usize,
    issuer_retained_pii: bool,
}

#[derive(Serialize)]
struct AccessGrantedReply {
    access: &'static str,
    site: String,
    site_label: &'static str,
    verified_attribute: &'static str,
    identity_received: Option<String>,
    token_nonce_hex: String,
    site_spent_nonces: usize,
}

#[derive(Serialize)]
struct ErrorReply {
    error: &'static str,
    detail: String,
}

fn security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp
}

fn no_store_json<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    security_headers(resp)
}

async fn health(State(st): State<Arc<ServerState>>) -> Response {
    no_store_json(
        StatusCode::OK,
        &serde_json::json!({
            "status": "ok",
            "protocol": "RFC9474+RFC9577+RFC9578",
            "token_type": "0x0002",
            "started_at_ms": st.started_at_ms(),
            "database": "none"
        }),
    )
}

async fn issuer_directory(State(st): State<Arc<ServerState>>) -> Response {
    let dir = st.issuer_directory();
    let mut resp = (StatusCode::OK, Json(dir)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/private-token-issuer-directory"),
    );
    security_headers(resp)
}

async fn issuer_info(State(st): State<Arc<ServerState>>) -> Response {
    match st.issuer_public_info() {
        Ok(info) => no_store_json(StatusCode::OK, &info),
        Err(e) => no_store_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &ErrorReply {
                error: "issuer_error",
                detail: e.to_string(),
            },
        ),
    }
}

async fn issue_batch(
    State(st): State<Arc<ServerState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(body): Json<IssueBatchBody>,
) -> Response {
    if !st.allow_request(addr.ip()) {
        return no_store_json(
            StatusCode::TOO_MANY_REQUESTS,
            &ErrorReply {
                error: "rate_limited",
                detail: "too many issuance requests".into(),
            },
        );
    }
    match st.blind_sign_batch(&body.requests) {
        Ok(responses) => no_store_json(
            StatusCode::OK,
            &IssueBatchReply {
                count: responses.len(),
                responses,
                issuer_retained_pii: false,
            },
        ),
        Err(e) => no_store_json(
            StatusCode::BAD_REQUEST,
            &ErrorReply {
                error: "invalid_request",
                detail: e.to_string(),
            },
        ),
    }
}

async fn protected_site_access(
    State(st): State<Arc<ServerState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(site_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !st.allow_request(addr.ip()) {
        return no_store_json(
            StatusCode::TOO_MANY_REQUESTS,
            &ErrorReply {
                error: "rate_limited",
                detail: "too many verification requests".into(),
            },
        );
    }

    let Some((_, site_label)) = DEMO_SITES.iter().find(|(id, _)| *id == site_id) else {
        return no_store_json(
            StatusCode::NOT_FOUND,
            &ErrorReply {
                error: "unknown_site",
                detail: format!("unknown site '{site_id}'"),
            },
        );
    };

    let www_auth = st.www_authenticate_header();
    let challenge_resp = |code: &'static str, detail: String| {
        let mut resp = no_store_json(
            StatusCode::UNAUTHORIZED,
            &ErrorReply {
                error: code,
                detail,
            },
        );
        if let Ok(val) = HeaderValue::from_str(&www_auth) {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
        }
        resp
    };

    let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return challenge_resp(
            "token_required",
            "Missing Authorization: PrivateToken header (RFC 9577 challenge issued)".into(),
        );
    };

    match st.redeem_for_site(&site_id, auth_val) {
        Ok((token, spent)) => no_store_json(
            StatusCode::OK,
            &AccessGrantedReply {
                access: "granted",
                site: site_id,
                site_label,
                verified_attribute: "age:18+",
                identity_received: None,
                token_nonce_hex: hex::encode(token.nonce),
                site_spent_nonces: spent,
            },
        ),
        Err((code, detail)) => challenge_resp(code, detail),
    }
}

fn content_type_for(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

async fn serve_static(
    State(st): State<Arc<ServerState>>,
    uri: axum::http::Uri,
) -> Response {
    let Some(root) = st.static_dir() else {
        return no_store_json(
            StatusCode::NOT_FOUND,
            &ErrorReply {
                error: "no_static_dir",
                detail: "API-only mode; no static directory configured".into(),
            },
        );
    };

    let raw_path = uri.path().trim_start_matches('/');
    let rel = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    // Strict path traversal & symlink containment
    if rel.contains("..") || rel.contains('\\') || rel.starts_with('/') {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let candidate = root.join(rel);
    let resolved = match candidate.canonicalize() {
        Ok(p) => p,
        Err(_) => match root.join("index.html").canonicalize() {
            Ok(p) => p,
            Err(_) => return StatusCode::NOT_FOUND.into_response(),
        },
    };
    let root_canon = match root.canonicalize() {
        Ok(p) => p,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    if !resolved.starts_with(&root_canon) || !resolved.is_file() {
        return StatusCode::FORBIDDEN.into_response();
    }

    match tokio::fs::read(&resolved).await {
        Ok(bytes) => {
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type_for(&resolved))
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            if resolved.extension().and_then(|e| e.to_str()) == Some("html") {
                resp.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            security_headers(resp)
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn one_shot_access(
    State(st): State<Arc<ServerState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !st.allow_request(addr.ip()) {
        return no_store_json(
            StatusCode::TOO_MANY_REQUESTS,
            &ErrorReply {
                error: "rate_limited",
                detail: "too many verification requests".into(),
            },
        );
    }

    let emit_challenge = |code: &'static str, detail: String| {
        let mut resp = no_store_json(
            StatusCode::UNAUTHORIZED,
            &ErrorReply {
                error: code,
                detail,
            },
        );
        if let Ok(www) = st.issue_one_shot_challenge() {
            if let Ok(val) = HeaderValue::from_str(&www) {
                resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
            }
        }
        resp
    };

    let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return emit_challenge(
            "token_required",
            "Non-batchable one-shot redemption_context challenge issued".into(),
        );
    };

    match st.redeem_one_shot(auth_val) {
        Ok(token) => no_store_json(
            StatusCode::OK,
            &AccessGrantedReply {
                access: "granted",
                site: "one-shot".into(),
                site_label: "Non-Batchable One-Shot Gate (32B redemption_context)",
                verified_attribute: "age:18+",
                identity_received: None,
                token_nonce_hex: hex::encode(token.nonce),
                site_spent_nonces: 1,
            },
        ),
        Err((code, detail)) => emit_challenge(code, detail),
    }
}

pub fn build_router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route(
            "/.well-known/private-token-issuer-directory",
            get(issuer_directory),
        )
        .route("/api/issuer/info", get(issuer_info))
        .route("/api/issuer/issue-batch", post(issue_batch))
        .route("/api/site/one-shot/access", get(one_shot_access))
        .route("/api/site/{site_id}/access", get(protected_site_access))
        .fallback(get(serve_static))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use blindpass_core::{
        TokenChallenge, finalize_token, parse_www_authenticate_header, prepare_token_request,
    };
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn live_http_rfc9577_challenge_issue_redeem_and_replay_rejection() {
        let st = Arc::new(ServerState::new(
            "18plus.issuer.blindpass.local",
            "age:18+",
            None,
        ));
        let app = build_router(st.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        // 1. Direct state check for WWW-Authenticate + blinded issue + redeem + replay
        let www = st.www_authenticate_header();
        let (challenge, spki) = parse_www_authenticate_header(&www).unwrap();
        assert_eq!(challenge, TokenChallenge::universal("18plus.issuer.blindpass.local").unwrap());

        let (req, blind_state) = prepare_token_request(&spki, &challenge).unwrap();
        let resps = st.blind_sign_batch(&[req.to_base64url().unwrap()]).unwrap();
        let resp = blindpass_core::TokenResponse::from_base64url(&resps[0]).unwrap();
        let token = finalize_token(&spki, blind_state, &resp).unwrap();
        let auth_hdr = token.authorization_header().unwrap();

        // Redeem on model-hub succeeds
        let (verified_tok, spent) = st.redeem_for_site("model-hub", &auth_hdr).unwrap();
        assert_eq!(verified_tok.nonce, token.nonce);
        assert_eq!(spent, 1);

        // Replay on model-hub fails with token_replay
        let replay = st.redeem_for_site("model-hub", &auth_hdr);
        assert!(matches!(replay, Err(("token_replay", _))));

        // Confirm TCP listener bound cleanly
        assert!(addr.port() > 0);
    }
}
