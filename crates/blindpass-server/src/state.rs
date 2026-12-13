use blindpass_core::{
    AttributeIssuer, DEFAULT_MAX_SPENT_NONCES, IssuerDirectory, IssuerPublicInfo, Token,
    TokenRequest, TokenVerifier,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Per-source token-bucket rate limiter (exact IPv4 host or IPv6 /64 prefix)
/// with 60-second idle age-out before safety cap.
struct Bucket {
    tokens: f64,
    last_sec: f64,
}

pub struct ServerState {
    issuer: AttributeIssuer,
    verifiers: Mutex<HashMap<String, TokenVerifier>>,
    ip_buckets: Mutex<HashMap<String, Bucket>>,
    static_dir: Option<std::path::PathBuf>,
    started_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn source_bucket_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segs[0], segs[1], segs[2], segs[3]
            )
        }
    }
}

pub const DEMO_SITES: &[(&str, &str)] = &[
    ("social-feed", "Public Social Feed (18+ Gate)"),
    ("model-hub", "Open-Weight AI Model Hub (TRACE-Style Gate)"),
    ("civic-forum", "Encrypted Discussion Forum (Verified Adult)"),
];

impl ServerState {
    pub fn new(issuer_name: &str, attribute: &str, static_dir: Option<std::path::PathBuf>) -> Self {
        let issuer = AttributeIssuer::generate(issuer_name, attribute)
            .expect("RSA-2048 attribute issuer key generation must succeed");
        let challenge = issuer
            .universal_challenge()
            .expect("universal challenge must build");
        let mut verifiers = HashMap::new();
        for (site_id, _) in DEMO_SITES {
            let v = TokenVerifier::new(issuer.spki_der(), &challenge, DEFAULT_MAX_SPENT_NONCES)
                .expect("verifier init must succeed");
            verifiers.insert((*site_id).to_string(), v);
        }
        Self {
            issuer,
            verifiers: Mutex::new(verifiers),
            ip_buckets: Mutex::new(HashMap::new()),
            static_dir,
            started_at_ms: now_ms(),
        }
    }

    pub fn static_dir(&self) -> Option<&std::path::Path> {
        self.static_dir.as_deref()
    }

    pub fn started_at_ms(&self) -> u64 {
        self.started_at_ms
    }

    pub fn issuer_public_info(&self) -> blindpass_core::Result<IssuerPublicInfo> {
        self.issuer.public_info()
    }

    pub fn issuer_directory(&self) -> IssuerDirectory {
        self.issuer.directory("/api/issuer/issue-batch")
    }

    pub fn www_authenticate_header(&self) -> String {
        self.issuer
            .public_info()
            .map(|i| i.www_authenticate)
            .unwrap_or_default()
    }

    /// Dual-key IP rate limit: 15 requests/sec burst 30, idle buckets aged out after 60s.
    pub fn allow_request(&self, ip: IpAddr) -> bool {
        let now_s = now_ms() as f64 / 1000.0;
        let key = source_bucket_key(ip);
        let Ok(mut map) = self.ip_buckets.lock() else {
            return false;
        };
        if map.len() > 2048 {
            let cutoff = now_s - 60.0;
            map.retain(|_, b| b.last_sec >= cutoff);
            if map.len() > 4096 {
                map.clear();
            }
        }
        let b = map.entry(key).or_insert(Bucket {
            tokens: 30.0,
            last_sec: now_s,
        });
        let elapsed = (now_s - b.last_sec).max(0.0);
        b.tokens = (b.tokens + elapsed * 15.0).min(30.0);
        b.last_sec = now_s;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Blind-sign a bounded batch of RFC 9578 TokenRequests. Zero PII or IP stored.
    pub fn blind_sign_batch(&self, reqs_b64: &[String]) -> blindpass_core::Result<Vec<String>> {
        let mut parsed = Vec::with_capacity(reqs_b64.len());
        for s in reqs_b64 {
            parsed.push(TokenRequest::from_base64url(s)?);
        }
        let resps = self.issuer.blind_sign_batch(&parsed)?;
        resps.iter().map(|r| r.to_base64url()).collect()
    }

    /// Verify and atomically redeem an RFC 9577 `Authorization: PrivateToken ...` header
    /// for one of the independent demo verifier sites.
    pub fn redeem_for_site(
        &self,
        site_id: &str,
        auth_header: &str,
    ) -> Result<(Token, usize), (&'static str, String)> {
        let token = Token::from_authorization_header(auth_header)
            .map_err(|e| ("invalid_header", e.to_string()))?;
        let mut map = self
            .verifiers
            .lock()
            .map_err(|_| ("internal_error", "verifier lock poisoned".to_string()))?;
        let verifier = map
            .get_mut(site_id)
            .ok_or(("unknown_site", format!("unknown verifier site '{site_id}'")))?;
        match verifier.redeem(&token) {
            Ok(()) => Ok((token, verifier.spent_count())),
            Err(blindpass_core::BlindPassError::TokenReplay) => Err((
                "token_replay",
                "Token nonce already spent at this site (replay blocked)".to_string(),
            )),
            Err(e) => Err(("invalid_token", e.to_string())),
        }
    }
}
