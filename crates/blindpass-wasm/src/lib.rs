use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use blindpass_core::{
    AttributeIssuer, BlindTokenState, DEFAULT_MAX_SPENT_NONCES, IssuerAuditRow, Token,
    TokenChallenge, TokenRequest, TokenResponse, TokenVerifier, VerifierAuditRow,
    finalize_token_batch, prepare_token_batch, run_collusion_audit,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

fn js_err(err: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&err.to_string())
}

#[derive(Serialize)]
struct PreparedItemPreview {
    index: usize,
    nonce_hex: String,
    blinding_factor_fingerprint: String,
    blinded_msg_hex: String,
    token_request_b64url: String,
}

#[derive(Serialize)]
struct PreparedBatchSummary {
    count: usize,
    challenge_digest_hex: String,
    token_key_id_hex: String,
    items: Vec<PreparedItemPreview>,
}

#[derive(Serialize)]
struct SignedItemPreview {
    index: usize,
    blind_sig_hex: String,
    token_response_b64url: String,
}

#[derive(Serialize)]
struct FinalizedTokenView {
    token_type: u16,
    nonce_hex: String,
    challenge_digest_hex: String,
    token_key_id_hex: String,
    authenticator_hex: String,
    byte_length: usize,
    token_b64url: String,
    authorization_header: String,
}

fn token_to_view(t: &Token) -> Result<FinalizedTokenView, blindpass_core::BlindPassError> {
    let raw = t.to_bytes()?;
    Ok(FinalizedTokenView {
        token_type: t.token_type,
        nonce_hex: hex::encode(t.nonce),
        challenge_digest_hex: hex::encode(t.challenge_digest),
        token_key_id_hex: hex::encode(t.token_key_id),
        authenticator_hex: hex::encode(&t.authenticator),
        byte_length: raw.len(),
        token_b64url: t.to_base64url()?,
        authorization_header: t.authorization_header()?,
    })
}

/// Local Issuer handle for client-side interactive simulation or testing.
#[wasm_bindgen]
pub struct WasmIssuer {
    inner: AttributeIssuer,
}

#[wasm_bindgen]
impl WasmIssuer {
    #[wasm_bindgen(constructor)]
    pub fn new(issuer_name: &str, attribute: &str) -> Result<WasmIssuer, JsValue> {
        let inner = AttributeIssuer::generate(issuer_name, attribute).map_err(js_err)?;
        Ok(Self { inner })
    }

    pub fn public_info_json(&self) -> Result<String, JsValue> {
        let info = self.inner.public_info().map_err(js_err)?;
        serde_json::to_string(&info).map_err(js_err)
    }

    pub fn directory_json(&self, request_uri: &str) -> Result<String, JsValue> {
        let dir = self.inner.directory(request_uri);
        serde_json::to_string(&dir).map_err(js_err)
    }

    /// Blind-sign a JSON array of base64url RFC 9578 TokenRequests.
    pub fn blind_sign_batch_json(&self, requests_b64_json: &str) -> Result<String, JsValue> {
        let req_strs: Vec<String> = serde_json::from_str(requests_b64_json).map_err(js_err)?;
        let mut reqs = Vec::with_capacity(req_strs.len());
        for s in &req_strs {
            reqs.push(TokenRequest::from_base64url(s).map_err(js_err)?);
        }
        let resps = self.inner.blind_sign_batch(&reqs).map_err(js_err)?;
        let mut out = Vec::with_capacity(resps.len());
        for (index, resp) in resps.iter().enumerate() {
            out.push(SignedItemPreview {
                index,
                blind_sig_hex: hex::encode(&resp.blind_sig),
                token_response_b64url: resp.to_base64url().map_err(js_err)?,
            });
        }
        serde_json::to_string(&out).map_err(js_err)
    }
}

/// Client-side blinding batch handle. Holds blinding factors `r` strictly inside
/// WASM linear memory and zeroizes them immediately upon `finalize_json` or drop.
#[wasm_bindgen]
pub struct WasmBlindBatch {
    spki_der: Vec<u8>,
    states: Option<Vec<BlindTokenState>>,
    summary_json: String,
}

#[wasm_bindgen]
impl WasmBlindBatch {
    /// Prepare `count` blinded RFC 9578 TokenRequests in WASM memory.
    #[wasm_bindgen(constructor)]
    pub fn prepare(
        issuer_spki_b64url: &str,
        challenge_b64url: &str,
        count: usize,
    ) -> Result<WasmBlindBatch, JsValue> {
        let spki_der = URL_SAFE_NO_PAD
            .decode(issuer_spki_b64url)
            .map_err(|_| js_err("invalid issuer SPKI base64url"))?;
        let challenge = TokenChallenge::from_base64url(challenge_b64url).map_err(js_err)?;
        let challenge_digest = challenge.digest().map_err(js_err)?;
        let (reqs, states) = prepare_token_batch(&spki_der, &challenge, count).map_err(js_err)?;

        let token_key_id_hex = states
            .first()
            .map(|s| hex::encode(s.token_key_id()))
            .unwrap_or_default();

        let mut items = Vec::with_capacity(reqs.len());
        for (index, (req, st)) in reqs.iter().zip(states.iter()).enumerate() {
            items.push(PreparedItemPreview {
                index,
                nonce_hex: hex::encode(st.nonce()),
                blinding_factor_fingerprint: st.blinding_factor_fingerprint_hex(),
                blinded_msg_hex: hex::encode(&req.blinded_msg),
                token_request_b64url: req.to_base64url().map_err(js_err)?,
            });
        }

        let summary = PreparedBatchSummary {
            count: reqs.len(),
            challenge_digest_hex: hex::encode(challenge_digest),
            token_key_id_hex,
            items,
        };
        let summary_json = serde_json::to_string(&summary).map_err(js_err)?;

        Ok(Self {
            spki_der,
            states: Some(states),
            summary_json,
        })
    }

    pub fn summary_json(&self) -> String {
        self.summary_json.clone()
    }

    /// Unblind a JSON array of base64url TokenResponses, verify every resulting RSA-PSS
    /// signature, and immediately consume/zeroize all blinding factors `r`.
    pub fn finalize_json(&mut self, responses_b64_json: &str) -> Result<String, JsValue> {
        let states = self
            .states
            .take()
            .ok_or_else(|| js_err("blind batch already finalized and zeroized"))?;
        let resp_strs: Vec<String> = serde_json::from_str(responses_b64_json).map_err(js_err)?;
        let mut resps = Vec::with_capacity(resp_strs.len());
        for s in &resp_strs {
            resps.push(TokenResponse::from_base64url(s).map_err(js_err)?);
        }
        let tokens = finalize_token_batch(&self.spki_der, states, &resps).map_err(js_err)?;
        let mut views = Vec::with_capacity(tokens.len());
        for t in &tokens {
            views.push(token_to_view(t).map_err(js_err)?);
        }
        serde_json::to_string(&views).map_err(js_err)
    }
}

/// Verifier handle simulating a Website checking RFC 9578 tokens using only the Issuer's public key.
#[wasm_bindgen]
pub struct WasmVerifier {
    inner: TokenVerifier,
}

#[wasm_bindgen]
impl WasmVerifier {
    #[wasm_bindgen(constructor)]
    pub fn new(issuer_spki_b64url: &str, challenge_b64url: &str) -> Result<WasmVerifier, JsValue> {
        let spki_der = URL_SAFE_NO_PAD
            .decode(issuer_spki_b64url)
            .map_err(|_| js_err("invalid issuer SPKI base64url"))?;
        let challenge = TokenChallenge::from_base64url(challenge_b64url).map_err(js_err)?;
        let inner =
            TokenVerifier::new(&spki_der, &challenge, DEFAULT_MAX_SPENT_NONCES).map_err(js_err)?;
        Ok(Self { inner })
    }

    pub fn redeem_authorization_header(&mut self, header: &str) -> Result<String, JsValue> {
        let token = Token::from_authorization_header(header).map_err(js_err)?;
        self.inner.redeem(&token).map_err(js_err)?;
        let view = token_to_view(&token).map_err(js_err)?;
        serde_json::to_string(&view).map_err(js_err)
    }

    pub fn redeem_token_b64url(&mut self, token_b64url: &str) -> Result<String, JsValue> {
        let token = Token::from_base64url(token_b64url).map_err(js_err)?;
        self.inner.redeem(&token).map_err(js_err)?;
        let view = token_to_view(&token).map_err(js_err)?;
        serde_json::to_string(&view).map_err(js_err)
    }

    pub fn spent_count(&self) -> usize {
        self.inner.spent_count()
    }
}

/// Inspect any base64url RFC 9578 Token or RFC 9577 `Authorization: PrivateToken ...` header.
#[wasm_bindgen]
pub fn inspect_token_json(input: &str) -> Result<String, JsValue> {
    let token = Token::from_authorization_header(input)
        .or_else(|_| Token::from_base64url(input.trim()))
        .map_err(js_err)?;
    let view = token_to_view(&token).map_err(js_err)?;
    serde_json::to_string(&view).map_err(js_err)
}

/// Strictly parse an RFC 9577 `Authorization: PrivateToken ...` header via Rust core.
#[wasm_bindgen]
pub fn parse_authorization_header_json(header: &str) -> Result<String, JsValue> {
    let token = Token::from_authorization_header(header).map_err(js_err)?;
    let view = token_to_view(&token).map_err(js_err)?;
    serde_json::to_string(&view).map_err(js_err)
}

/// Flip 1 bit in a base64url Token (for adversarial tamper verification demos).
#[wasm_bindgen]
pub fn tamper_token_b64url(token_b64url: &str, byte_index: usize) -> Result<String, JsValue> {
    let mut raw = URL_SAFE_NO_PAD
        .decode(token_b64url.trim())
        .map_err(|_| js_err("invalid base64url token"))?;
    if raw.is_empty() {
        return Err(js_err("empty token"));
    }
    let idx = byte_index % raw.len();
    raw[idx] ^= 0x01;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

#[derive(Deserialize)]
struct CollusionInput {
    issuer_rows: Vec<IssuerAuditRow>,
    verifier_rows: Vec<VerifierAuditRow>,
}

/// Run the real cryptographic + operational timing collusion analyzer.
#[wasm_bindgen]
pub fn run_collusion_audit_json(payload_json: &str) -> Result<String, JsValue> {
    let input: CollusionInput = serde_json::from_str(payload_json).map_err(js_err)?;
    let report = run_collusion_audit(&input.issuer_rows, &input.verifier_rows);
    serde_json::to_string(&report).map_err(js_err)
}
