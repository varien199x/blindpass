use crate::error::{BlindPassError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// RFC 9578 Section 6: Blind RSA (2048-bit), publicly verifiable.
pub const TOKEN_TYPE_BLIND_RSA_2048: u16 = 0x0002;
/// 2048-bit RSA modulus / signature byte length.
pub const RSA_2048_BYTES: usize = 256;
/// Serialized RFC 9578 TokenRequest length: 2 (type) + 1 (truncated_key_id) + 256 (blinded_msg).
pub const TOKEN_REQUEST_BYTES: usize = 2 + 1 + RSA_2048_BYTES;
/// Serialized RFC 9578 Token length: 2 (type) + 32 (nonce) + 32 (challenge_digest) + 32 (key_id) + 256 (authenticator).
pub const TOKEN_BYTES: usize = 2 + 32 + 32 + 32 + RSA_2048_BYTES;
/// Length of authenticator input signed by RSABSSA-SHA384-PSS-Deterministic.
pub const TOKEN_INPUT_BYTES: usize = 2 + 32 + 32 + 32;

/// Hard bounds to prevent allocation DoS on untrusted headers/frames.
pub const MAX_ISSUER_NAME_LEN: usize = 253;
pub const MAX_ORIGIN_INFO_LEN: usize = 512;
pub const MAX_CHALLENGE_BYTES: usize = 1024;
pub const MAX_HEADER_BYTES: usize = 4096;

/// Sanitize and validate ASCII hostname/issuer strings (rejects control, BiDi, whitespace).
pub fn validate_ascii_token_str(input: &str, max_len: usize, allow_empty: bool) -> Result<()> {
    if !allow_empty && input.is_empty() {
        return Err(BlindPassError::WireFormat("empty field".into()));
    }
    if input.len() > max_len {
        return Err(BlindPassError::WireFormat(format!(
            "field length {} exceeds max {}",
            input.len(),
            max_len
        )));
    }
    if !input.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b',')
    }) {
        return Err(BlindPassError::WireFormat(
            "invalid characters in hostname/issuer field".into(),
        ));
    }
    Ok(())
}

/// RFC 9577 Section 2.1 TokenChallenge structure.
///
/// ```text
/// struct {
///     uint16_t token_type;
///     opaque issuer_name<1..2^16-1>;
///     opaque redemption_context<0..32>;
///     opaque origin_info<0..2^16-1>;
/// } TokenChallenge;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenChallenge {
    pub token_type: u16,
    pub issuer_name: String,
    /// Either 0 bytes (cross-origin batchable attribute pass) or 32 bytes (fresh context-bound).
    pub redemption_context: Vec<u8>,
    /// Comma-separated ASCII origins, or empty for universal issuer-scoped attribute passes.
    pub origin_info: String,
}

impl TokenChallenge {
    /// Create a universal, batch-mintable RFC 9577 challenge for an attribute issuer
    /// (empty `redemption_context` and empty `origin_info` per RFC 9577 Section 2.1.1).
    pub fn universal(issuer_name: impl Into<String>) -> Result<Self> {
        let issuer_name = issuer_name.into();
        validate_ascii_token_str(&issuer_name, MAX_ISSUER_NAME_LEN, false)?;
        Ok(Self {
            token_type: TOKEN_TYPE_BLIND_RSA_2048,
            issuer_name,
            redemption_context: Vec::new(),
            origin_info: String::new(),
        })
    }

    /// Create an origin- and context-bound RFC 9577 challenge (32-byte redemption context).
    pub fn origin_bound(
        issuer_name: impl Into<String>,
        redemption_context: [u8; 32],
        origin_info: impl Into<String>,
    ) -> Result<Self> {
        let issuer_name = issuer_name.into();
        let origin_info = origin_info.into();
        validate_ascii_token_str(&issuer_name, MAX_ISSUER_NAME_LEN, false)?;
        validate_ascii_token_str(&origin_info, MAX_ORIGIN_INFO_LEN, true)?;
        Ok(Self {
            token_type: TOKEN_TYPE_BLIND_RSA_2048,
            issuer_name,
            redemption_context: redemption_context.to_vec(),
            origin_info,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.token_type != TOKEN_TYPE_BLIND_RSA_2048 {
            return Err(BlindPassError::UnsupportedTokenType(self.token_type));
        }
        validate_ascii_token_str(&self.issuer_name, MAX_ISSUER_NAME_LEN, false)?;
        validate_ascii_token_str(&self.origin_info, MAX_ORIGIN_INFO_LEN, true)?;
        if self.redemption_context.len() != 0 && self.redemption_context.len() != 32 {
            return Err(BlindPassError::WireFormat(
                "redemption_context must be 0 or 32 bytes (RFC 9577)".into(),
            ));
        }
        let issuer_bytes = self.issuer_name.as_bytes();
        let origin_bytes = self.origin_info.as_bytes();
        let total = 2 + 2 + issuer_bytes.len() + 1 + self.redemption_context.len() + 2 + origin_bytes.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.token_type.to_be_bytes());
        out.extend_from_slice(&(issuer_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(issuer_bytes);
        out.push(self.redemption_context.len() as u8);
        out.extend_from_slice(&self.redemption_context);
        out.extend_from_slice(&(origin_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(origin_bytes);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 7 || bytes.len() > MAX_CHALLENGE_BYTES {
            return Err(BlindPassError::WireFormat("challenge length out of bounds".into()));
        }
        let mut pos = 0usize;
        let token_type = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        pos += 2;
        if token_type != TOKEN_TYPE_BLIND_RSA_2048 {
            return Err(BlindPassError::UnsupportedTokenType(token_type));
        }
        let issuer_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if issuer_len == 0 || issuer_len > MAX_ISSUER_NAME_LEN || pos + issuer_len > bytes.len() {
            return Err(BlindPassError::WireFormat("invalid issuer_name length".into()));
        }
        let issuer_name = std::str::from_utf8(&bytes[pos..pos + issuer_len])
            .map_err(|_| BlindPassError::WireFormat("issuer_name not UTF-8".into()))?
            .to_string();
        pos += issuer_len;
        validate_ascii_token_str(&issuer_name, MAX_ISSUER_NAME_LEN, false)?;

        if pos >= bytes.len() {
            return Err(BlindPassError::WireFormat("truncated redemption_context".into()));
        }
        let ctx_len = bytes[pos] as usize;
        pos += 1;
        if (ctx_len != 0 && ctx_len != 32) || pos + ctx_len + 2 > bytes.len() {
            return Err(BlindPassError::WireFormat(
                "invalid redemption_context length".into(),
            ));
        }
        let redemption_context = bytes[pos..pos + ctx_len].to_vec();
        pos += ctx_len;

        let origin_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if origin_len > MAX_ORIGIN_INFO_LEN || pos + origin_len != bytes.len() {
            return Err(BlindPassError::WireFormat(
                "invalid origin_info length or trailing bytes".into(),
            ));
        }
        let origin_info = std::str::from_utf8(&bytes[pos..pos + origin_len])
            .map_err(|_| BlindPassError::WireFormat("origin_info not UTF-8".into()))?
            .to_string();
        validate_ascii_token_str(&origin_info, MAX_ORIGIN_INFO_LEN, true)?;

        Ok(Self {
            token_type,
            issuer_name,
            redemption_context,
            origin_info,
        })
    }

    /// SHA-256 digest of the serialized TokenChallenge (RFC 9577 / RFC 9578).
    pub fn digest(&self) -> Result<[u8; 32]> {
        let raw = self.to_bytes()?;
        let mut h = Sha256::new();
        h.update(&raw);
        Ok(h.finalize().into())
    }

    pub fn to_base64url(&self) -> Result<String> {
        Ok(URL_SAFE_NO_PAD.encode(self.to_bytes()?))
    }

    pub fn from_base64url(s: &str) -> Result<Self> {
        if s.len() > MAX_HEADER_BYTES {
            return Err(BlindPassError::WireFormat("challenge base64url too long".into()));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| BlindPassError::WireFormat("invalid challenge base64url".into()))?;
        Self::from_bytes(&raw)
    }

    /// Build standard RFC 9577 `WWW-Authenticate` header value.
    pub fn www_authenticate_header(&self, token_key_spki_der: &[u8]) -> Result<String> {
        let challenge_b64 = self.to_base64url()?;
        let key_b64 = URL_SAFE_NO_PAD.encode(token_key_spki_der);
        Ok(format!(
            "PrivateToken challenge={challenge_b64}, token-key={key_b64}"
        ))
    }
}

/// RFC 9578 Section 6.1 TokenRequest structure.
///
/// ```text
/// struct {
///     uint16_t token_type = 0x0002;
///     uint8_t truncated_token_key_id;
///     uint8_t blinded_msg[256];
/// } TokenRequest;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRequest {
    pub token_type: u16,
    pub truncated_token_key_id: u8,
    pub blinded_msg: Vec<u8>,
}

impl TokenRequest {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.token_type != TOKEN_TYPE_BLIND_RSA_2048 {
            return Err(BlindPassError::UnsupportedTokenType(self.token_type));
        }
        if self.blinded_msg.len() != RSA_2048_BYTES {
            return Err(BlindPassError::WireFormat(format!(
                "blinded_msg must be {} bytes, got {}",
                RSA_2048_BYTES,
                self.blinded_msg.len()
            )));
        }
        let mut out = Vec::with_capacity(TOKEN_REQUEST_BYTES);
        out.extend_from_slice(&self.token_type.to_be_bytes());
        out.push(self.truncated_token_key_id);
        out.extend_from_slice(&self.blinded_msg);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TOKEN_REQUEST_BYTES {
            return Err(BlindPassError::WireFormat(format!(
                "TokenRequest must be exactly {} bytes, got {}",
                TOKEN_REQUEST_BYTES,
                bytes.len()
            )));
        }
        let token_type = u16::from_be_bytes([bytes[0], bytes[1]]);
        if token_type != TOKEN_TYPE_BLIND_RSA_2048 {
            return Err(BlindPassError::UnsupportedTokenType(token_type));
        }
        Ok(Self {
            token_type,
            truncated_token_key_id: bytes[2],
            blinded_msg: bytes[3..].to_vec(),
        })
    }

    pub fn to_base64url(&self) -> Result<String> {
        Ok(URL_SAFE_NO_PAD.encode(self.to_bytes()?))
    }

    pub fn from_base64url(s: &str) -> Result<Self> {
        if s.len() > MAX_HEADER_BYTES {
            return Err(BlindPassError::WireFormat("TokenRequest base64url too long".into()));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| BlindPassError::WireFormat("invalid TokenRequest base64url".into()))?;
        Self::from_bytes(&raw)
    }
}

/// RFC 9578 Section 6.2 TokenResponse structure (256-byte blind RSA signature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    pub blind_sig: Vec<u8>,
}

impl TokenResponse {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.blind_sig.len() != RSA_2048_BYTES {
            return Err(BlindPassError::WireFormat(format!(
                "blind_sig must be {} bytes, got {}",
                RSA_2048_BYTES,
                self.blind_sig.len()
            )));
        }
        Ok(self.blind_sig.clone())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != RSA_2048_BYTES {
            return Err(BlindPassError::WireFormat(format!(
                "TokenResponse must be {} bytes, got {}",
                RSA_2048_BYTES,
                bytes.len()
            )));
        }
        Ok(Self {
            blind_sig: bytes.to_vec(),
        })
    }

    pub fn to_base64url(&self) -> Result<String> {
        Ok(URL_SAFE_NO_PAD.encode(self.to_bytes()?))
    }

    pub fn from_base64url(s: &str) -> Result<Self> {
        if s.len() > MAX_HEADER_BYTES {
            return Err(BlindPassError::WireFormat("TokenResponse base64url too long".into()));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| BlindPassError::WireFormat("invalid TokenResponse base64url".into()))?;
        Self::from_bytes(&raw)
    }
}

/// RFC 9578 Section 6.4 publicly verifiable Blind RSA Token (354 bytes raw).
///
/// ```text
/// struct {
///     uint16_t token_type = 0x0002;
///     uint8_t nonce[32];
///     uint8_t challenge_digest[32];
///     uint8_t token_key_id[32];
///     uint8_t authenticator[256];
/// } Token;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub token_type: u16,
    pub nonce: [u8; 32],
    pub challenge_digest: [u8; 32],
    pub token_key_id: [u8; 32],
    pub authenticator: Vec<u8>,
}

impl Token {
    /// Exact 98-byte message input authenticated by RSABSSA-SHA384-PSS-Deterministic.
    pub fn authenticator_input(&self) -> [u8; TOKEN_INPUT_BYTES] {
        let mut buf = [0u8; TOKEN_INPUT_BYTES];
        buf[0..2].copy_from_slice(&self.token_type.to_be_bytes());
        buf[2..34].copy_from_slice(&self.nonce);
        buf[34..66].copy_from_slice(&self.challenge_digest);
        buf[66..98].copy_from_slice(&self.token_key_id);
        buf
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.token_type != TOKEN_TYPE_BLIND_RSA_2048 {
            return Err(BlindPassError::UnsupportedTokenType(self.token_type));
        }
        if self.authenticator.len() != RSA_2048_BYTES {
            return Err(BlindPassError::WireFormat(format!(
                "authenticator must be {} bytes, got {}",
                RSA_2048_BYTES,
                self.authenticator.len()
            )));
        }
        let mut out = Vec::with_capacity(TOKEN_BYTES);
        out.extend_from_slice(&self.authenticator_input());
        out.extend_from_slice(&self.authenticator);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TOKEN_BYTES {
            return Err(BlindPassError::WireFormat(format!(
                "Token must be exactly {} bytes, got {}",
                TOKEN_BYTES,
                bytes.len()
            )));
        }
        let token_type = u16::from_be_bytes([bytes[0], bytes[1]]);
        if token_type != TOKEN_TYPE_BLIND_RSA_2048 {
            return Err(BlindPassError::UnsupportedTokenType(token_type));
        }
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&bytes[2..34]);
        let mut challenge_digest = [0u8; 32];
        challenge_digest.copy_from_slice(&bytes[34..66]);
        let mut token_key_id = [0u8; 32];
        token_key_id.copy_from_slice(&bytes[66..98]);
        let authenticator = bytes[98..].to_vec();
        Ok(Self {
            token_type,
            nonce,
            challenge_digest,
            token_key_id,
            authenticator,
        })
    }

    pub fn to_base64url(&self) -> Result<String> {
        Ok(URL_SAFE_NO_PAD.encode(self.to_bytes()?))
    }

    pub fn from_base64url(s: &str) -> Result<Self> {
        if s.len() > MAX_HEADER_BYTES {
            return Err(BlindPassError::WireFormat("Token base64url too long".into()));
        }
        let raw = decode_base64url_lenient_pad(s)?;
        Self::from_bytes(&raw)
    }

    /// Standard RFC 9577 `Authorization` header value.
    pub fn authorization_header(&self) -> Result<String> {
        Ok(format!("PrivateToken token={}", self.to_base64url()?))
    }

    /// Strict RFC 9577 / RFC 9110 parser for `Authorization: PrivateToken <auth-params>`.
    ///
    /// Matches `sdk/verifier.ts` and the ecosystem `interop/header-corpus.json`:
    /// - Case-insensitive scheme (`PrivateToken` / `privatetoken` / `PRIVATETOKEN`)
    /// - Spaces/tabs around `=` and `,`, quoted or unquoted values
    /// - Extra auth-params in any order (`attr=age:18+, token=..., pri="v1"`)
    /// - Canonical optional trailing `=` base64url padding
    /// - Rejects control chars, duplicate `token=` params, unclosed quotes, trailing commas.
    pub fn from_authorization_header(header: &str) -> Result<Self> {
        if header.len() > MAX_HEADER_BYTES {
            return Err(BlindPassError::WireFormat("Authorization header too long".into()));
        }
        let bytes = header.as_bytes();
        for &b in bytes {
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                return Err(BlindPassError::WireFormat(
                    "control character in Authorization header".into(),
                ));
            }
        }

        let len = bytes.len();
        let mut i = 0usize;
        let skip_ws = |idx: &mut usize| {
            while *idx < len && (bytes[*idx] == b' ' || bytes[*idx] == b'\t') {
                *idx += 1;
            }
        };

        skip_ws(&mut i);
        let scheme_start = i;
        while i < len && bytes[i] != b' ' && bytes[i] != b'\t' {
            i += 1;
        }
        let scheme = std::str::from_utf8(&bytes[scheme_start..i])
            .map_err(|_| BlindPassError::WireFormat("non-UTF8 scheme".into()))?;
        if !scheme.eq_ignore_ascii_case("PrivateToken") {
            return Err(BlindPassError::WireFormat("missing PrivateToken scheme".into()));
        }
        if i >= len || (bytes[i] != b' ' && bytes[i] != b'\t') {
            return Err(BlindPassError::WireFormat(
                "missing whitespace after PrivateToken scheme".into(),
            ));
        }
        skip_ws(&mut i);
        if i >= len {
            return Err(BlindPassError::WireFormat("missing auth parameters".into()));
        }

        let mut token_value: Option<String> = None;
        let mut param_count = 0usize;

        while i < len {
            skip_ws(&mut i);
            if i >= len {
                break;
            }
            let name_start = i;
            while i < len && is_http_tchar(bytes[i]) {
                i += 1;
            }
            if i == name_start {
                return Err(BlindPassError::WireFormat("invalid auth-param name".into()));
            }
            let name = std::str::from_utf8(&bytes[name_start..i])
                .map_err(|_| BlindPassError::WireFormat("non-UTF8 param name".into()))?;

            skip_ws(&mut i);
            if i >= len || bytes[i] != b'=' {
                return Err(BlindPassError::WireFormat("missing = in auth-param".into()));
            }
            i += 1;
            skip_ws(&mut i);
            if i >= len {
                return Err(BlindPassError::WireFormat("missing auth-param value".into()));
            }

            let val: String = if bytes[i] == b'"' {
                i += 1;
                let mut out = String::new();
                while i < len && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i >= len {
                            return Err(BlindPassError::WireFormat(
                                "truncated escape in quoted-string".into(),
                            ));
                        }
                    }
                    out.push(bytes[i] as char);
                    i += 1;
                }
                if i >= len || bytes[i] != b'"' {
                    return Err(BlindPassError::WireFormat(
                        "unterminated quoted-string".into(),
                    ));
                }
                i += 1;
                out
            } else {
                let val_start = i;
                while i < len && bytes[i] != b',' && bytes[i] != b' ' && bytes[i] != b'\t' {
                    if bytes[i] == b'"' {
                        return Err(BlindPassError::WireFormat(
                            "unexpected quote inside unquoted value".into(),
                        ));
                    }
                    i += 1;
                }
                if i == val_start {
                    return Err(BlindPassError::WireFormat("empty auth-param value".into()));
                }
                std::str::from_utf8(&bytes[val_start..i])
                    .map_err(|_| BlindPassError::WireFormat("non-UTF8 param value".into()))?
                    .to_string()
            };

            param_count += 1;
            if name.eq_ignore_ascii_case("token") {
                if token_value.is_some() {
                    return Err(BlindPassError::WireFormat(
                        "ambiguous duplicate token parameter".into(),
                    ));
                }
                token_value = Some(val);
            }

            skip_ws(&mut i);
            if i < len {
                if bytes[i] != b',' {
                    return Err(BlindPassError::WireFormat(
                        "expected comma separator between auth-params".into(),
                    ));
                }
                i += 1;
                skip_ws(&mut i);
                if i >= len {
                    return Err(BlindPassError::WireFormat(
                        "trailing comma in Authorization header".into(),
                    ));
                }
            }
        }

        let token_str = if param_count == 0 {
            None
        } else {
            token_value
        }
        .ok_or_else(|| BlindPassError::WireFormat("missing token= parameter".into()))?;

        Self::from_base64url(&token_str)
    }
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// Decode RFC 4648 §5 base64url, accepting canonical optional trailing `=` padding.
fn decode_base64url_lenient_pad(s: &str) -> Result<Vec<u8>> {
    let clean = s.trim();
    if clean.is_empty() {
        return Err(BlindPassError::WireFormat("empty base64url".into()));
    }
    let has_pad = clean.ends_with('=');
    if has_pad && clean.len() % 4 != 0 {
        return Err(BlindPassError::WireFormat(
            "non-canonical base64url padding length".into(),
        ));
    }
    let unpadded = clean.trim_end_matches('=');
    let pad_count = clean.len() - unpadded.len();
    if pad_count > 2 {
        return Err(BlindPassError::WireFormat("too many = padding bytes".into()));
    }
    let rem = unpadded.len() % 4;
    if rem == 1 {
        return Err(BlindPassError::WireFormat("invalid base64url length".into()));
    }
    let expected_pad = (4 - rem) % 4;
    if has_pad && pad_count != expected_pad {
        return Err(BlindPassError::WireFormat("incorrect base64url padding".into()));
    }
    if !unpadded
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(BlindPassError::WireFormat("invalid base64url character".into()));
    }
    URL_SAFE_NO_PAD
        .decode(unpadded)
        .map_err(|_| BlindPassError::WireFormat("invalid Token base64url".into()))
}

/// Compute RFC 9578 `token_key_id = SHA-256(spki_der)` and its last byte (`truncated_token_key_id`).
pub fn compute_token_key_id(spki_der: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(spki_der);
    h.finalize().into()
}

/// Strict parser for RFC 9577 `WWW-Authenticate: PrivateToken challenge=..., token-key=...`.
pub fn parse_www_authenticate_header(header: &str) -> Result<(TokenChallenge, Vec<u8>)> {
    if header.len() > MAX_HEADER_BYTES {
        return Err(BlindPassError::WireFormat("WWW-Authenticate header too long".into()));
    }
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("PrivateToken ")
        .ok_or_else(|| BlindPassError::WireFormat("missing PrivateToken scheme".into()))?;

    let mut challenge_b64: Option<&str> = None;
    let mut token_key_b64: Option<&str> = None;

    for part in rest.split(',') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix("challenge=") {
            challenge_b64 = Some(val.trim().trim_matches('"'));
        } else if let Some(val) = part.strip_prefix("token-key=") {
            token_key_b64 = Some(val.trim().trim_matches('"'));
        }
    }

    let ch_s = challenge_b64
        .ok_or_else(|| BlindPassError::WireFormat("missing challenge parameter".into()))?;
    let key_s = token_key_b64
        .ok_or_else(|| BlindPassError::WireFormat("missing token-key parameter".into()))?;

    let challenge = TokenChallenge::from_base64url(ch_s)?;
    let token_key = URL_SAFE_NO_PAD
        .decode(key_s)
        .map_err(|_| BlindPassError::WireFormat("invalid token-key base64url".into()))?;
    Ok((challenge, token_key))
}
