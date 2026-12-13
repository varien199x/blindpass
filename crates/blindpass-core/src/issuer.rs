use crate::error::{BlindPassError, Result};
use crate::rfc9577::{
    compute_token_key_id, validate_ascii_token_str, MAX_ISSUER_NAME_LEN, RSA_2048_BYTES,
    TOKEN_TYPE_BLIND_RSA_2048, TokenChallenge, TokenRequest, TokenResponse,
};
use crate::rng::OsCsprng;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use blind_rsa_signatures::{BlindMessage, Deterministic, KeyPair, PSS, PublicKey, SecretKey, Sha384};
use serde::{Deserialize, Serialize};

/// RFC 9578 Token Type 0x0002 blind RSA suite: RSABSSA-SHA384-PSS-Deterministic.
pub type BlindRsaKeyPair = KeyPair<Sha384, PSS, Deterministic>;
pub type BlindRsaPublicKey = PublicKey<Sha384, PSS, Deterministic>;
pub type BlindRsaSecretKey = SecretKey<Sha384, PSS, Deterministic>;

/// Maximum tokens allowed in a single batch issuance call (bounds CPU DoS).
pub const MAX_BATCH_SIZE: usize = 128;

/// Well-known Privacy Pass Issuer Directory JSON (RFC 9578 Section 4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuerDirectory {
    #[serde(rename = "issuer-request-uri")]
    pub issuer_request_uri: String,
    #[serde(rename = "token-keys")]
    pub token_keys: Vec<IssuerDirectoryKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuerDirectoryKey {
    #[serde(rename = "token-type")]
    pub token_type: u16,
    /// RFC 5756 RSASSA-PSS SubjectPublicKeyInfo (base64url, no pad).
    #[serde(rename = "token-key")]
    pub token_key: String,
    /// Attribute label for human inspection (outside wire token; key itself encodes the claim).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    /// Hex SHA-256 of the RSASSA-PSS SPKI (`token_key_id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_key_id_hex: Option<String>,
}

/// Public, non-secret metadata for an attribute-scoped Issuer key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuerPublicInfo {
    pub issuer_name: String,
    pub attribute: String,
    pub token_type: u16,
    /// RFC 5756 RSASSA-PSS SPKI DER encoded as base64url (canonical Privacy Pass `token-key`).
    pub token_key_spki_b64url: String,
    /// Standard PKCS#8 `rsaEncryption` SPKI DER encoded as base64url (for WebCrypto convenience).
    pub webcrypto_spki_b64url: String,
    /// PEM representation of the RSA public key.
    pub public_key_pem: String,
    /// 32-byte `SHA-256(spki_der)` hex.
    pub token_key_id_hex: String,
    /// Last byte of `token_key_id` (`truncated_token_key_id` in TokenRequest).
    pub truncated_token_key_id: u8,
    /// Universal batchable RFC 9577 challenge (base64url).
    pub universal_challenge_b64url: String,
    /// RFC 9577 `WWW-Authenticate` header string.
    pub www_authenticate: String,
}

/// Attribute-dedicated RFC 9474 / 9578 Issuer.
///
/// Each `AttributeIssuer` owns one 2048-bit RSA keypair representing a single coarse
/// attribute (e.g. `age:18+`, `age:21+`, `human:verified`, `dev:verified`).
/// Because the key itself carries the claim, zero user identity enters the token.
pub struct AttributeIssuer {
    issuer_name: String,
    attribute: String,
    pk: BlindRsaPublicKey,
    sk: BlindRsaSecretKey,
    spki_der: Vec<u8>,
    token_key_id: [u8; 32],
}

impl AttributeIssuer {
    /// Generate a fresh 2048-bit RSA keypair for a single attribute claim.
    pub fn generate(
        issuer_name: impl Into<String>,
        attribute: impl Into<String>,
    ) -> Result<Self> {
        let issuer_name = issuer_name.into();
        let attribute = attribute.into();
        validate_ascii_token_str(&issuer_name, MAX_ISSUER_NAME_LEN, false)?;
        let mut rng = OsCsprng::verified()?;
        let kp = BlindRsaKeyPair::generate(&mut rng, 2048)
            .map_err(|e| BlindPassError::CryptoOp(format!("RSA-2048 keygen failed: {e}")))?;
        Self::from_keypair(issuer_name, attribute, kp)
    }

    pub fn from_keypair(
        issuer_name: impl Into<String>,
        attribute: impl Into<String>,
        kp: BlindRsaKeyPair,
    ) -> Result<Self> {
        let issuer_name = issuer_name.into();
        validate_ascii_token_str(&issuer_name, MAX_ISSUER_NAME_LEN, false)?;
        let spki_der = kp
            .pk
            .to_spki()
            .map_err(|e| BlindPassError::InvalidKey(format!("SPKI export failed: {e}")))?;
        let token_key_id = compute_token_key_id(&spki_der);
        Ok(Self {
            issuer_name,
            attribute: attribute.into(),
            pk: kp.pk,
            sk: kp.sk,
            spki_der,
            token_key_id,
        })
    }

    pub fn issuer_name(&self) -> &str {
        &self.issuer_name
    }

    pub fn attribute(&self) -> &str {
        &self.attribute
    }

    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    pub fn token_key_id(&self) -> [u8; 32] {
        self.token_key_id
    }

    pub fn truncated_token_key_id(&self) -> u8 {
        self.token_key_id[31]
    }

    pub fn universal_challenge(&self) -> Result<TokenChallenge> {
        TokenChallenge::universal(&self.issuer_name)
    }

    pub fn public_info(&self) -> Result<IssuerPublicInfo> {
        let webcrypto_der = self
            .pk
            .to_der()
            .map_err(|e| BlindPassError::InvalidKey(format!("DER export failed: {e}")))?;
        let pem = self
            .pk
            .to_pem()
            .map_err(|e| BlindPassError::InvalidKey(format!("PEM export failed: {e}")))?;
        let challenge = self.universal_challenge()?;
        Ok(IssuerPublicInfo {
            issuer_name: self.issuer_name.clone(),
            attribute: self.attribute.clone(),
            token_type: TOKEN_TYPE_BLIND_RSA_2048,
            token_key_spki_b64url: URL_SAFE_NO_PAD.encode(&self.spki_der),
            webcrypto_spki_b64url: URL_SAFE_NO_PAD.encode(webcrypto_der),
            public_key_pem: pem,
            token_key_id_hex: hex::encode(self.token_key_id),
            truncated_token_key_id: self.truncated_token_key_id(),
            universal_challenge_b64url: challenge.to_base64url()?,
            www_authenticate: challenge.www_authenticate_header(&self.spki_der)?,
        })
    }

    pub fn directory(&self, request_uri: impl Into<String>) -> IssuerDirectory {
        IssuerDirectory {
            issuer_request_uri: request_uri.into(),
            token_keys: vec![IssuerDirectoryKey {
                token_type: TOKEN_TYPE_BLIND_RSA_2048,
                token_key: URL_SAFE_NO_PAD.encode(&self.spki_der),
                attribute: Some(self.attribute.clone()),
                token_key_id_hex: Some(hex::encode(self.token_key_id)),
            }],
        }
    }

    /// Blind-sign a single RFC 9578 TokenRequest without seeing the underlying token nonce.
    pub fn blind_sign(&self, request: &TokenRequest) -> Result<TokenResponse> {
        if request.token_type != TOKEN_TYPE_BLIND_RSA_2048 {
            return Err(BlindPassError::UnsupportedTokenType(request.token_type));
        }
        if request.truncated_token_key_id != self.truncated_token_key_id() {
            return Err(BlindPassError::KeyIdMismatch);
        }
        if request.blinded_msg.len() != RSA_2048_BYTES {
            return Err(BlindPassError::WireFormat(format!(
                "blinded_msg must be {} bytes",
                RSA_2048_BYTES
            )));
        }
        let blind_msg = BlindMessage(request.blinded_msg.clone());
        let blind_sig = self
            .sk
            .blind_sign(&blind_msg)
            .map_err(|e| BlindPassError::CryptoOp(format!("blind_sign failed: {e}")))?;
        if blind_sig.0.len() != RSA_2048_BYTES {
            return Err(BlindPassError::CryptoOp("unexpected signature length".into()));
        }
        Ok(TokenResponse {
            blind_sig: blind_sig.0,
        })
    }

    /// Blind-sign a bounded batch of requests (prevents timing correlation via upfront batching).
    pub fn blind_sign_batch(&self, requests: &[TokenRequest]) -> Result<Vec<TokenResponse>> {
        if requests.is_empty() {
            return Err(BlindPassError::WireFormat("empty batch".into()));
        }
        if requests.len() > MAX_BATCH_SIZE {
            return Err(BlindPassError::BatchLimitExceeded(
                requests.len(),
                MAX_BATCH_SIZE,
            ));
        }
        let mut responses = Vec::with_capacity(requests.len());
        for req in requests {
            responses.push(self.blind_sign(req)?);
        }
        Ok(responses)
    }
}

/// Parse an RFC 5756 RSASSA-PSS SPKI DER (or standard PKCS#8 DER) into a `BlindRsaPublicKey`.
pub fn parse_issuer_public_key(spki_der: &[u8]) -> Result<BlindRsaPublicKey> {
    BlindRsaPublicKey::from_spki(spki_der)
        .or_else(|_| BlindRsaPublicKey::from_der(spki_der))
        .map_err(|e| BlindPassError::InvalidKey(format!("invalid RSA SPKI: {e}")))
}
