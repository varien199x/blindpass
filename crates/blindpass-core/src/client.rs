use crate::error::{BlindPassError, Result};
use crate::issuer::{MAX_BATCH_SIZE, parse_issuer_public_key};
use crate::rfc9577::{
    TOKEN_INPUT_BYTES, TOKEN_TYPE_BLIND_RSA_2048, Token, TokenChallenge, TokenRequest,
    TokenResponse, compute_token_key_id,
};
use crate::rng::{OsCsprng, fill_random};
use blind_rsa_signatures::{BlindSignature, BlindingResult, Secret};
use zeroize::Zeroize;

/// Client-side secret blinding state held strictly in local memory until unblinding finishes.
/// Zeroizes the RSA blinding factor `r` on drop so even local memory snapshots minimize exposure.
pub struct BlindTokenState {
    nonce: [u8; 32],
    challenge_digest: [u8; 32],
    token_key_id: [u8; 32],
    blinding_secret: Vec<u8>,
}

impl Drop for BlindTokenState {
    fn drop(&mut self) {
        self.nonce.zeroize();
        self.blinding_secret.zeroize();
    }
}

impl BlindTokenState {
    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }

    pub fn token_key_id(&self) -> &[u8; 32] {
        &self.token_key_id
    }

    /// Length of the blinding factor `r` in bytes (256 bytes for RSA-2048).
    /// Exposes only a hex fingerprint preview for UI education; never sent over the wire.
    pub fn blinding_secret_len(&self) -> usize {
        self.blinding_secret.len()
    }

    /// SHA-256 fingerprint of the blinding factor for local educational visualization only.
    pub fn blinding_factor_fingerprint_hex(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"blindpass-local-r-preview-v1:");
        h.update(&self.blinding_secret);
        hex::encode(&h.finalize()[..8])
    }
}

fn build_token_input(
    nonce: &[u8; 32],
    challenge_digest: &[u8; 32],
    token_key_id: &[u8; 32],
) -> [u8; TOKEN_INPUT_BYTES] {
    let mut input = [0u8; TOKEN_INPUT_BYTES];
    input[0..2].copy_from_slice(&TOKEN_TYPE_BLIND_RSA_2048.to_be_bytes());
    input[2..34].copy_from_slice(nonce);
    input[34..66].copy_from_slice(challenge_digest);
    input[66..98].copy_from_slice(token_key_id);
    input
}

/// Step 1 (Client): Generate a fresh 32-byte nonce and blind the RFC 9578 `token_input`
/// under the Issuer's RSA-2048 SPKI public key.
pub fn prepare_token_request(
    issuer_spki_der: &[u8],
    challenge: &TokenChallenge,
) -> Result<(TokenRequest, BlindTokenState)> {
    let pk = parse_issuer_public_key(issuer_spki_der)?;
    let token_key_id = compute_token_key_id(issuer_spki_der);
    let challenge_digest = challenge.digest()?;

    let mut nonce = [0u8; 32];
    fill_random(&mut nonce)?;

    let token_input = build_token_input(&nonce, &challenge_digest, &token_key_id);
    let mut rng = OsCsprng::verified()?;
    let blinded = pk
        .blind(&mut rng, token_input)
        .map_err(|e| BlindPassError::CryptoOp(format!("blinding failed: {e}")))?;

    let request = TokenRequest {
        token_type: TOKEN_TYPE_BLIND_RSA_2048,
        truncated_token_key_id: token_key_id[31],
        blinded_msg: blinded.blind_message.0,
    };

    let state = BlindTokenState {
        nonce,
        challenge_digest,
        token_key_id,
        blinding_secret: blinded.secret.0,
    };

    Ok((request, state))
}

/// Step 3 (Client): Unblind the Issuer's blind signature locally using `state`, verify
/// the resulting RSA-PSS signature immediately, and consume/zeroize the blinding secret `r`.
pub fn finalize_token(
    issuer_spki_der: &[u8],
    state: BlindTokenState,
    response: &TokenResponse,
) -> Result<Token> {
    let pk = parse_issuer_public_key(issuer_spki_der)?;
    let token_input = build_token_input(
        &state.nonce,
        &state.challenge_digest,
        &state.token_key_id,
    );

    let blind_sig = BlindSignature(response.blind_sig.clone());
    let blind_res = BlindingResult {
        blind_message: blind_rsa_signatures::BlindMessage(Vec::new()),
        secret: Secret(state.blinding_secret.clone()),
        msg_randomizer: None,
    };

    // `pk.finalize` unblinds AND verifies the resulting signature against `pk` (RFC 9474).
    let sig = pk
        .finalize(&blind_sig, &blind_res, token_input)
        .map_err(|_| BlindPassError::InvalidSignature)?;

    let token = Token {
        token_type: TOKEN_TYPE_BLIND_RSA_2048,
        nonce: state.nonce,
        challenge_digest: state.challenge_digest,
        token_key_id: state.token_key_id,
        authenticator: sig.0,
    };
    // `state` drops here and zeroizes `blinding_secret` and `nonce`.
    Ok(token)
}

/// Prepare a bounded batch of independent blinded token requests.
pub fn prepare_token_batch(
    issuer_spki_der: &[u8],
    challenge: &TokenChallenge,
    count: usize,
) -> Result<(Vec<TokenRequest>, Vec<BlindTokenState>)> {
    if count == 0 {
        return Err(BlindPassError::WireFormat("batch count must be >= 1".into()));
    }
    if count > MAX_BATCH_SIZE {
        return Err(BlindPassError::BatchLimitExceeded(count, MAX_BATCH_SIZE));
    }
    let mut requests = Vec::with_capacity(count);
    let mut states = Vec::with_capacity(count);
    for _ in 0..count {
        let (req, st) = prepare_token_request(issuer_spki_der, challenge)?;
        requests.push(req);
        states.push(st);
    }
    Ok((requests, states))
}

/// Finalize (unblind + verify) a full batch of blind responses into spendable RFC 9578 tokens.
pub fn finalize_token_batch(
    issuer_spki_der: &[u8],
    states: Vec<BlindTokenState>,
    responses: &[TokenResponse],
) -> Result<Vec<Token>> {
    if states.len() != responses.len() {
        return Err(BlindPassError::WireFormat(format!(
            "state/response count mismatch: {} vs {}",
            states.len(),
            responses.len()
        )));
    }
    let mut tokens = Vec::with_capacity(states.len());
    for (st, resp) in states.into_iter().zip(responses.iter()) {
        tokens.push(finalize_token(issuer_spki_der, st, resp)?);
    }
    Ok(tokens)
}
