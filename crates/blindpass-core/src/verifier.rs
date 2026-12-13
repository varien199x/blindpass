use crate::error::{BlindPassError, Result};
use crate::issuer::{BlindRsaPublicKey, parse_issuer_public_key};
use crate::rfc9577::{
    RSA_2048_BYTES, TOKEN_TYPE_BLIND_RSA_2048, Token, TokenChallenge, compute_token_key_id,
};
use blind_rsa_signatures::Signature;
use std::collections::{HashSet, VecDeque};
use subtle::ConstantTimeEq;

/// Default bounded capacity of the spent-nonce replay cache (prevents memory exhaustion).
pub const DEFAULT_MAX_SPENT_NONCES: usize = 65_536;

/// Stateless + replay-protected RFC 9578 Token Type `0x0002` verifier.
///
/// The verifier holds ONLY the Issuer's public SPKI key and a bounded cache of spent
/// 32-byte nonces. It never contacts the Issuer during redemption and never learns
/// any user identity, DOB, or cross-site browsing history.
pub struct TokenVerifier {
    pk: BlindRsaPublicKey,
    token_key_id: [u8; 32],
    expected_challenge_digest: [u8; 32],
    spent_set: HashSet<[u8; 32]>,
    spent_order: VecDeque<[u8; 32]>,
    max_spent: usize,
}

impl TokenVerifier {
    pub fn new(
        issuer_spki_der: &[u8],
        expected_challenge: &TokenChallenge,
        max_spent: usize,
    ) -> Result<Self> {
        let pk = parse_issuer_public_key(issuer_spki_der)?;
        let token_key_id = compute_token_key_id(issuer_spki_der);
        let expected_challenge_digest = expected_challenge.digest()?;
        Ok(Self {
            pk,
            token_key_id,
            expected_challenge_digest,
            spent_set: HashSet::new(),
            spent_order: VecDeque::new(),
            max_spent: max_spent.max(1),
        })
    }

    pub fn token_key_id(&self) -> [u8; 32] {
        self.token_key_id
    }

    pub fn spent_count(&self) -> usize {
        self.spent_set.len()
    }

    /// Cryptographically verify `token` WITHOUT recording the nonce (pure check).
    pub fn verify_stateless(&self, token: &Token) -> Result<()> {
        if token.token_type != TOKEN_TYPE_BLIND_RSA_2048 {
            return Err(BlindPassError::UnsupportedTokenType(token.token_type));
        }
        if token.authenticator.len() != RSA_2048_BYTES {
            return Err(BlindPassError::InvalidSignature);
        }
        if !bool::from(token.token_key_id.ct_eq(&self.token_key_id)) {
            return Err(BlindPassError::KeyIdMismatch);
        }
        if !bool::from(token.challenge_digest.ct_eq(&self.expected_challenge_digest)) {
            return Err(BlindPassError::ChallengeMismatch);
        }

        let input = token.authenticator_input();
        let sig = Signature(token.authenticator.clone());
        self.pk
            .verify(&sig, None, input)
            .map_err(|_| BlindPassError::InvalidSignature)?;
        Ok(())
    }

    /// Validate-all-before-mutate verification and atomic single-use redemption.
    ///
    /// Invalid or tampered tokens NEVER pollute the spent-nonce cache.
    pub fn redeem(&mut self, token: &Token) -> Result<()> {
        // 1. Check replay before expensive RSA? Wait: checking HashSet is O(1) and read-only,
        //    AND we still never insert until RSA-PSS verification succeeds.
        if self.spent_set.contains(&token.nonce) {
            return Err(BlindPassError::TokenReplay);
        }
        // 2. Full cryptographic verification (RSA-PSS-SHA384, sLen=48).
        self.verify_stateless(token)?;

        // 3. Only now mutate state: record nonce with bounded FIFO eviction.
        if self.spent_set.len() >= self.max_spent {
            if let Some(oldest) = self.spent_order.pop_front() {
                self.spent_set.remove(&oldest);
            }
        }
        self.spent_set.insert(token.nonce);
        self.spent_order.push_back(token.nonce);
        Ok(())
    }
}
