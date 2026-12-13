pub mod client;
pub mod collusion;
pub mod error;
pub mod issuer;
pub mod rfc9577;
pub mod rng;
pub mod verifier;

pub use client::{
    BlindTokenState, finalize_token, finalize_token_batch, prepare_token_batch,
    prepare_token_request,
};
pub use collusion::{
    CollusionAuditReport, CollusionFinding, IssuerAuditRow, VerifierAuditRow, run_collusion_audit,
};
pub use error::{BlindPassError, Result};
pub use issuer::{
    AttributeIssuer, IssuerDirectory, IssuerDirectoryKey, IssuerPublicInfo, MAX_BATCH_SIZE,
    parse_issuer_public_key,
};
pub use rfc9577::{
    RSA_2048_BYTES, TOKEN_BYTES, TOKEN_INPUT_BYTES, TOKEN_REQUEST_BYTES,
    TOKEN_TYPE_BLIND_RSA_2048, Token, TokenChallenge, TokenRequest, TokenResponse,
    compute_token_key_id, parse_www_authenticate_header,
};
pub use verifier::{DEFAULT_MAX_SPENT_NONCES, TokenVerifier};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9578_full_blind_issue_unblind_redeem_roundtrip() {
        let issuer = AttributeIssuer::generate("18plus.issuer.blindpass.local", "age:18+").unwrap();
        let challenge = issuer.universal_challenge().unwrap();

        // Client blinds
        let (req, state) = prepare_token_request(issuer.spki_der(), &challenge).unwrap();
        let req_bytes = req.to_bytes().unwrap();
        assert_eq!(req_bytes.len(), TOKEN_REQUEST_BYTES);
        let parsed_req = TokenRequest::from_bytes(&req_bytes).unwrap();

        // Issuer signs blindly
        let resp = issuer.blind_sign(&parsed_req).unwrap();
        let resp_bytes = resp.to_bytes().unwrap();
        assert_eq!(resp_bytes.len(), RSA_2048_BYTES);

        // Client unblinds & verifies
        let token = finalize_token(issuer.spki_der(), state, &resp).unwrap();
        let token_bytes = token.to_bytes().unwrap();
        assert_eq!(token_bytes.len(), TOKEN_BYTES);

        // RFC 9577 HTTP headers roundtrip
        let www_auth = challenge.www_authenticate_header(issuer.spki_der()).unwrap();
        let (parsed_ch, parsed_spki) = parse_www_authenticate_header(&www_auth).unwrap();
        assert_eq!(parsed_ch, challenge);
        assert_eq!(parsed_spki, issuer.spki_der());

        let auth_hdr = token.authorization_header().unwrap();
        let parsed_token = Token::from_authorization_header(&auth_hdr).unwrap();
        assert_eq!(parsed_token, token);

        // Website verifies & prevents replay
        let mut verifier = TokenVerifier::new(&parsed_spki, &parsed_ch, 1024).unwrap();
        verifier.redeem(&parsed_token).unwrap();
        assert_eq!(verifier.spent_count(), 1);

        // Replay must fail closed
        let replay = verifier.redeem(&parsed_token);
        assert_eq!(replay, Err(BlindPassError::TokenReplay));
    }

    #[test]
    fn adversarial_tamper_wrong_key_wrong_challenge_never_pollutes_cache() {
        let issuer_18 = AttributeIssuer::generate("18plus.issuer.local", "age:18+").unwrap();
        let issuer_21 = AttributeIssuer::generate("21plus.issuer.local", "age:21+").unwrap();

        let ch_18 = issuer_18.universal_challenge().unwrap();
        let ch_21 = issuer_21.universal_challenge().unwrap();

        let (req, state) = prepare_token_request(issuer_18.spki_der(), &ch_18).unwrap();
        let resp = issuer_18.blind_sign(&req).unwrap();
        let token = finalize_token(issuer_18.spki_der(), state, &resp).unwrap();

        // 1. Cross-attribute key substitution: 18+ token presented to 21+ verifier MUST FAIL
        let mut verifier_21 = TokenVerifier::new(issuer_21.spki_der(), &ch_21, 16).unwrap();
        assert_eq!(verifier_21.redeem(&token), Err(BlindPassError::KeyIdMismatch));
        assert_eq!(verifier_21.spent_count(), 0);

        // 2. 1-bit flip in authenticator MUST FAIL and MUST NOT insert nonce into spent_set
        let mut verifier_18 = TokenVerifier::new(issuer_18.spki_der(), &ch_18, 16).unwrap();
        let mut tampered = token.clone();
        tampered.authenticator[42] ^= 0x01;
        assert_eq!(verifier_18.redeem(&tampered), Err(BlindPassError::InvalidSignature));
        assert_eq!(verifier_18.spent_count(), 0);

        // 3. 1-bit flip in nonce MUST FAIL and MUST NOT pollute spent_set
        let mut bad_nonce = token.clone();
        bad_nonce.nonce[0] ^= 0x80;
        assert_eq!(verifier_18.redeem(&bad_nonce), Err(BlindPassError::InvalidSignature));
        assert_eq!(verifier_18.spent_count(), 0);

        // 4. Legitimate token STILL redeems cleanly after failed tamper attempts
        verifier_18.redeem(&token).unwrap();
        assert_eq!(verifier_18.spent_count(), 1);
    }

    #[test]
    fn adversarial_wire_parser_panic_freedom_and_bounds() {
        assert!(Token::from_bytes(&[]).is_err());
        assert!(Token::from_bytes(&[0u8; TOKEN_BYTES - 1]).is_err());
        assert!(Token::from_bytes(&[0u8; TOKEN_BYTES + 1]).is_err());
        assert!(TokenRequest::from_bytes(&[0u8; 10]).is_err());
        assert!(TokenChallenge::from_bytes(&[0u8; 4]).is_err());
        assert!(TokenChallenge::universal("bad\r\nheader: injection").is_err());
        assert!(TokenChallenge::universal("evil\u{202E}spoof.com").is_err());
        assert!(Token::from_authorization_header("Bearer not-privatetoken").is_err());
        assert!(parse_www_authenticate_header("PrivateToken challenge=abc").is_err());
    }

    #[test]
    fn batch_mint_and_collusion_audit_zero_crypto_linkability() {
        let issuer = AttributeIssuer::generate("18plus.issuer.local", "age:18+").unwrap();
        let ch = issuer.universal_challenge().unwrap();

        let (reqs, states) = prepare_token_batch(issuer.spki_der(), &ch, 4).unwrap();
        let resps = issuer.blind_sign_batch(&reqs).unwrap();
        let tokens = finalize_token_batch(issuer.spki_der(), states, &resps).unwrap();
        assert_eq!(tokens.len(), 4);

        let issuer_rows: Vec<IssuerAuditRow> = reqs
            .iter()
            .zip(resps.iter())
            .enumerate()
            .map(|(i, (rq, rp))| IssuerAuditRow {
                issuance_id: format!("iss-{i}"),
                verified_subject: "Alex Rivera (DOB 1994-06-12)".into(),
                attribute: "age:18+".into(),
                batch_id: "batch-1".into(),
                batch_size: 4,
                blinded_msg_hex: hex::encode(&rq.blinded_msg),
                blind_sig_hex: hex::encode(&rp.blind_sig),
                issued_at_ms: 1_700_000_000_000,
            })
            .collect();

        let verifier_rows: Vec<VerifierAuditRow> = tokens
            .iter()
            .enumerate()
            .map(|(i, t)| VerifierAuditRow {
                redemption_id: format!("red-{i}"),
                site: "open-weights.example".into(),
                nonce_hex: hex::encode(t.nonce),
                authenticator_hex: hex::encode(&t.authenticator),
                token_key_id_hex: hex::encode(t.token_key_id),
                redeemed_at_ms: 1_700_000_060_000 + (i as u64) * 10_000,
                verified: true,
            })
            .collect();

        let report = run_collusion_audit(&issuer_rows, &verifier_rows);
        assert_eq!(report.exact_or_hash_matches, 0);
        assert_eq!(report.pairs_tested, 16);
    }
}
