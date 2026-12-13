export function ThreatModelView() {
  return (
    <div className="section-grid section-grid--even" aria-label="Honest cryptographic threat model">
      <section className="card">
        <h2 className="card-title">What BLINDPASS mathematically guarantees</h2>
        <table className="threat-table">
          <thead>
            <tr>
              <th scope="col" className="col-name">
                Property
              </th>
              <th scope="col" className="col-body">
                Guarantee and mechanism
              </th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Zero ID honeypots at websites</th>
              <td>
                Websites only receive a 354-byte RFC 9578 token signed by an attribute-scoped
                RSA-2048 key (for example <code>age:18+</code>). They never receive your name, DOB,
                selfie, or government ID.
              </td>
            </tr>
            <tr>
              <th scope="row">Unlinkable browsing (issuer blindness)</th>
              <td>
                During issuance the browser blinds <code>token_input</code> with a fresh uniform
                random factor <code>r &isin; Z*_N</code>. Even if the issuer and every website
                merge their full databases, <code>(x&#8242;, s&#8242;)</code> and{' '}
                <code>(nonce, s)</code> have zero statistical overlap.
              </td>
            </tr>
            <tr>
              <th scope="row">Quantum-safe privacy forever</th>
              <td>
                Unlinkability of RFC 9474 blind signatures is{' '}
                <strong>information-theoretic</strong>: even a future quantum computer that factors
                the issuer&#39;s RSA-2048 key still cannot link historical issuer logs to website
                visits.
              </td>
            </tr>
            <tr>
              <th scope="row">Atomic replay &amp; tamper rejection</th>
              <td>
                Each token carries a 32-byte random nonce claimed via an atomic{' '}
                <code>SpendStore</code> tombstone before RSA-PSS-SHA384 verification (eliminating
                concurrent TOCTOU double-redeems) and rolled back automatically if invalid.
              </td>
            </tr>
            <tr>
              <th scope="row">No cross-site user ID</th>
              <td>
                Spending a different token from your batch at site A and site B exposes two
                completely unrelated 32-byte random nonces, so sites cannot join your visits
                together.
              </td>
            </tr>
          </tbody>
        </table>
      </section>

      <section className="card">
        <h2 className="card-title">Honest limitations (what crypto alone cannot solve)</h2>
        <table className="threat-table">
          <thead>
            <tr>
              <th scope="col" className="col-name">
                Limitation
              </th>
              <th scope="col" className="col-body">
                Reality and mitigation
              </th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Does not &ldquo;bypass&rdquo; verification</th>
              <td>
                You cannot forge a token without the issuer&#39;s private key. You still verify
                eligibility once with a trusted issuer (bank, eID, OS wallet), like withdrawing
                cash at an ATM, then spend untraceably.
              </td>
            </tr>
            <tr>
              <th scope="row">Websites must support RFC 9577</th>
              <td>
                A browser extension alone cannot force a site hardcoded to Persona or Yoti to
                accept Privacy Pass tokens. Websites adopt <code>sdk/verifier.ts</code> (or
                Cloudflare Privacy Pass) to eliminate their own ID storage liability.
              </td>
            </tr>
            <tr>
              <th scope="row">Resale &amp; wallet farming (by design)</th>
              <td>
                Batchable tokens behave like cash—verifiers cannot distinguish browsers from
                wallets. Mitigations belong issuer-side: per-enrollment rate caps or non-batchable
                32-byte <code>redemption_context</code> challenges.
              </td>
            </tr>
            <tr>
              <th scope="row">Network and IP correlation</th>
              <td>
                Blind tokens hide your identity, not your IP address or browser fingerprint. Pair
                with a VPN, Tor, or OHTTP when network anonymity is required.
              </td>
            </tr>
            <tr>
              <th scope="row">Timing correlation without batching</th>
              <td>
                Minting 1 token and redeeming it 1 second later in a tiny crowd leaks timing.
                Always batch-mint tokens upfront and share coarse attribute keys across large
                populations.
              </td>
            </tr>
            <tr>
              <th scope="row">Future unforgeability vs. quantum</th>
              <td>
                While privacy is unconditionally quantum-safe, RSA-2048 unforgeability against a
                future CRQC requires migrating to standardized lattice blind signatures once IETF
                finalizes them.
              </td>
            </tr>
          </tbody>
        </table>
      </section>
    </div>
  );
}
