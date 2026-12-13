export function ThreatModelView() {
  return (
    <section className="section-grid" aria-label="Honest cryptographic threat model and limitations">
      <article className="card">
        <h2>What BLINDPASS Mathematically Guarantees</h2>
        <table className="threat-table">
          <thead>
            <tr>
              <th>Property</th>
              <th>Guarantee &amp; Mechanism</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><strong>Zero ID Honeypots at Websites</strong></td>
              <td>
                Websites only receive a 354-byte RFC 9578 Token signed by an attribute-scoped RSA-2048 key (e.g., <code>age:18+</code>). They never receive your name, DOB, selfie, or government ID.
              </td>
            </tr>
            <tr>
              <td><strong>Unlinkable Browsing (Issuer Blindness)</strong></td>
              <td>
                During issuance the browser blinds <code>token_input</code> with a fresh uniform random factor <code>r &isin; Z*_N</code>. Even if the Issuer and every Website merge their full databases, <code>(x&#39;, s&#39;)</code> and <code>(nonce, s)</code> have zero statistical overlap.
              </td>
            </tr>
            <tr>
              <td><strong>Quantum-Safe Privacy Forever</strong></td>
              <td>
                Unlinkability of RFC 9474 blind signatures is <strong>information-theoretic</strong>: even a future quantum computer that factors the Issuer&#39;s RSA-2048 key still cannot link historical Issuer logs to Website visits, because every valid token maps to every blind signature for some blinding factor <code>r</code>.
              </td>
            </tr>
            <tr>
              <td><strong>Replay &amp; Tamper Rejection</strong></td>
              <td>
                Each token carries a 32-byte random nonce checked against a bounded spent-nonce set only <em>after</em> full RSA-PSS-SHA384 verification succeeds (invalid packets cannot pollute cache).
              </td>
            </tr>
            <tr>
              <td><strong>No Cross-Site User ID</strong></td>
              <td>
                Spending a different token from your batch at Site A and Site B exposes two completely unrelated 32-byte random nonces—preventing sites from joining your visits together.
              </td>
            </tr>
          </tbody>
        </table>
      </article>

      <article className="card">
        <h2>Honest Limitations (What Crypto Alone Cannot Solve)</h2>
        <table className="threat-table">
          <thead>
            <tr>
              <th>Limitation</th>
              <th>Reality &amp; Mitigation</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><strong>Does Not &ldquo;Bypass&rdquo; Verification</strong></td>
              <td>
                You cannot forge a token without the Issuer&#39;s private key. You still verify eligibility once with a trusted Issuer (bank, eID, OS wallet)—like withdrawing cash at an ATM—then spend untraceably.
              </td>
            </tr>
            <tr>
              <td><strong>Websites Must Support RFC 9577</strong></td>
              <td>
                A browser extension alone cannot force a site hardcoded to Persona/Yoti to accept Privacy Pass tokens. Websites adopt <code>sdk/verifier.ts</code> (or Cloudflare Privacy Pass) to eliminate their own ID storage liability.
              </td>
            </tr>
            <tr>
              <td><strong>Network / IP Correlation</strong></td>
              <td>
                Blind tokens hide your <em>identity</em>, not your IP address or browser fingerprint. Pair with a VPN, Tor, or oblivious HTTP relay (OHTTP) when network anonymity is required.
              </td>
            </tr>
            <tr>
              <td><strong>Timing Correlation Without Batching</strong></td>
              <td>
                Minting 1 token and redeeming it 1 second later in a tiny crowd leaks timing. Always batch-mint tokens upfront and share coarse attribute keys across large populations.
              </td>
            </tr>
            <tr>
              <td><strong>Future Unforgeability vs. Quantum</strong></td>
              <td>
                While <em>privacy</em> is unconditionally quantum-safe, RSA-2048 <em>unforgeability</em> against a future CRQC requires migrating to standardized lattice blind signatures once IETF finalizes them.
              </td>
            </tr>
          </tbody>
        </table>
      </article>
    </section>
  );
}
