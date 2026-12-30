import React, { useEffect, useState } from "react";
import { apiFetch } from "../api";
import { CopyButton, StatusBadge, downloadJson } from "./UiHelpers";

export function RdapTool({ initialDomain = "" }) {
  const [domain, setDomain] = useState(initialDomain);
  const [data, setData] = useState(null);
  const [showRaw, setShowRaw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const runLookup = async (target) => {
    setLoading(true);
    setError("");
    try {
      setData(await apiFetch(`/domain/${encodeURIComponent(target)}/rdap`));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (initialDomain) { setDomain(initialDomain); runLookup(initialDomain); }
  }, [initialDomain]);

  return (
    <div className="stack-md">
      <section className="card">
        <div className="card-header">
          <h2>WHOIS / RDAP Lookup</h2>
          {data && <div style={{ display: "flex", gap: "0.4rem" }}><CopyButton text={JSON.stringify(data, null, 2)} label="Copy JSON" /><button className="btn btn-sm" onClick={() => downloadJson(`${data.domain || "rdap"}.json`, data)}>Download</button></div>}
        </div>
        <form onSubmit={(e) => { e.preventDefault(); domain.trim() && runLookup(domain.trim().toLowerCase()); }} style={{ display: "flex", gap: "0.5rem" }}>
          <input style={{ flex: 1 }} placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} />
          <button className="btn btn-primary" type="submit" disabled={loading}>{loading ? "Querying RDAP..." : "Query RDAP"}</button>
        </form>
        {error && <div className="alert-box alert-error" style={{ marginTop: "0.75rem" }}>{error}</div>}
      </section>

      {data && (
        <section className="card stack-md">
          <div className="detail-grid">
            <div><strong>Domain:</strong> {data.domain}</div>
            <div><strong>RDAP Server:</strong> <code>{data.rdap_server || "N/A"}</code></div>
            <div><strong>Registrar:</strong> {data.registrar || "Unavailable / Privacy-protected"}</div>
            <div><strong>Registration Date:</strong> {data.registration_date || "Unavailable"}</div>
            <div><strong>Expiration Date:</strong> {data.expiration_date || "Unavailable"}</div>
            <div><strong>Days Remaining:</strong> {data.days_remaining ?? "Unknown"} (<StatusBadge value={data.expiry_status} />)</div>
            <div><strong>Nameservers:</strong> {(data.nameservers || []).join(", ") || "None"}</div>
            <div><strong>Statuses:</strong> {(data.statuses || []).join(", ") || "None"}</div>
          </div>
          <div>
            <button className="btn btn-sm" onClick={() => setShowRaw(!showRaw)}>{showRaw ? "Hide Raw RDAP JSON" : "Show Raw RDAP JSON"}</button>
            {showRaw && <pre className="code-box" style={{ marginTop: "0.75rem" }}>{JSON.stringify(data, null, 2)}</pre>}
          </div>
        </section>
      )}
    </div>
  );
}

export function DnsTool({ initialDomain = "" }) {
  const [domain, setDomain] = useState(initialDomain);
  const [selectedType, setSelectedType] = useState("ALL");
  const [data, setData] = useState(null);
  const [propData, setPropData] = useState(null);
  const [propType, setPropType] = useState("A");
  const [showRaw, setShowRaw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [propLoading, setPropLoading] = useState(false);
  const [error, setError] = useState("");

  const runDns = async (target) => {
    setLoading(true);
    setError("");
    try {
      setData(await apiFetch(`/domain/${encodeURIComponent(target)}/dns`));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const runPropagation = async () => {
    if (!domain.trim()) return;
    setPropLoading(true);
    setError("");
    try {
      setPropData(await apiFetch(`/domain/${encodeURIComponent(domain.trim().toLowerCase())}/dns-propagation?type=${propType}`));
    } catch (err) {
      setError(err.message);
    } finally {
      setPropLoading(false);
    }
  };

  useEffect(() => {
    if (initialDomain) { setDomain(initialDomain); runDns(initialDomain); }
  }, [initialDomain]);

  const recordsObj = data?.collected?.records || {};
  const types = Object.keys(recordsObj).filter((t) => selectedType === "ALL" || t === selectedType);

  return (
    <div className="stack-md">
      <section className="card">
        <div className="card-header">
          <h2>DNS &amp; DNSSEC Lookup Tool</h2>
          <span className="meta-text">Non-destructive DNS resolution &amp; DNSSEC chain check</span>
        </div>
        <form onSubmit={(e) => { e.preventDefault(); domain.trim() && runDns(domain.trim().toLowerCase()); }} style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          <input style={{ flex: 1, minWidth: 200 }} placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} />
          <select value={selectedType} onChange={(e) => setSelectedType(e.target.value)}>
            <option value="ALL">All Record Types</option>
            {["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR", "SRV", "CAA", "DS", "DNSKEY", "RRSIG"].map((rt) => <option key={rt} value={rt}>{rt}</option>)}
          </select>
          <button className="btn btn-primary" type="submit" disabled={loading}>{loading ? "Resolving..." : "Lookup DNS"}</button>
        </form>
        {error && <div className="alert-box alert-error" style={{ marginTop: "0.75rem" }}>{error}</div>}
      </section>

      {data && (
        <section className="card stack-md">
          <div className="detail-grid">
            <div><strong>DNSSEC Deployed:</strong> {data.dnssec?.dnssec_enabled ? "Yes" : "No"}</div>
            <div><strong>Validation Status:</strong> <StatusBadge value={data.dnssec?.validation_status} /></div>
            <div><strong>NXDOMAIN:</strong> {data.collected?.nxdomain ? "Yes" : "No"}</div>
          </div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Type</th><th>Value</th><th>TTL</th><th>Priority</th><th>Copy</th></tr></thead>
              <tbody>
                {types.flatMap((rt) => (recordsObj[rt] || []).map((rec, idx) => (
                  <tr key={`${rt}-${idx}`}>
                    <td><code>{rt}</code></td>
                    <td style={{ wordBreak: "break-all" }}><code>{rec.value}</code></td>
                    <td>{rec.ttl ?? "—"}</td>
                    <td>{rec.priority ?? "—"}</td>
                    <td><CopyButton text={rec.value} /></td>
                  </tr>
                )))}
              </tbody>
            </table>
          </div>
          <div>
            <button className="btn btn-sm" onClick={() => setShowRaw(!showRaw)}>{showRaw ? "Hide Raw DNS JSON" : "Show Raw DNS JSON"}</button>
            {showRaw && <pre className="code-box" style={{ marginTop: "0.75rem" }}>{JSON.stringify(data, null, 2)}</pre>}
          </div>
        </section>
      )}

      <section className="card stack-md">
        <div className="card-header">
          <h3>Multi-Resolver DNS Propagation Check</h3>
          <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
            <select value={propType} onChange={(e) => setPropType(e.target.value)}>
              {["A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA"].map((rt) => <option key={rt} value={rt}>{rt}</option>)}
            </select>
            <button className="btn btn-sm btn-primary" type="button" onClick={runPropagation} disabled={propLoading || !domain.trim()}>
              {propLoading ? "Checking Resolvers..." : "Check Propagation"}
            </button>
          </div>
        </div>
        {propData && (
          <>
            <p className="meta-text">{propData.note}</p>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Resolver</th><th>Location</th><th>Status</th><th>Response</th><th>TTL</th><th>Time</th><th>Checked (UTC)</th></tr></thead>
                <tbody>
                  {(propData.resolvers || []).map((r) => (
                    <tr key={r.resolver_ip}>
                      <td><strong>{r.resolver}</strong> (<code>{r.resolver_ip}</code>)</td>
                      <td>{r.location}</td>
                      <td><StatusBadge value={r.status === "NOERROR" ? "success" : "warning"} /></td>
                      <td><code>{(r.values || []).join(", ") || "—"}</code></td>
                      <td>{r.ttl ?? "—"}</td>
                      <td>{r.query_time_ms} ms</td>
                      <td>{r.checked_at?.slice(11, 19)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  );
}

export function EmailTool({ initialDomain = "" }) {
  const [domain, setDomain] = useState(initialDomain);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const runEmail = async (target) => {
    setLoading(true);
    setError("");
    try {
      setData(await apiFetch(`/domain/${encodeURIComponent(target)}/email-security`));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (initialDomain) { setDomain(initialDomain); runEmail(initialDomain); }
  }, [initialDomain]);

  const controls = data ? [
    { name: "SPF", status: data.spf?.present ? "configured" : "not_configured", detail: data.spf?.present ? `All: ${data.spf.all_mechanism || "none"} | Lookups: ${data.spf.lookup_count}/10` : "No v=spf1 record found" },
    { name: "DKIM", status: (data.dkim?.found_selectors || []).length > 0 ? "configured" : "partially_verified", detail: (data.dkim?.found_selectors || []).length > 0 ? `Found selectors: ${data.dkim.found_selectors.map((s) => s.selector).join(", ")}` : "No common selector matched (custom selectors may still exist)" },
    { name: "DMARC", status: data.dmarc?.present ? (data.dmarc.policy === "none" ? "monitoring" : "configured") : "not_configured", detail: data.dmarc?.present ? `Policy: p=${data.dmarc.policy}` : "No _dmarc TXT record found" },
    { name: "MTA-STS", status: data.mta_sts?.present ? "configured" : "not_configured", detail: data.mta_sts?.record || "No _mta-sts TXT record" },
    { name: "TLS-RPT", status: data.tls_rpt?.present ? "configured" : "not_configured", detail: data.tls_rpt?.record || "No _smtp._tls TXT record" },
  ] : [];

  return (
    <div className="stack-md">
      <section className="card">
        <div className="card-header">
          <h2>Email Authentication Checker (SPF, DKIM, DMARC, MTA-STS, TLS-RPT)</h2>
        </div>
        <form onSubmit={(e) => { e.preventDefault(); domain.trim() && runEmail(domain.trim().toLowerCase()); }} style={{ display: "flex", gap: "0.5rem" }}>
          <input style={{ flex: 1 }} placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} />
          <button className="btn btn-primary" type="submit" disabled={loading}>{loading ? "Analyzing..." : "Check Email Security"}</button>
        </form>
        {error && <div className="alert-box alert-error" style={{ marginTop: "0.75rem" }}>{error}</div>}
      </section>

      {data && (
        <section className="card stack-md">
          <div className="card-header">
            <h3>Email Authentication Posture: <StatusBadge value={data.posture_grade} /></h3>
            <span className="meta-text">
              Score: {data.posture_grade === "strong" ? "90 / 100" : data.posture_grade === "moderate" ? "60 / 100" : "25 / 100"}
            </span>
          </div>
          <div className="progress-track">
            <div
              className="progress-fill"
              style={{
                width: data.posture_grade === "strong" ? "90%" : data.posture_grade === "moderate" ? "60%" : "25%",
                background: data.posture_grade === "strong" ? "var(--success)" : data.posture_grade === "moderate" ? "var(--warning)" : "var(--danger)",
              }}
            />
          </div>
          <table>
            <thead><tr><th>Security Control</th><th>Status</th><th>Technical Evidence</th></tr></thead>
            <tbody>
              {controls.map((c) => (
                <tr key={c.name}><td><strong>{c.name}</strong></td><td><StatusBadge value={c.status} /></td><td>{c.detail}</td></tr>
              ))}
            </tbody>
          </table>
          {(data.observations || []).length > 0 && (
            <div>
              <h4 style={{ marginBottom: "0.5rem" }}>Observations &amp; Recommendations</h4>
              <table>
                <thead><tr><th>Severity</th><th>Title</th><th>Verification</th><th>Evidence</th></tr></thead>
                <tbody>
                  {data.observations.map((o, i) => (
                    <tr key={i}><td><StatusBadge value={o.severity} /></td><td>{o.title}</td><td>{o.verification_status}</td><td>{o.evidence}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}

export function TlsTool({ initialDomain = "" }) {
  const [domain, setDomain] = useState(initialDomain);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const runTls = async (target) => {
    setLoading(true);
    setError("");
    try {
      setData(await apiFetch(`/domain/${encodeURIComponent(target)}/tls`));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (initialDomain) { setDomain(initialDomain); runTls(initialDomain); }
  }, [initialDomain]);

  const cert = data?.certificate;
  return (
    <div className="stack-md">
      <section className="card">
        <div className="card-header"><h2>TLS &amp; X.509 Certificate Checker</h2></div>
        <form onSubmit={(e) => { e.preventDefault(); domain.trim() && runTls(domain.trim().toLowerCase()); }} style={{ display: "flex", gap: "0.5rem" }}>
          <input style={{ flex: 1 }} placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} />
          <button className="btn btn-primary" type="submit" disabled={loading}>{loading ? "Inspecting..." : "Inspect TLS"}</button>
        </form>
        {error && <div className="alert-box alert-error" style={{ marginTop: "0.75rem" }}>{error}</div>}
      </section>

      {cert && (
        <section className="card stack-md">
          <div className="card-header">
            <h3>X.509 Certificate Details</h3>
            <StatusBadge value={cert.expiry_status} />
          </div>
          <div className="detail-grid">
            <div><strong>Common Name:</strong> {cert.common_name || "—"}</div>
            <div><strong>Issuer:</strong> {cert.issuer}</div>
            <div><strong>Key:</strong> {cert.key_algorithm} {cert.key_size} bits</div>
            <div><strong>Signature:</strong> {cert.signature_algorithm}</div>
            <div><strong>Valid From:</strong> {cert.not_before}</div>
            <div><strong>Valid Until:</strong> {cert.not_after}</div>
            <div><strong>Days Remaining:</strong> {cert.days_remaining}</div>
            <div><strong>Chain Valid:</strong> <StatusBadge value={cert.chain_valid ? "success" : "failed"} /></div>
            <div><strong>Hostname Match:</strong> <StatusBadge value={cert.hostname_match ? "success" : "failed"} /></div>
            <div><strong>SHA-256:</strong> <code>{cert.fingerprint_sha256?.slice(0, 24)}...</code></div>
          </div>
        </section>
      )}
    </div>
  );
}
