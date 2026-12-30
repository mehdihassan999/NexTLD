import React, { useState } from "react";
import { Doughnut, Bar } from "react-chartjs-2";

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
const QUICK_DOMAINS = ["example.com", "iana.org", "cloudflare.com"];
const SUPPORTED_TLDS = [".com", ".org", ".net", ".io", ".dev", ".app", ".pk", ".uk", ".de", ".ca"];

export default function PublicHome({ stats, onLaunchTool, onNavigate }) {
  const [domain, setDomain] = useState("");
  const [mode, setMode] = useState("full");
  const [validationMsg, setValidationMsg] = useState("");

  const handleSubmit = (e) => {
    e.preventDefault();
    const cleaned = domain.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/\.$/, "");
    if (!DOMAIN_RE.test(cleaned)) {
      setValidationMsg("Enter a valid public domain name (e.g., example.com). Do not include paths or ports.");
      return;
    }
    setValidationMsg("");
    onLaunchTool(mode, cleaned);
  };

  const hp = stats?.homepage || {
    total_monitored: 0,
    expiring_soon: 0,
    domains_scanned: 0,
    security_findings: 0,
  };

  const expDist = Object.fromEntries((stats?.domain_stats?.by_expiry || []).map((x) => [x._id || "unknown", x.count]));
  const expCounts = ["expired", "critical", "high", "upcoming", "healthy", "unknown"].map((k) => expDist[k] || 0);
  const sevMap = Object.fromEntries((stats?.security_stats?.by_severity || []).map((x) => [x._id, x.count]));
  const sevCounts = ["critical", "high", "medium", "low", "informational"].map((k) => sevMap[k] || 0);

  const tools = [
    { key: "rdap", icon: "ID", title: "WHOIS & RDAP Lookup", desc: "Query authoritative IANA RDAP servers for registrar, dates, statuses, and nameservers." },
    { key: "dns", icon: "DNS", title: "DNS & Propagation", desc: "Inspect A, AAAA, MX, TXT, CAA, DNSSEC chains, and global public resolver propagation." },
    { key: "email", icon: "MX", title: "Email Authentication", desc: "Audit SPF 10-lookup limits, DKIM key strength, DMARC alignment, MTA-STS, and TLS-RPT." },
    { key: "tls", icon: "TLS", title: "SSL / TLS Inspector", desc: "Verify X.509 certificate chains, SAN hostname matching, key sizes, and renewal dates." },
    { key: "expiry", icon: "EXP", title: "Expiry Intelligence", desc: "Track domains expiring in 7, 15, 30, 60, or 90 days with CSV exports and alerts." },
    { key: "intelligence", icon: "SEC", title: "Security Intelligence", desc: "Review evidence-backed risk scores, configuration changes, and analyst findings." },
  ];

  return (
    <div className="stack-lg">
      {/* Hero Banner */}
      <section className="hero" style={{ padding: "3.5rem 2rem" }}>
        <div style={{ marginBottom: "0.9rem" }}>
          <span className="stat-pill">Global Domain Intelligence &amp; Security Platform</span>
        </div>
        <h1>Explore Domains. Understand Security. Monitor the Internet.</h1>
        <p>
          Look up domain ownership, verify DNS &amp; email security, inspect TLS certificates, and monitor
          expiring domains &mdash; all from one unified platform.
        </p>

        <form className="search-box" onSubmit={handleSubmit}>
          <input
            type="text"
            placeholder="Enter a domain name (e.g. example.com)"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            aria-label="Domain search"
          />
          <select value={mode} onChange={(e) => setMode(e.target.value)} aria-label="Inspection mode">
            <option value="full">Full Domain Scan</option>
            <option value="rdap">WHOIS / RDAP Lookup</option>
            <option value="dns">DNS Lookup</option>
            <option value="email">Email Security Check</option>
            <option value="tls">TLS Certificate Check</option>
          </select>
          <button type="submit" className="btn btn-primary">Search</button>
        </form>

        <div style={{ display: "flex", gap: "0.5rem", justifyContent: "center", flexWrap: "wrap", marginTop: "1rem" }}>
          <span className="meta-text" style={{ alignSelf: "center" }}>Popular lookups:</span>
          {QUICK_DOMAINS.map((qd) => (
            <button key={qd} type="button" className="btn btn-sm" onClick={() => onLaunchTool(mode, qd)}>
              {qd}
            </button>
          ))}
        </div>

        <div style={{ display: "flex", gap: "0.35rem", justifyContent: "center", flexWrap: "wrap", marginTop: "0.9rem" }}>
          {SUPPORTED_TLDS.map((tld) => (
            <span key={tld} className="badge badge-muted">{tld}</span>
          ))}
        </div>

        {validationMsg && (
          <div className="alert-box alert-error" style={{ maxWidth: 780, margin: "0.75rem auto 0" }}>
            {validationMsg}
          </div>
        )}
      </section>

      {/* Subtle Live Platform Pulse */}
      <section className="pulse-bar">
        <div className="pulse-item"><strong>{hp.total_monitored}</strong><span>Domains Monitored</span></div>
        <div className="pulse-item"><strong>{hp.domains_scanned}</strong><span>Domains Analyzed</span></div>
        <div className="pulse-item"><strong style={{ color: "var(--warning)" }}>{hp.expiring_soon}</strong><span>Expiring Within 30 Days</span></div>
        <div className="pulse-item"><strong style={{ color: "var(--danger)" }}>{hp.security_findings}</strong><span>Open Security Findings</span></div>
      </section>

      {/* Product Tools Grid */}
      <section className="stack-md">
        <div style={{ textAlign: "center" }}>
          <h2 className="section-title">Complete Domain &amp; Cybersecurity Toolkit</h2>
          <p className="section-sub">Everything you need to investigate a domain, verify infrastructure hygiene, and prevent unexpected expirations.</p>
        </div>
        <div className="grid-3">
          {tools.map((t) => (
            <div key={t.key} className="feature-card" onClick={() => onNavigate(t.key)}>
              <div className="feature-icon">{t.icon}</div>
              <h3 style={{ fontSize: "1.02rem", marginBottom: "0.4rem" }}>{t.title}</h3>
              <p className="meta-text">{t.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* How It Works */}
      <section className="card">
        <div style={{ textAlign: "center", marginBottom: "1.25rem" }}>
          <h2 className="section-title">How NexTLD Works</h2>
          <p className="section-sub">Built on official IANA RDAP registries, dnspython, and OpenSSL/cryptography.</p>
        </div>
        <div className="grid-3">
          <div>
            <h4>1. Enter Any Domain</h4>
            <p className="meta-text" style={{ marginTop: "0.3rem" }}>
              Inputs are validated against SSRF and private-network rules before querying public registries.
            </p>
          </div>
          <div>
            <h4>2. Multi-Protocol Inspection</h4>
            <p className="meta-text" style={{ marginTop: "0.3rem" }}>
              NexTLD queries RDAP, DNS/DNSSEC, SPF/DKIM/DMARC, and TLS certificates in parallel.
            </p>
          </div>
          <div>
            <h4>3. Evidence-Backed Report</h4>
            <p className="meta-text" style={{ marginTop: "0.3rem" }}>
              Review registration timelines, risk scores, historical changes, and downloadable PDF reports.
            </p>
          </div>
        </div>
      </section>

      {/* Live Intelligence Visualizations */}
      <section className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3>Global Expiry Risk Horizon</h3>
            <span className="meta-text">Live database distribution</span>
          </div>
          <Doughnut
            data={{
              labels: ["Expired", "Critical (0-7d)", "High (8-15d)", "Upcoming (16-30d)", "Healthy (>30d)", "Unknown"],
              datasets: [{
                data: expCounts.some((v) => v > 0) ? expCounts : [0, 0, 0, 0, 0, 1],
                backgroundColor: ["#dc2626", "#ef4444", "#d97706", "#0284c7", "#16a34a", "#475569"],
              }],
            }}
          />
        </div>
        <div className="card">
          <div className="card-header">
            <h3>Security Findings by Severity</h3>
            <span className="meta-text">Verified &amp; open findings</span>
          </div>
          <Bar
            data={{
              labels: ["Critical", "High", "Medium", "Low", "Info"],
              datasets: [{
                label: "Findings",
                data: sevCounts,
                backgroundColor: ["#dc2626", "#ef4444", "#d97706", "#0284c7", "#64748b"],
              }],
            }}
            options={{ plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }}
          />
        </div>
      </section>
    </div>
  );
}
