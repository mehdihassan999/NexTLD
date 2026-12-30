import React, { useEffect, useState } from "react";
import { Chart as ChartJS, ArcElement, BarElement, CategoryScale, LinearScale, Tooltip, Legend } from "chart.js";
import { Doughnut, Bar } from "react-chartjs-2";
import { apiFetch, setToken } from "../api";
import { StatusBadge } from "./UiHelpers";

ChartJS.register(ArcElement, BarElement, CategoryScale, LinearScale, Tooltip, Legend);

export function SecurityIntelligenceView({ stats, onOpenDomain }) {
  const [subTab, setSubTab] = useState("analytics");
  const [findings, setFindings] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [domains, setDomains] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [expandedId, setExpandedId] = useState(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [msg, setMsg] = useState("");

  const loadData = async () => {
    const [fRes, aRes, dRes] = await Promise.all([
      apiFetch("/findings"),
      apiFetch("/alerts"),
      apiFetch("/domains?limit=50"),
    ]);
    setFindings(fRes.items || []);
    setAlerts(aRes.items || []);
    setDomains(dRes.items || []);
    apiFetch("/audit-logs").then((r) => setAuditLogs(r.items || [])).catch(() => {});
  };

  useEffect(() => {
    loadData().catch(() => {});
  }, []);

  const updateFinding = async (id, payload) => {
    setMsg("");
    try {
      await apiFetch(`/findings/${id}`, { method: "PATCH", body: JSON.stringify(payload) });
      await loadData();
    } catch (err) {
      setMsg(err.message);
    }
  };

  const tldLabels = (stats?.domain_stats?.by_tld || []).map((x) => `.${x._id || "unknown"}`);
  const tldCounts = (stats?.domain_stats?.by_tld || []).map((x) => x.count);
  const regLabels = (stats?.domain_stats?.by_registrar || []).map((x) => x._id || "Unknown");
  const regCounts = (stats?.domain_stats?.by_registrar || []).map((x) => x.count);
  const sevMap = Object.fromEntries((stats?.security_stats?.by_severity || []).map((x) => [x._id, x.count]));
  const dnssecMap = Object.fromEntries((stats?.dns_stats?.dnssec || []).map((x) => [x._id || "unknown", x.count]));
  const dmarcMap = Object.fromEntries((stats?.email_stats?.dmarc_policies || []).map((x) => [x._id || "missing", x.count]));
  const tlsAlgMap = Object.fromEntries((stats?.tls_stats?.by_algorithm || []).map((x) => [x._id || "unknown", x.count]));

  return (
    <div className="stack-md">
      <div className="tab-bar">
        <button className={`tab ${subTab === "analytics" ? "active" : ""}`} onClick={() => setSubTab("analytics")}>Analytics &amp; Charts</button>
        <button className={`tab ${subTab === "discovery" ? "active" : ""}`} onClick={() => setSubTab("discovery")}>Global Discovery ({domains.length})</button>
        <button className={`tab ${subTab === "findings" ? "active" : ""}`} onClick={() => setSubTab("findings")}>Security Findings ({findings.length})</button>
        <button className={`tab ${subTab === "alerts" ? "active" : ""}`} onClick={() => setSubTab("alerts")}>Alerts ({alerts.length})</button>
        {auditLogs.length > 0 && <button className={`tab ${subTab === "audit" ? "active" : ""}`} onClick={() => setSubTab("audit")}>Audit Trail</button>}
      </div>

      {msg && <div className="alert-box alert-error">{msg}</div>}

      {subTab === "analytics" && (
        <div className="grid-2">
          <section className="card">
            <div className="card-header"><h3>Open Findings by Severity</h3></div>
            <Bar data={{ labels: ["Critical", "High", "Medium", "Low", "Info"], datasets: [{ label: "Findings", data: ["critical", "high", "medium", "low", "informational"].map((k) => sevMap[k] || 0), backgroundColor: ["#dc2626", "#ef4444", "#d97706", "#0284c7", "#64748b"] }] }} />
          </section>
          <section className="card">
            <div className="card-header"><h3>Top Discovered TLDs</h3></div>
            <Bar data={{ labels: tldLabels.length ? tldLabels : ["No data"], datasets: [{ label: "Domains", data: tldCounts.length ? tldCounts : [0], backgroundColor: "#2563eb" }] }} />
          </section>
          <section className="card">
            <div className="card-header"><h3>Top Registrars</h3></div>
            <Bar data={{ labels: regLabels.length ? regLabels : ["No data"], datasets: [{ label: "Domains", data: regCounts.length ? regCounts : [0], backgroundColor: "#0284c7" }] }} />
          </section>
          <section className="card">
            <div className="card-header"><h3>DNSSEC Deployment</h3></div>
            <Doughnut data={{ labels: Object.keys(dnssecMap).length ? Object.keys(dnssecMap) : ["No data"], datasets: [{ data: Object.values(dnssecMap).length ? Object.values(dnssecMap) : [1], backgroundColor: ["#16a34a", "#d97706", "#dc2626", "#64748b"] }] }} />
          </section>
          <section className="card">
            <div className="card-header"><h3>DMARC Policy Distribution</h3></div>
            <Doughnut data={{ labels: Object.keys(dmarcMap).length ? Object.keys(dmarcMap) : ["No data"], datasets: [{ data: Object.values(dmarcMap).length ? Object.values(dmarcMap) : [1], backgroundColor: ["#16a34a", "#0284c7", "#d97706", "#64748b"] }] }} />
          </section>
          <section className="card">
            <div className="card-header"><h3>TLS Certificate Key Algorithms</h3></div>
            <Doughnut data={{ labels: Object.keys(tlsAlgMap).length ? Object.keys(tlsAlgMap) : ["No data"], datasets: [{ data: Object.values(tlsAlgMap).length ? Object.values(tlsAlgMap) : [1], backgroundColor: ["#2563eb", "#16a34a", "#d97706", "#64748b"] }] }} />
          </section>
        </div>
      )}

      {subTab === "discovery" && (
        <div className="stack-md">
          <div className="alert-box alert-info">
            <strong>Coverage Transparency:</strong> NexTLD discovers domains from publicly accessible sources (Certificate Transparency logs, IANA RDAP registries, and user-submitted lists). No single public source enumerates every registered domain worldwide.
          </div>
          <section className="card">
            <div className="table-wrap">
              <table>
                <thead><tr><th>Domain</th><th>TLD</th><th>Registrar</th><th>Expiry</th><th>Posture</th><th>Last Observed</th></tr></thead>
                <tbody>
                  {domains.length === 0 ? <tr><td colSpan="6" className="empty-cell">No discovered domains stored yet.</td></tr> : domains.map((d) => (
                    <tr key={d.domain_name}>
                      <td><a onClick={() => onOpenDomain(d.domain_name)}>{d.domain_name}</a></td>
                      <td>.{d.tld || "—"}</td>
                      <td>{d.registrar || "—"}</td>
                      <td><StatusBadge value={d.expiry_status} /></td>
                      <td><StatusBadge value={d.overall_risk} /></td>
                      <td>{d.last_checked_at ? new Date(d.last_checked_at).toISOString().slice(0, 10) : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {subTab === "audit" && (
        <section className="card">
          <table>
            <thead><tr><th>Time</th><th>User</th><th>Role</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
            <tbody>
              {auditLogs.map((l) => (
                <tr key={l._id}>
                  <td>{new Date(l.created_at).toISOString()}</td>
                  <td>{l.username}</td>
                  <td>{l.role}</td>
                  <td><code>{l.action}</code></td>
                  <td>{l.target || "—"}</td>
                  <td>{l.details || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {subTab === "findings" && (
        <section className="card">
          <div className="table-wrap">
            <table>
              <thead><tr><th>Severity</th><th>Score</th><th>Domain</th><th>Title</th><th>Verification</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                {findings.length === 0 ? (
                  <tr><td colSpan="7" className="empty-cell">No security findings recorded yet.</td></tr>
                ) : findings.map((f) => (
                  <React.Fragment key={f._id}>
                    <tr>
                      <td><StatusBadge value={f.severity} /></td>
                      <td>{f.risk_score}</td>
                      <td><a onClick={() => onOpenDomain(f.domain_name)}>{f.domain_name}</a></td>
                      <td>{f.title}</td>
                      <td>{f.verification_status}</td>
                      <td>
                        <select value={f.status} onChange={(e) => updateFinding(f._id, { status: e.target.value })}>
                          <option value="open">open</option>
                          <option value="reviewed">reviewed</option>
                          <option value="resolved">resolved</option>
                          <option value="false_positive">false_positive</option>
                        </select>
                      </td>
                      <td>
                        <button className="btn btn-sm" onClick={() => { setExpandedId(expandedId === f._id ? null : f._id); setNoteDraft(f.analyst_notes || ""); }}>
                          Details
                        </button>
                      </td>
                    </tr>
                    {expandedId === f._id && (
                      <tr>
                        <td colSpan="7">
                          <div className="stack-md" style={{ padding: "0.5rem 0" }}>
                            <div><strong>Technical Evidence:</strong> {f.technical_evidence}</div>
                            <div><strong>Remediation:</strong> {f.remediation}</div>
                            <div style={{ display: "flex", gap: "0.5rem" }}>
                              <input style={{ flex: 1 }} placeholder="Analyst investigation notes..." value={noteDraft} onChange={(e) => setNoteDraft(e.target.value)} />
                              <button className="btn btn-primary btn-sm" onClick={() => updateFinding(f._id, { analyst_notes: noteDraft })}>Save Note</button>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {subTab === "alerts" && (
        <section className="card">
          <table>
            <thead><tr><th>Severity</th><th>Domain</th><th>Title</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>
              {alerts.length === 0 ? <tr><td colSpan="5" className="empty-cell">No alerts generated.</td></tr> : alerts.map((a) => (
                <tr key={a._id}>
                  <td><StatusBadge value={a.severity} /></td>
                  <td>{a.domain_name || "—"}</td>
                  <td>{a.title}</td>
                  <td><StatusBadge value={a.status} /></td>
                  <td>
                    {a.status !== "resolved" && (
                      <button className="btn btn-sm btn-primary" onClick={async () => { await apiFetch(`/alerts/${a._id}`, { method: "PATCH", body: JSON.stringify({ action: "resolve" }) }); loadData(); }}>
                        Resolve
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}

export function AuthModalView({ user, onAuthSuccess, onLogout }) {
  const [mode, setMode] = useState("login");
  const [form, setForm] = useState({ username: "", email: "", password: "" });
  const [err, setErr] = useState("");

  if (user) {
    return (
      <section className="card" style={{ maxWidth: 520, margin: "2rem auto" }}>
        <div className="card-header">
          <h2>Account Profile</h2>
          <StatusBadge value={user.role} />
        </div>
        <div className="stack-md">
          <div><strong>Username:</strong> {user.username}</div>
          <div><strong>Email:</strong> {user.email || "—"}</div>
          <button className="btn btn-primary" onClick={onLogout}>Sign Out</button>
        </div>
      </section>
    );
  }

  const submit = async (e) => {
    e.preventDefault();
    setErr("");
    try {
      const endpoint = mode === "login" ? "/auth/login" : "/auth/register";
      const data = await apiFetch(endpoint, { method: "POST", body: JSON.stringify(form) });
      setToken(data.token);
      onAuthSuccess(data.user);
    } catch (ex) {
      setErr(ex.message);
    }
  };

  return (
    <section className="card" style={{ maxWidth: 440, margin: "2rem auto" }}>
      <div className="tab-bar" style={{ marginBottom: "1rem" }}>
        <button className={`tab ${mode === "login" ? "active" : ""}`} onClick={() => setMode("login")}>Login</button>
        <button className={`tab ${mode === "register" ? "active" : ""}`} onClick={() => setMode("register")}>Register</button>
      </div>
      {err && <div className="alert-box alert-error" style={{ marginBottom: "0.75rem" }}>{err}</div>}
      <form onSubmit={submit} className="stack-md">
        <input placeholder="Username" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required />
        {mode === "register" && (
          <input type="email" placeholder="Email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required />
        )}
        <input type="password" placeholder="Password (min 8 chars)" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required />
        <button type="submit" className="btn btn-primary">{mode === "login" ? "Sign In" : "Create Account"}</button>
      </form>
    </section>
  );
}
