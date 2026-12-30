import React, { useEffect, useState } from "react";
import { Chart as ChartJS, RadialLinearScale, PointElement, LineElement, Filler } from "chart.js";
import { Radar } from "react-chartjs-2";
import { apiFetch } from "../api";
import { CopyButton, ExpiryCountdown, StatusBadge, downloadJson } from "./UiHelpers";

ChartJS.register(RadialLinearScale, PointElement, LineElement, Filler);

function computeDomainAge(regDate) {
  if (!regDate) return "Unknown";
  const diffDays = Math.floor((Date.now() - new Date(regDate).getTime()) / 86400000);
  if (diffDays < 0) return "Unknown";
  const years = Math.floor(diffDays / 365);
  const days = diffDays % 365;
  return years > 0 ? `${years} yr(s), ${days} day(s)` : `${days} day(s)`;
}

export default function DomainLookup({ initialDomain = "" }) {
  const [query, setQuery] = useState(initialDomain);
  const [record, setRecord] = useState(null);
  const [findings, setFindings] = useState([]);
  const [job, setJob] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("overview");

  const loadStored = async (domainName) => {
    setError("");
    setLoading(true);
    try {
      const data = await apiFetch(`/domain/${encodeURIComponent(domainName)}`);
      setRecord(data.stored);
      setFindings(data.findings || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const triggerScan = async (domainName) => {
    setError("");
    try {
      const started = await apiFetch("/scan", { method: "POST", body: JSON.stringify({ domain: domainName, mode: "full" }) });
      setJob(started);
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    if (initialDomain) {
      setQuery(initialDomain);
      loadStored(initialDomain);
    }
  }, [initialDomain]);

  useEffect(() => {
    if (!job || (job.status !== "running" && job.status !== "queued")) return;
    const timer = setInterval(async () => {
      try {
        const updated = await apiFetch(`/scan/${job.scan_id}`);
        setJob(updated);
        if (updated.status === "completed") {
          clearInterval(timer);
          loadStored(updated.domain_name);
        } else if (updated.status === "failed") {
          clearInterval(timer);
          setError(updated.error || "Background scan failed");
        }
      } catch {
        clearInterval(timer);
      }
    }, 2500);
    return () => clearInterval(timer);
  }, [job]);

  const timeline = [];
  if (record?.registration_date) timeline.push({ date: record.registration_date, event: "Domain Registered", detail: record.registrar || "Registrar recorded" });
  if (record?.last_updated_date) timeline.push({ date: record.last_updated_date, event: "Registration Updated", detail: "RDAP last changed timestamp" });
  if (record?.last_checked_at) timeline.push({ date: record.last_checked_at, event: "NexTLD Assessment", detail: `Risk: ${record.overall_risk} (${record.risk_score})` });
  if (record?.tls?.not_after) timeline.push({ date: record.tls.not_after, event: "TLS Certificate Expiry", detail: `Issuer: ${record.tls.issuer || "Unknown"}` });

  // Compute 5-axis Cybersecurity Posture Radar from real stored data
  const radarScores = record
    ? [
        record.rdap_status === "success" && record.expiry_status === "healthy" ? 90 : record.rdap_status === "success" ? 60 : 20,
        record.dnssec?.validation_status === "validated" ? 95 : record.dnssec?.dnssec_enabled ? 60 : 30,
        record.email_auth?.posture_grade === "strong" ? 95 : record.email_auth?.posture_grade === "moderate" ? 60 : 25,
        record.tls?.chain_valid && record.tls?.hostname_match ? 95 : record.tls ? 45 : 20,
        Math.max(10, 100 - Math.round((record.risk_score || 0) * 10)),
      ]
    : [0, 0, 0, 0, 0];

  return (
    <div className="stack-md">
      <section className="card">
        <div className="card-header">
          <h2>Domain Intelligence &amp; WHOIS Lookup</h2>
          {record && (
            <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
              <a className="btn btn-primary btn-sm" href={`/api/domain/${encodeURIComponent(record.domain_name)}/report.pdf`}>Download PDF Report</a>
              <button className="btn btn-sm" onClick={() => downloadJson(`${record.domain_name}-intel.json`, { record, findings })}>Export JSON</button>
            </div>
          )}
        </div>
        <form onSubmit={(e) => { e.preventDefault(); query.trim() && loadStored(query.trim().toLowerCase()); }} style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          <input style={{ flex: 1, minWidth: 220 }} placeholder="example.com" value={query} onChange={(e) => setQuery(e.target.value)} />
          <button type="submit" className="btn btn-primary" disabled={loading}>Lookup</button>
          <button type="button" className="btn" onClick={() => query.trim() && triggerScan(query.trim().toLowerCase())}>Run Live Full Scan</button>
        </form>
        {job && (
          <div className="alert-box alert-info" style={{ marginTop: "0.75rem" }}>
            Background Scan Job <code>#{job.scan_id || job._id}</code> for <strong>{job.domain_name}</strong>: <StatusBadge value={job.status} />
          </div>
        )}
        {error && <div className="alert-box alert-error" style={{ marginTop: "0.75rem" }}>{error}</div>}
      </section>

      {!record && !loading && (
        <div className="card">
          <p className="meta-text">No stored intelligence record found yet. Click <strong>Run Live Full Scan</strong> to collect RDAP, DNS, Email, and TLS data.</p>
        </div>
      )}

      {record && (
        <>
          <div className="grid-2">
            <ExpiryCountdown daysRemaining={record.days_remaining} expiryStatus={record.expiry_status} label="Domain Registration Expiry" />
            <ExpiryCountdown daysRemaining={record.tls?.days_remaining} expiryStatus={record.tls?.expiry_status || "unknown"} label="TLS Certificate Validity (Separate from Registration)" />
          </div>

          <div className="grid-2">
            {/* WHOIS.com-style Structured Registration Table */}
            <section className="card">
              <div className="card-header">
                <h3>WHOIS / RDAP Registration Summary</h3>
                <CopyButton text={record.domain_name} label="Copy Domain" />
              </div>
              <table>
                <tbody>
                  <tr><th>Domain Name</th><td><strong>{record.domain_name}</strong></td></tr>
                  <tr><th>Registrar</th><td>{record.registrar || "Unavailable / Privacy-protected"}</td></tr>
                  <tr><th>Registered On</th><td>{record.registration_date ? new Date(record.registration_date).toUTCString() : "Unavailable"}</td></tr>
                  <tr><th>Expires On</th><td>{record.expiration_date ? new Date(record.expiration_date).toUTCString() : "Unavailable"}</td></tr>
                  <tr><th>Updated On</th><td>{record.last_updated_date ? new Date(record.last_updated_date).toUTCString() : "Unavailable"}</td></tr>
                  <tr><th>Domain Age</th><td>{computeDomainAge(record.registration_date)}</td></tr>
                  <tr><th>Name Servers</th><td>{(record.nameservers || []).join(", ") || "None"}</td></tr>
                  <tr><th>Statuses</th><td>{(record.statuses || []).map((s) => <StatusBadge key={s} value={s} />)}</td></tr>
                </tbody>
              </table>
            </section>

            {/* Cybersecurity Posture Radar Chart */}
            <section className="card">
              <div className="card-header">
                <h3>Cybersecurity Posture Radar</h3>
                <StatusBadge value={record.overall_risk} />
              </div>
              <Radar
                data={{
                  labels: ["RDAP Hygiene", "DNSSEC", "Email Auth", "TLS / PKI", "Low Risk"],
                  datasets: [{
                    label: record.domain_name,
                    data: radarScores,
                    backgroundColor: "rgba(37, 99, 235, 0.2)",
                    borderColor: "#3b82f6",
                    pointBackgroundColor: "#3b82f6",
                  }],
                }}
                options={{ scales: { r: { min: 0, max: 100, ticks: { stepSize: 25 } } } }}
              />
            </section>
          </div>

          <section className="card">
            <div className="tab-bar" style={{ marginBottom: "1rem" }}>
              {["overview", "timeline", "findings"].map((t) => (
                <button key={t} className={`tab ${tab === t ? "active" : ""}`} onClick={() => setTab(t)}>{t.toUpperCase()}</button>
              ))}
            </div>

            {tab === "overview" && (
              <div className="detail-grid">
                <div><strong>Overall Risk Score:</strong> {record.risk_score} / 10.0</div>
                <div><strong>RDAP Status:</strong> <StatusBadge value={record.rdap_status} /></div>
                <div><strong>DNSSEC:</strong> <StatusBadge value={record.dnssec?.validation_status || "unknown"} /></div>
                <div><strong>Email Posture:</strong> <StatusBadge value={record.email_auth?.posture_grade || "unknown"} /></div>
              </div>
            )}

            {tab === "timeline" && (
              <table>
                <thead><tr><th>Timestamp</th><th>Event</th><th>Evidence</th></tr></thead>
                <tbody>
                  {timeline.length === 0 ? <tr><td colSpan="3" className="empty-cell">No stored timeline events yet.</td></tr> : timeline.map((ev, i) => (
                    <tr key={i}><td>{ev.date}</td><td>{ev.event}</td><td>{ev.detail}</td></tr>
                  ))}
                </tbody>
              </table>
            )}

            {tab === "findings" && (
              <table>
                <thead><tr><th>Severity</th><th>Title</th><th>Verification</th><th>Evidence</th><th>Remediation</th></tr></thead>
                <tbody>
                  {findings.length === 0 ? <tr><td colSpan="5" className="empty-cell">No security findings stored.</td></tr> : findings.map((f) => (
                    <tr key={f._id || f.finding_uid}>
                      <td><StatusBadge value={f.severity} /></td>
                      <td>{f.title}</td>
                      <td>{f.verification_status}</td>
                      <td>{f.technical_evidence}</td>
                      <td>{f.remediation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </>
      )}
    </div>
  );
}
