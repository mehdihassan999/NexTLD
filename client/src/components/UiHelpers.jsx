import React from "react";

export function StatusBadge({ value }) {
  const v = String(value || "unknown").toLowerCase();
  const cls =
    ["expired", "critical", "high", "failed", "confirmed_vulnerability"].includes(v)
      ? "badge-danger"
      : ["medium", "upcoming", "warning", "monitoring", "partially_verified"].includes(v)
      ? "badge-warning"
      : ["healthy", "success", "low", "configured", "validated", "strong"].includes(v)
      ? "badge-success"
      : ["informational", "info", "not_configured"].includes(v)
      ? "badge-info"
      : "badge-muted";
  return <span className={`badge ${cls}`}>{v.replace(/_/g, " ")}</span>;
}

export function CopyButton({ text, label = "Copy" }) {
  const [copied, setCopied] = React.useState(false);
  const handleCopy = () => {
    navigator.clipboard?.writeText(String(text || ""));
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  return (
    <button type="button" className="btn btn-sm" onClick={handleCopy}>
      {copied ? "Copied" : label}
    </button>
  );
}

export function downloadJson(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function ExpiryCountdown({ daysRemaining, expiryStatus, label = "Domain Registration Expiry" }) {
  if (daysRemaining === null || daysRemaining === undefined) {
    return (
      <div className="card">
        <div className="meta-text">{label}</div>
        <div style={{ fontWeight: 600, marginTop: "0.35rem" }}>Unknown / Unverified</div>
      </div>
    );
  }
  const pct = daysRemaining <= 0 ? 100 : Math.max(4, Math.min(100, Math.round((daysRemaining / 365) * 100)));
  const color =
    daysRemaining <= 7 ? "var(--danger)" : daysRemaining <= 15 ? "var(--warning)" : daysRemaining <= 30 ? "var(--info)" : "var(--success)";

  return (
    <div className="card">
      <div className="card-header" style={{ marginBottom: "0.5rem" }}>
        <span className="meta-text">{label}</span>
        <StatusBadge value={expiryStatus} />
      </div>
      <div style={{ fontSize: "1.15rem", fontWeight: 700, marginBottom: "0.5rem" }}>
        {daysRemaining < 0 ? `Expired ${Math.abs(daysRemaining)} day(s) ago` : `Expires in ${daysRemaining} day(s)`}
      </div>
      <div className="progress-track">
        <div className="progress-fill" style={{ width: `${pct}%`, background: color }} />
      </div>
    </div>
  );
}
