import React, { useEffect, useState } from "react";
import { Doughnut } from "react-chartjs-2";
import { apiFetch } from "../api";
import { StatusBadge } from "./UiHelpers";

const WINDOWS = [
  ["30d", "30 Days"],
  ["15d", "15 Days"],
  ["7d", "7 Days"],
  ["60d", "60 Days"],
  ["90d", "90 Days"],
  ["expired", "Expired"],
  ["unknown", "Unknown"],
];

export default function ExpiryView({ stats, onOpenDomain }) {
  const [win, setWin] = useState("30d");
  const [tld, setTld] = useState("");
  const [registrar, setRegistrar] = useState("");
  const [search, setSearch] = useState("");
  const [items, setItems] = useState([]);
  const [page, setPage] = useState(1);
  const perPage = 20;

  const load = async () => {
    const params = new URLSearchParams({ window: win });
    if (tld.trim()) params.set("tld", tld.trim().toLowerCase().replace(/^\./, ""));
    if (registrar.trim()) params.set("registrar", registrar.trim());
    const data = await apiFetch(`/expiring?${params.toString()}`);
    setItems(data.items || []);
    setPage(1);
  };

  useEffect(() => {
    load().catch(() => {});
  }, [win]);

  const filtered = items.filter((d) =>
    !search.trim() || d.domain_name.includes(search.trim().toLowerCase())
  );
  const totalPages = Math.max(1, Math.ceil(filtered.length / perPage));
  const paged = filtered.slice((page - 1) * perPage, page * perPage);

  const expDist = Object.fromEntries((stats?.domain_stats?.by_expiry || []).map((x) => [x._id || "unknown", x.count]));
  const expCounts = ["expired", "critical", "high", "upcoming", "healthy", "unknown"].map((k) => expDist[k] || 0);

  return (
    <div className="stack-md">
      <div className="card-header">
        <h2>Domain Expiry Intelligence</h2>
        <a className="btn btn-sm" href={`/api/expiring?window=${encodeURIComponent(win)}&format=csv`}>Export CSV</a>
      </div>

      <section className="card" style={{ maxWidth: 420 }}>
        <div className="card-header"><h3>Global Expiry Distribution</h3></div>
        <Doughnut data={{ labels: ["Expired", "Critical (0-7d)", "High (8-15d)", "Upcoming (16-30d)", "Healthy (>30d)", "Unknown"], datasets: [{ data: expCounts, backgroundColor: ["#dc2626", "#ef4444", "#d97706", "#0284c7", "#16a34a", "#64748b"] }] }} />
      </section>

      <div className="tab-bar">
        {WINDOWS.map(([key, label]) => (
          <button key={key} className={`tab ${win === key ? "active" : ""}`} onClick={() => setWin(key)}>
            {label}
          </button>
        ))}
      </div>

      <section className="card">
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginBottom: "1rem" }}>
          <input placeholder="Filter domain..." value={search} onChange={(e) => setSearch(e.target.value)} />
          <input placeholder="TLD (e.g. com)" value={tld} onChange={(e) => setTld(e.target.value)} />
          <input placeholder="Registrar..." value={registrar} onChange={(e) => setRegistrar(e.target.value)} />
          <button className="btn btn-primary btn-sm" onClick={load}>Apply Filters</button>
        </div>

        <div className="table-wrap">
          <table>
            <thead><tr><th>Domain</th><th>TLD</th><th>Registrar</th><th>Expiration (UTC)</th><th>Days Left</th><th>Status</th></tr></thead>
            <tbody>
              {paged.length === 0 ? (
                <tr><td colSpan="6" className="empty-cell">No domains match this expiration window.</td></tr>
              ) : (
                paged.map((d) => (
                  <tr key={d.domain_name}>
                    <td><a onClick={() => onOpenDomain(d.domain_name)}>{d.domain_name}</a></td>
                    <td>.{d.tld || "—"}</td>
                    <td>{d.registrar || "—"}</td>
                    <td>{d.expiration_date ? new Date(d.expiration_date).toISOString().slice(0, 10) : "Unknown"}</td>
                    <td>{d.days_remaining ?? "—"}</td>
                    <td><StatusBadge value={d.expiry_status} /></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div style={{ display: "flex", gap: "0.4rem", marginTop: "1rem" }}>
            <button className="btn btn-sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>Prev</button>
            <span className="meta-text" style={{ alignSelf: "center" }}>Page {page} of {totalPages}</span>
            <button className="btn btn-sm" disabled={page >= totalPages} onClick={() => setPage(page + 1)}>Next</button>
          </div>
        )}
      </section>
    </div>
  );
}
