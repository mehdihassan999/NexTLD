import React, { useEffect, useState } from "react";
import { apiFetch, getToken, setToken } from "./api";
import PublicHome from "./components/PublicHome";
import DomainLookup from "./components/DomainLookup";
import { DnsTool, EmailTool, RdapTool, TlsTool } from "./components/ToolsViews";
import ExpiryView from "./components/ExpiryView";
import { AuthModalView, SecurityIntelligenceView } from "./components/IntelligenceView";

const NAV_ITEMS = [
  ["home", "Home"],
  ["lookup", "Domain Lookup"],
  ["dns", "DNS Lookup"],
  ["rdap", "WHOIS / RDAP"],
  ["email", "Email Security"],
  ["tls", "TLS Checker"],
  ["expiry", "Domain Expiry"],
  ["intelligence", "Security Intelligence"],
];

export default function App() {
  const [page, setPage] = useState("home");
  const [targetDomain, setTargetDomain] = useState("");
  const [stats, setStats] = useState(null);
  const [user, setUser] = useState(null);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    apiFetch("/statistics").then(setStats).catch(() => {});
    if (getToken()) {
      apiFetch("/auth/me").then(setUser).catch(() => setToken(""));
    }
  }, []);

  const handleLaunchTool = (mode, domain) => {
    setTargetDomain(domain);
    const routeMap = {
      full: "lookup",
      rdap: "rdap",
      dns: "dns",
      email: "email",
      tls: "tls",
    };
    setPage(routeMap[mode] || "lookup");
  };

  const openDomainLookup = (domain) => {
    setTargetDomain(domain);
    setPage("lookup");
  };

  return (
    <div>
      <header className="navbar">
        <div className="brand" onClick={() => { setPage("home"); setMenuOpen(false); }}>
          <div className="brand-mark">NT</div>
          <span className="brand-title">NexTLD</span>
        </div>

        <nav className={`nav-links ${menuOpen ? "open" : ""}`}>
          {NAV_ITEMS.map(([key, label]) => (
            <button
              key={key}
              className={`nav-btn ${page === key ? "active" : ""}`}
              onClick={() => { setPage(key); setMenuOpen(false); }}
            >
              {label}
            </button>
          ))}
        </nav>

        <div className="nav-actions">
          <button className="btn btn-sm mobile-toggle" onClick={() => setMenuOpen(!menuOpen)}>
            Menu
          </button>
          <button
            className="btn btn-sm"
            onClick={() => document.documentElement.classList.toggle("light-theme")}
          >
            Theme
          </button>
          <button className="btn btn-primary btn-sm" onClick={() => { setPage("auth"); setMenuOpen(false); }}>
            {user ? user.username : "Login / Register"}
          </button>
        </div>
      </header>

      <main className="container">
        {page === "home" && <PublicHome stats={stats} onLaunchTool={handleLaunchTool} onNavigate={setPage} />}
        {page === "lookup" && <DomainLookup initialDomain={targetDomain} />}
        {page === "rdap" && <RdapTool initialDomain={targetDomain} />}
        {page === "dns" && <DnsTool initialDomain={targetDomain} />}
        {page === "email" && <EmailTool initialDomain={targetDomain} />}
        {page === "tls" && <TlsTool initialDomain={targetDomain} />}
        {page === "expiry" && <ExpiryView stats={stats} onOpenDomain={openDomainLookup} />}
        {page === "intelligence" && (
          <SecurityIntelligenceView stats={stats} onOpenDomain={openDomainLookup} />
        )}
        {page === "auth" && (
          <AuthModalView
            user={user}
            onAuthSuccess={(u) => { setUser(u); setPage("home"); }}
            onLogout={() => { setToken(""); setUser(null); setPage("home"); }}
          />
        )}
      </main>

      <footer className="site-footer">
        <div className="footer-grid">
          <div className="footer-col">
            <h4>NexTLD</h4>
            <p className="meta-text">
              Global Domain Intelligence, Expiry Monitoring &amp; Cybersecurity Assessment Platform.
            </p>
          </div>
          <div className="footer-col">
            <h4>Lookup Tools</h4>
            <ul>
              <li><a onClick={() => setPage("lookup")}>Domain Intelligence</a></li>
              <li><a onClick={() => setPage("rdap")}>WHOIS / RDAP Lookup</a></li>
              <li><a onClick={() => setPage("dns")}>DNS &amp; Propagation</a></li>
              <li><a onClick={() => setPage("email")}>Email Security Checker</a></li>
              <li><a onClick={() => setPage("tls")}>TLS Certificate Checker</a></li>
            </ul>
          </div>
          <div className="footer-col">
            <h4>Monitoring</h4>
            <ul>
              <li><a onClick={() => setPage("expiry")}>Domain Expiry Tracker</a></li>
              <li><a onClick={() => setPage("intelligence")}>Security Intelligence</a></li>
              <li><a onClick={() => setPage("auth")}>Account &amp; Watchlist</a></li>
            </ul>
          </div>
          <div className="footer-col">
            <h4>Transparency</h4>
            <p className="meta-text">
              All findings distinguish confirmed vulnerabilities from misconfigurations and inconclusive checks.
            </p>
          </div>
        </div>
        <div className="footer-bottom">
          <span>&copy; {new Date().getFullYear()} NexTLD &mdash; Discover. Analyze. Monitor.</span>
          <span>MERN Stack + Python Security Engine</span>
        </div>
      </footer>
    </div>
  );
}
