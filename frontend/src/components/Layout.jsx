import React, { useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: '◈' },
  { to: '/domains', label: 'All Domains', icon: '🌐' },
  { to: '/expiring/30d', label: 'Expiring (30d)', icon: '⏱' },
  { to: '/expiring/7d', label: 'Expiring (7d)', icon: '⚠' },
  { to: '/expiring/24h', label: 'Expiring (24h)', icon: '⚡' },
  { to: '/expiring/expired', label: 'Expired Domains', icon: '✕' },
  { to: '/tlds', label: 'TLD Statistics', icon: '📊' },
  { to: '/sources', label: 'Discovery Sources', icon: '🔍' },
  { to: '/scans', label: 'Scan History', icon: '📄' },
  { to: '/settings', label: 'System Settings', icon: '⚙' },
];

export default function Layout({ title, dbConnected, children }) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const navigate = useNavigate();

  function handleSearch(e) {
    e.preventDefault();
    const q = searchTerm.trim();
    navigate(q ? `/domains?q=${encodeURIComponent(q)}` : '/domains');
    setSidebarOpen(false);
  }

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-logo">NT</div>
          <div>
            <div className="brand-name">NexTLD</div>
            <div className="brand-tag">Discover. Analyze. Monitor.</div>
          </div>
        </div>
        <nav className="nav-menu">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
            >
              <span className="nav-icon">{item.icon}</span>
              <span>{item.label}</span>
            </NavLink>
          ))}
        </nav>
      </aside>

      <div className="main-wrapper">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="icon-btn"
              onClick={() => setSidebarOpen((v) => !v)}
              aria-label="Toggle Menu"
            >
              ☰
            </button>
            <h1 className="page-heading">{title}</h1>
          </div>
          <form className="topbar-search" onSubmit={handleSearch}>
            <input
              type="search"
              placeholder="Search domain (e.g. example.com)..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
            <button type="submit" className="btn btn-primary btn-sm">
              Search
            </button>
          </form>
        </header>

        <main className="content">
          {dbConnected === false && (
            <div className="alert alert-warning">
              <strong>MongoDB Not Connected:</strong> Unable to reach MongoDB. Check{' '}
              <code>.env</code> (<code>MONGO_URI</code>) and ensure MongoDB is running, then run{' '}
              <code>.\venv\Scripts\python.exe scripts\run_scanner.py --init-db</code>.
            </div>
          )}
          {children}
        </main>
      </div>
    </div>
  );
}
