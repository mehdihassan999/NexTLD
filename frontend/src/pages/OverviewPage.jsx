import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { apiFetch } from '../api';
import { ExpiryBadge, formatUtc } from '../components/Badges';

const EMPTY_STATS = {
  total_domains: 0,
  analyzed: 0,
  expiring_30d: 0,
  expiring_7d: 0,
  expired: 0,
  supported_tlds: 0,
  rdap_success: 0,
  rdap_failed: 0,
};

export default function OverviewPage() {
  const [data, setData] = useState({ stats: EMPTY_STATS, expiringSoon: [], recentScans: [] });
  const [error, setError] = useState('');
  const [lookupDomain, setLookupDomain] = useState('');
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupResult, setLookupResult] = useState(null);
  const [lookupError, setLookupError] = useState('');

  useEffect(() => {
    apiFetch('/overview')
      .then(setData)
      .catch((err) => setError(err.message));
  }, []);

  async function handleLiveLookup(e) {
    e.preventDefault();
    const target = lookupDomain.trim();
    if (!target) return;
    setLookupLoading(true);
    setLookupError('');
    setLookupResult(null);
    try {
      const res = await apiFetch('/lookup', {
        method: 'POST',
        body: JSON.stringify({ domain: target }),
      });
      setLookupResult(res);
    } catch (err) {
      setLookupError(err.message);
    } finally {
      setLookupLoading(false);
    }
  }

  const { stats, expiringSoon, recentScans } = data;

  return (
    <>
      {error && <div className="alert alert-warning">{error}</div>}

      <section className="card">
        <div className="card-header">
          <h2>Live RDAP Domain Lookup</h2>
          <span className="meta-line">Instant IANA Bootstrap + RDAP Check</span>
        </div>
        <form className="filter-bar" onSubmit={handleLiveLookup} style={{ marginBottom: 0 }}>
          <input
            type="text"
            placeholder="Enter domain (e.g. example.com)..."
            value={lookupDomain}
            onChange={(e) => setLookupDomain(e.target.value)}
            style={{ minWidth: '260px' }}
          />
          <button type="submit" className="btn btn-primary" disabled={lookupLoading}>
            {lookupLoading ? 'Checking RDAP...' : 'Check Domain'}
          </button>
        </form>
        {lookupError && (
          <div className="alert alert-warning" style={{ marginTop: '0.85rem' }}>
            {lookupError}
          </div>
        )}
        {lookupResult && lookupResult.success === false && (
          <div className="alert alert-warning" style={{ marginTop: '0.85rem' }}>
            <strong>{lookupResult.domain}:</strong> {lookupResult.error || 'RDAP lookup failed.'}
          </div>
        )}
        {lookupResult && lookupResult.success !== false && (
          <div className="detail-grid" style={{ marginTop: '1rem' }}>
            <div><strong>Domain:</strong> {lookupResult.domain}</div>
            <div><strong>Registrar:</strong> {lookupResult.registrar || '—'}</div>
            <div><strong>Expiration (UTC):</strong> {formatUtc(lookupResult.expiration_date)}</div>
            <div><strong>Days Remaining:</strong> {lookupResult.days_remaining ?? '—'}</div>
            <div><strong>Status:</strong> <ExpiryBadge status={lookupResult.expiry_status} /></div>
            <div><strong>RDAP Server:</strong> <code>{lookupResult.rdap_server || '—'}</code></div>
          </div>
        )}
      </section>
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Total Discovered Domains</div>
          <div className="kpi-value">{stats.total_domains.toLocaleString()}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Successfully Analyzed</div>
          <div className="kpi-value text-success">{stats.analyzed.toLocaleString()}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Expiring Within 30 Days</div>
          <div className="kpi-value text-info">{stats.expiring_30d.toLocaleString()}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Expiring Within 7 Days</div>
          <div className="kpi-value text-warning">{stats.expiring_7d.toLocaleString()}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Expired Domains</div>
          <div className="kpi-value text-danger">{stats.expired.toLocaleString()}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">RDAP-Supported TLDs</div>
          <div className="kpi-value">{stats.supported_tlds.toLocaleString()}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">RDAP Lookups (Success)</div>
          <div className="kpi-value text-success">{stats.rdap_success.toLocaleString()}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">RDAP Lookups (Failed)</div>
          <div className="kpi-value text-danger">{stats.rdap_failed.toLocaleString()}</div>
        </div>
      </div>

      <div className="grid-2">
        <section className="card">
          <div className="card-header">
            <h2>Priority Expiring &amp; Expired Domains</h2>
            <Link to="/expiring/30d" className="btn btn-sm">
              View All
            </Link>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Registrar</th>
                  <th>Expiration (UTC)</th>
                  <th>Days</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {expiringSoon.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="empty-cell">
                      No expiring domains recorded yet.
                    </td>
                  </tr>
                ) : (
                  expiringSoon.map((row) => (
                    <tr key={row.id}>
                      <td>
                        <Link to={`/domains/${row.id}`}>{row.domain_name}</Link>
                      </td>
                      <td>{row.registrar || '—'}</td>
                      <td>{formatUtc(row.expiration_date)}</td>
                      <td>{row.days_remaining ?? '—'}</td>
                      <td>
                        <ExpiryBadge status={row.expiry_status} />
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        <section className="card">
          <div className="card-header">
            <h2>Recent Scan Activity</h2>
            <Link to="/scans" className="btn btn-sm">
              Full History
            </Link>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Discovered</th>
                  <th>Checked</th>
                  <th>Status</th>
                  <th>Started</th>
                </tr>
              </thead>
              <tbody>
                {recentScans.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="empty-cell">
                      No scans recorded yet.
                    </td>
                  </tr>
                ) : (
                  recentScans.map((scan) => (
                    <tr key={scan.id}>
                      <td>{scan.scan_type}</td>
                      <td>{scan.domains_discovered}</td>
                      <td>{scan.domains_checked}</td>
                      <td>
                        <span
                          className={`badge ${
                            scan.status === 'completed' ? 'badge-success' : 'badge-warning'
                          }`}
                        >
                          {scan.status}
                        </span>
                      </td>
                      <td>{formatUtc(scan.started_at)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </>
  );
}
