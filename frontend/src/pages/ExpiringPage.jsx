import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { apiFetch } from '../api';
import { ExpiryBadge, formatUtc } from '../components/Badges';

const DEFAULT_TLDS = ['app', 'biz', 'com', 'dev', 'info', 'io', 'net', 'org', 'pk'];

const WINDOWS = {
  '30d': 'Expiring Within 30 Days (1 Month)',
  '7d': 'Expiring Within 7 Days',
  '24h': 'Expiring Within 24 Hours',
  expired: 'Already Expired Domains',
};

export default function ExpiringPage() {
  const { window: winParam } = useParams();
  const win = WINDOWS[winParam] ? winParam : '30d';
  const [tldFilter, setTldFilter] = useState('');
  const [qFilter, setQFilter] = useState('');
  const [domains, setDomains] = useState([]);
  const [tldOptions, setTldOptions] = useState(DEFAULT_TLDS);
  const [apiError, setApiError] = useState('');

  useEffect(() => {
    const params = new URLSearchParams({ window: win });
    if (tldFilter) params.set('tld', tldFilter);
    if (qFilter.trim()) params.set('q', qFilter.trim());

    setApiError('');
    apiFetch(`/expiring?${params.toString()}`)
      .then((res) => {
        setDomains(res.domains || []);
        if (res.tldOptions && res.tldOptions.length > 0) setTldOptions(res.tldOptions);
      })
      .catch((err) => {
        setApiError(err.message);
        setDomains([]);
      });
  }, [win, tldFilter, qFilter]);

  return (
    <>
      <div className="tab-bar">
        <Link className={`tab ${win === '30d' ? 'active' : ''}`} to="/expiring/30d">
          Within 30 Days
        </Link>
        <Link className={`tab ${win === '7d' ? 'active' : ''}`} to="/expiring/7d">
          Within 7 Days
        </Link>
        <Link className={`tab ${win === '24h' ? 'active' : ''}`} to="/expiring/24h">
          Within 24 Hours
        </Link>
        <Link className={`tab ${win === 'expired' ? 'active' : ''}`} to="/expiring/expired">
          Expired
        </Link>
      </div>

      <section className="card">
        <div className="card-header">
          <h2>{WINDOWS[win]}</h2>
          <span className="meta-line">{domains.length} verified domain(s)</span>
        </div>
        {apiError && <div className="alert alert-warning" style={{ marginBottom: '1rem' }}>{apiError}</div>}

        <div className="filter-bar">
          <input
            type="search"
            placeholder="Filter by domain or registrar..."
            value={qFilter}
            onChange={(e) => setQFilter(e.target.value)}
          />
          <select
            value={tldFilter}
            onChange={(e) => setTldFilter(e.target.value)}
            aria-label="Filter by TLD"
          >
            <option value="">All TLDs</option>
            {tldOptions.map((tld) => (
              <option key={tld} value={tld}>
                .{tld}
              </option>
            ))}
          </select>
          {(tldFilter || qFilter) && (
            <button
              type="button"
              className="btn"
              onClick={() => {
                setTldFilter('');
                setQFilter('');
              }}
            >
              Reset
            </button>
          )}
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Domain</th>
                <th>TLD</th>
                <th>Registrar</th>
                <th>Expiration Date (UTC)</th>
                <th>Days Remaining</th>
                <th>Status</th>
                <th>Last Checked</th>
              </tr>
            </thead>
            <tbody>
              {domains.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-cell">
                    No domains match this expiration window.
                  </td>
                </tr>
              ) : (
                domains.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <Link to={`/domains/${row.id}`}>{row.domain_name}</Link>
                    </td>
                    <td>.{row.tld_name || '—'}</td>
                    <td>{row.registrar || '—'}</td>
                    <td>{formatUtc(row.expiration_date)}</td>
                    <td>{row.days_remaining ?? '—'}</td>
                    <td>
                      <ExpiryBadge status={row.expiry_status} />
                    </td>
                    <td>{formatUtc(row.last_checked_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
