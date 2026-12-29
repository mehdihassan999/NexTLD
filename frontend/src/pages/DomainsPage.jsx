import React, { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { apiFetch } from '../api';
import { ExpiryBadge, RdapBadge, formatUtc } from '../components/Badges';

const STATUS_OPTIONS = ['expiring_24h', 'expiring_7d', 'expiring_30d', 'expired', 'active', 'unknown'];
const DEFAULT_TLDS = ['app', 'biz', 'com', 'dev', 'info', 'io', 'net', 'org', 'pk'];

const EXPIRY_PRESETS = [
  { value: '', label: 'Any Expiration' },
  { value: '1', label: 'Expiring in 24 Hours (1d)' },
  { value: '2', label: 'Expiring in 2 Days' },
  { value: '7', label: 'Expiring in 7 Days' },
  { value: '30', label: 'Expiring in 1 Month (30d)' },
  { value: '60', label: 'Expiring in 2 Months (60d)' },
  { value: '90', label: 'Expiring in 3 Months (90d)' },
  { value: 'expired', label: 'Already Expired' },
  { value: 'custom', label: 'Custom Days...' },
];

export default function DomainsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const qParam = searchParams.get('q') || '';
  const tldParam = searchParams.get('tld') || '';
  const statusParam = searchParams.get('status') || '';
  const daysParam = searchParams.get('days') || '';
  const pageParam = Math.max(1, parseInt(searchParams.get('p') || '1', 10) || 1);

  const isPreset = EXPIRY_PRESETS.some((p) => p.value === daysParam && p.value !== 'custom');
  const [qInput, setQInput] = useState(qParam);
  const [customDays, setCustomDays] = useState(!isPreset && daysParam ? daysParam : '');
  const [showCustom, setShowCustom] = useState(!isPreset && Boolean(daysParam));
  const [data, setData] = useState({
    domains: [],
    totalCount: 0,
    totalPages: 1,
    tldOptions: DEFAULT_TLDS,
  });
  const [apiError, setApiError] = useState('');

  useEffect(() => {
    setQInput(qParam);
  }, [qParam]);

  useEffect(() => {
    const params = new URLSearchParams();
    if (qParam) params.set('q', qParam);
    if (tldParam) params.set('tld', tldParam);
    if (statusParam) params.set('status', statusParam);
    if (daysParam) params.set('days', daysParam);
    params.set('page', String(pageParam));
    setApiError('');
    apiFetch(`/domains?${params.toString()}`)
      .then((res) =>
        setData({
          ...res,
          tldOptions:
            res.tldOptions && res.tldOptions.length > 0 ? res.tldOptions : DEFAULT_TLDS,
        })
      )
      .catch((err) => {
        setApiError(err.message);
        setData((prev) => ({
          ...prev,
          domains: [],
          totalCount: 0,
          tldOptions: prev.tldOptions.length > 0 ? prev.tldOptions : DEFAULT_TLDS,
        }));
      });
  }, [qParam, tldParam, statusParam, daysParam, pageParam]);

  function updateQuery(overrides) {
    const next = {};
    const merged = {
      q: qParam,
      tld: tldParam,
      status: statusParam,
      days: daysParam,
      ...overrides,
    };
    if (merged.q) next.q = merged.q;
    if (merged.tld) next.tld = merged.tld;
    if (merged.status) next.status = merged.status;
    if (merged.days) next.days = merged.days;
    if (overrides.p) next.p = String(overrides.p);
    setSearchParams(next);
  }

  function handleSearchSubmit(e) {
    e.preventDefault();
    updateQuery({ q: qInput.trim(), p: 1 });
  }

  function handlePresetChange(val) {
    if (val === 'custom') {
      setShowCustom(true);
      const fallback = customDays || '14';
      setCustomDays(fallback);
      updateQuery({ days: fallback, p: 1 });
    } else {
      setShowCustom(false);
      setCustomDays('');
      updateQuery({ days: val, p: 1 });
    }
  }

  function handleCustomDaysChange(val) {
    setCustomDays(val);
    const num = parseInt(val, 10);
    if (Number.isFinite(num) && num >= 1) {
      updateQuery({ days: String(num), p: 1 });
    }
  }

  function resetFilter() {
    setQInput('');
    setCustomDays('');
    setShowCustom(false);
    setSearchParams({});
  }

  const selectValue = showCustom ? 'custom' : isPreset ? daysParam : 'custom';

  return (
    <section className="card">
      {apiError && <div className="alert alert-warning" style={{ marginBottom: '1rem' }}>{apiError}</div>}
      <form className="filter-bar" onSubmit={handleSearchSubmit}>
        <input
          type="search"
          placeholder="Search domain or registrar..."
          value={qInput}
          onChange={(e) => setQInput(e.target.value)}
        />
        <select
          value={tldParam}
          onChange={(e) => updateQuery({ tld: e.target.value, p: 1 })}
          aria-label="Filter by TLD"
        >
          <option value="">All TLDs</option>
          {data.tldOptions.map((tld) => (
            <option key={tld} value={tld}>
              .{tld}
            </option>
          ))}
        </select>
        <select
          value={selectValue}
          onChange={(e) => handlePresetChange(e.target.value)}
          aria-label="Filter by Expiration Window"
        >
          {EXPIRY_PRESETS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
        {showCustom && (
          <input
            type="number"
            min="1"
            max="3650"
            style={{ width: '110px' }}
            placeholder="Days..."
            value={customDays}
            onChange={(e) => handleCustomDaysChange(e.target.value)}
            aria-label="Custom days until expiration"
          />
        )}
        <select
          value={statusParam}
          onChange={(e) => updateQuery({ status: e.target.value, p: 1 })}
          aria-label="Filter by Status"
        >
          <option value="">All Expiry Statuses</option>
          {STATUS_OPTIONS.map((st) => (
            <option key={st} value={st}>
              {st}
            </option>
          ))}
        </select>
        <button type="submit" className="btn btn-primary">
          Search
        </button>
        <button type="button" className="btn" onClick={resetFilter}>
          Reset
        </button>
      </form>

      <p className="meta-line">
        Showing {data.domains.length} of {data.totalCount.toLocaleString()} matching domain(s)
        {tldParam ? ` for .${tldParam}` : ''}
        {daysParam === 'expired'
          ? ' (already expired)'
          : daysParam
          ? ` expiring within ${daysParam} day(s)`
          : ''}
        .
      </p>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Domain</th>
              <th>TLD</th>
              <th>Registrar</th>
              <th>Expiration (UTC)</th>
              <th>Days Left</th>
              <th>Expiry Status</th>
              <th>RDAP</th>
              <th>Last Checked</th>
            </tr>
          </thead>
          <tbody>
            {data.domains.length === 0 ? (
              <tr>
                <td colSpan={8} className="empty-cell">
                  No matching domains found.
                </td>
              </tr>
            ) : (
              data.domains.map((row) => (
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
                  <td>
                    <RdapBadge status={row.rdap_status} />
                  </td>
                  <td>{row.last_checked_at ? formatUtc(row.last_checked_at) : 'Never'}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {data.totalPages > 1 && (
        <div className="pagination">
          {Array.from({ length: Math.min(data.totalPages, 15) }, (_, i) => i + 1).map((p) => (
            <button
              key={p}
              type="button"
              className={`page-link ${p === pageParam ? 'active' : ''}`}
              onClick={() => updateQuery({ p })}
            >
              {p}
            </button>
          ))}
        </div>
      )}
    </section>
  );
}
