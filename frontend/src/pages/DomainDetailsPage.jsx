import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { apiFetch } from '../api';
import { ExpiryBadge, RdapBadge, formatUtc } from '../components/Badges';

export default function DomainDetailsPage() {
  const { id } = useParams();
  const [payload, setPayload] = useState(null);
  const [notFound, setNotFound] = useState(false);
  const [showRaw, setShowRaw] = useState(false);

  useEffect(() => {
    setNotFound(false);
    apiFetch(`/domains/${encodeURIComponent(id)}`)
      .then(setPayload)
      .catch(() => setNotFound(true));
  }, [id]);

  if (notFound) {
    return (
      <section className="card">
        <p>
          Domain not found. <Link to="/domains">Return to All Domains</Link>.
        </p>
      </section>
    );
  }

  if (!payload) {
    return (
      <section className="card">
        <p className="meta-line">Loading domain intelligence...</p>
      </section>
    );
  }

  const { domain, history, latestRdap } = payload;

  return (
    <>
      <section className="card">
        <div className="card-header">
          <h2>{domain.domain_name}</h2>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <ExpiryBadge status={domain.expiry_status} />
            <RdapBadge status={domain.rdap_status} />
          </div>
        </div>
        <div className="detail-grid">
          <div>
            <strong>TLD:</strong> .{domain.tld_name || '—'}
          </div>
          <div>
            <strong>Registrar:</strong> {domain.registrar || '—'}
          </div>
          <div>
            <strong>Registration Date:</strong> {formatUtc(domain.registration_date)}
          </div>
          <div>
            <strong>Expiration Date:</strong> {formatUtc(domain.expiration_date)}
          </div>
          <div>
            <strong>Last Updated:</strong> {formatUtc(domain.last_updated_date)}
          </div>
          <div>
            <strong>Days Remaining:</strong> {domain.days_remaining ?? '—'}
          </div>
          <div>
            <strong>Last Checked:</strong> {domain.last_checked_at ? formatUtc(domain.last_checked_at) : 'Never'}
          </div>
          <div>
            <strong>Next Scheduled Check:</strong> {formatUtc(domain.next_check_at)}
          </div>
        </div>
      </section>

      <div className="grid-2">
        <section className="card">
          <h3>Nameservers</h3>
          {(domain.nameservers || []).length === 0 ? (
            <p className="meta-line">No nameservers recorded.</p>
          ) : (
            <ul className="pill-list">
              {domain.nameservers.map((ns) => (
                <li key={ns}>
                  <code>{ns}</code>
                </li>
              ))}
            </ul>
          )}

          <h3 style={{ marginTop: '1.25rem' }}>EPP / RDAP Statuses</h3>
          {(domain.statuses || []).length === 0 ? (
            <p className="meta-line">No status flags recorded.</p>
          ) : (
            <ul className="pill-list">
              {domain.statuses.map((st) => (
                <li key={st}>
                  <span className="badge badge-muted">{st}</span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="card">
          <h3>Discovery Sources</h3>
          {(domain.sources || []).length === 0 ? (
            <p className="meta-line">No source attribution recorded.</p>
          ) : (
            <ul className="pill-list">
              {domain.sources.map((src) => (
                <li key={src}>
                  <span className="badge badge-info">{src}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="card">
        <div className="card-header">
          <h3>Historical Changes</h3>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Field</th>
                <th>Old Value</th>
                <th>New Value</th>
                <th>Changed At</th>
              </tr>
            </thead>
            <tbody>
              {history.length === 0 ? (
                <tr>
                  <td colSpan={4} className="empty-cell">
                    No historical changes recorded yet.
                  </td>
                </tr>
              ) : (
                history.map((h) => (
                  <tr key={h.id}>
                    <td>
                      <code>{h.field_name}</code>
                    </td>
                    <td>{h.old_value || '—'}</td>
                    <td>{h.new_value || '—'}</td>
                    <td>{formatUtc(h.changed_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {latestRdap && (
        <section className="card">
          <div className="card-header">
            <h3>Latest RDAP Record ({formatUtc(latestRdap.checked_at)})</h3>
            <button type="button" className="btn btn-sm" onClick={() => setShowRaw((v) => !v)}>
              {showRaw ? 'Hide Raw JSON' : 'Show Raw JSON'}
            </button>
          </div>
          <p className="meta-line">
            Server: <code>{latestRdap.rdap_server || '—'}</code> | HTTP Status:{' '}
            {latestRdap.http_status ?? '—'}
            {!latestRdap.lookup_success && (
              <>
                {' '}
                | Error: <span className="text-danger">{latestRdap.error_message || 'Unknown'}</span>
              </>
            )}
          </p>
          {showRaw && (
            <pre className="json-box">
              {latestRdap.raw_json
                ? JSON.stringify(latestRdap.raw_json, null, 2)
                : 'No raw JSON stored.'}
            </pre>
          )}
        </section>
      )}
    </>
  );
}
