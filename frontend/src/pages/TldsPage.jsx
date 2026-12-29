import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { apiFetch } from '../api';

export default function TldsPage() {
  const [tlds, setTlds] = useState([]);

  useEffect(() => {
    apiFetch('/tlds')
      .then((res) => setTlds(res.tlds || []))
      .catch(() => setTlds([]));
  }, []);

  return (
    <section className="card">
      <div className="card-header">
        <h2>TLD Coverage &amp; Statistics</h2>
        <span className="meta-line">{tlds.length} TLD(s) shown</span>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>TLD</th>
              <th>RDAP Supported</th>
              <th>RDAP Server</th>
              <th>Domains</th>
              <th>Expiring (30d)</th>
              <th>Expired</th>
            </tr>
          </thead>
          <tbody>
            {tlds.length === 0 ? (
              <tr>
                <td colSpan={6} className="empty-cell">
                  No TLDs synced yet. Run a scan to populate IANA RDAP TLDs.
                </td>
              </tr>
            ) : (
              tlds.map((row) => (
                <tr key={row.tld_name}>
                  <td>
                    <Link to={`/domains?tld=${encodeURIComponent(row.tld_name)}`}>
                      .{row.tld_name}
                    </Link>
                  </td>
                  <td>
                    {row.rdap_supported ? (
                      <span className="badge badge-success">Yes</span>
                    ) : (
                      <span className="badge badge-muted">No</span>
                    )}
                  </td>
                  <td>
                    <code>{row.rdap_server || '—'}</code>
                  </td>
                  <td>{row.domain_count}</td>
                  <td>{row.expiring_count}</td>
                  <td>{row.expired_count}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
