import React, { useEffect, useState } from 'react';
import { apiFetch } from '../api';
import { formatUtc } from '../components/Badges';

export default function ScansPage() {
  const [data, setData] = useState({ scans: [], errors: [] });

  useEffect(() => {
    apiFetch('/scans')
      .then(setData)
      .catch(() => setData({ scans: [], errors: [] }));
  }, []);

  return (
    <>
      <section className="card">
        <div className="card-header">
          <h2>Scan History</h2>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Type</th>
                <th>Discovered</th>
                <th>Checked</th>
                <th>Succeeded</th>
                <th>Failed</th>
                <th>Status</th>
                <th>Started</th>
                <th>Completed</th>
              </tr>
            </thead>
            <tbody>
              {data.scans.length === 0 ? (
                <tr>
                  <td colSpan={8} className="empty-cell">
                    No scan runs recorded yet.
                  </td>
                </tr>
              ) : (
                data.scans.map((s) => (
                  <tr key={s.id}>
                    <td>{s.scan_type}</td>
                    <td>{s.domains_discovered}</td>
                    <td>{s.domains_checked}</td>
                    <td className="text-success">{s.domains_succeeded}</td>
                    <td className="text-danger">{s.domains_failed}</td>
                    <td>
                      <span
                        className={`badge ${
                          s.status === 'completed' ? 'badge-success' : 'badge-danger'
                        }`}
                      >
                        {s.status}
                      </span>
                    </td>
                    <td>{formatUtc(s.started_at)}</td>
                    <td>{formatUtc(s.completed_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="card">
        <div className="card-header">
          <h2>Recent Error Logs</h2>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Module</th>
                <th>Domain</th>
                <th>Type</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody>
              {data.errors.length === 0 ? (
                <tr>
                  <td colSpan={5} className="empty-cell">
                    No errors logged.
                  </td>
                </tr>
              ) : (
                data.errors.map((err) => (
                  <tr key={err.id}>
                    <td>{formatUtc(err.created_at)}</td>
                    <td>
                      <code>{err.module}</code>
                    </td>
                    <td>{err.domain_name || '—'}</td>
                    <td>
                      <span className="badge badge-danger">{err.error_type || 'error'}</span>
                    </td>
                    <td>{err.message}</td>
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
