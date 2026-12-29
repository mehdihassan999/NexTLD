import React, { useEffect, useState } from 'react';
import { apiFetch } from '../api';
import { formatUtc } from '../components/Badges';

export default function SourcesPage() {
  const [sources, setSources] = useState([]);

  useEffect(() => {
    apiFetch('/sources')
      .then((res) => setSources(res.sources || []))
      .catch(() => setSources([]));
  }, []);

  return (
    <>
      <div className="alert alert-info">
        <strong>Coverage Transparency:</strong> NexTLD discovers domains from publicly accessible
        sources (such as Certificate Transparency logs and public datasets). It does not claim to
        discover every registered domain worldwide; each domain retains explicit source attribution.
      </div>

      <section className="card">
        <div className="card-header">
          <h2>Configured Discovery Sources</h2>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Source Name</th>
                <th>Type</th>
                <th>Domains Attributed</th>
                <th>Status</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {sources.length === 0 ? (
                <tr>
                  <td colSpan={5} className="empty-cell">
                    No discovery sources recorded yet.
                  </td>
                </tr>
              ) : (
                sources.map((src) => (
                  <tr key={src.id}>
                    <td>{src.name}</td>
                    <td>
                      <code>{src.source_type}</code>
                    </td>
                    <td>{src.domain_count.toLocaleString()}</td>
                    <td>
                      {src.is_active ? (
                        <span className="badge badge-success">Active</span>
                      ) : (
                        <span className="badge badge-muted">Inactive</span>
                      )}
                    </td>
                    <td>{formatUtc(src.created_at)}</td>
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
