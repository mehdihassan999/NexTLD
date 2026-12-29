import React from 'react';

const EXPIRY_MAP = {
  expired: ['Expired', 'badge-danger'],
  expiring_24h: ['< 24 Hours', 'badge-danger'],
  expiring_7d: ['< 7 Days', 'badge-warning'],
  expiring_30d: ['< 30 Days', 'badge-info'],
  active: ['Active', 'badge-success'],
  unknown: ['Unverified', 'badge-muted'],
};

export function ExpiryBadge({ status }) {
  const [label, cls] = EXPIRY_MAP[status] || [status || 'Unknown', 'badge-muted'];
  return <span className={`badge ${cls}`}>{label}</span>;
}

export function RdapBadge({ status }) {
  if (status === 'success') return <span className="badge badge-success">Success</span>;
  if (status === 'pending') return <span className="badge badge-muted">Pending</span>;
  return <span className="badge badge-danger">{status || 'Failed'}</span>;
}

export function formatUtc(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toISOString().replace('T', ' ').slice(0, 19);
}
