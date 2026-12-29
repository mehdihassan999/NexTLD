import React, { useEffect, useState } from 'react';
import { apiFetch } from '../api';

const DEFAULTS = {
  scan_interval_seconds: '3600',
  recheck_interval_hours: '24',
  rdap_rate_limit_delay: '1.5',
  batch_check_limit: '50',
  discovery_tlds: 'com,org,net,info,biz,io,dev,app,pk',
};

export default function SettingsPage() {
  const [form, setForm] = useState(DEFAULTS);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    apiFetch('/settings')
      .then((res) => {
        if (res.settings) setForm(res.settings);
      })
      .catch(() => {});
  }, []);

  function updateField(key, value) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setMessage('');
    setError('');
    try {
      const res = await apiFetch('/settings', {
        method: 'POST',
        body: JSON.stringify(form),
      });
      if (res.settings) setForm(res.settings);
      setMessage(res.message || 'Settings saved to MongoDB.');
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <>
      {error && <div className="alert alert-warning">{error}</div>}
      {message && <div className="alert alert-success">{message}</div>}

      <section className="card">
        <div className="card-header">
          <h2>Scanner &amp; Monitoring Settings</h2>
        </div>
        <form className="settings-form" onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="scan_interval_seconds">Scan Interval (seconds)</label>
            <input
              id="scan_interval_seconds"
              type="number"
              min="60"
              value={form.scan_interval_seconds}
              onChange={(e) => updateField('scan_interval_seconds', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label htmlFor="recheck_interval_hours">Domain Recheck Interval (hours)</label>
            <input
              id="recheck_interval_hours"
              type="number"
              min="1"
              value={form.recheck_interval_hours}
              onChange={(e) => updateField('recheck_interval_hours', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label htmlFor="rdap_rate_limit_delay">RDAP Rate-Limit Delay (seconds)</label>
            <input
              id="rdap_rate_limit_delay"
              type="text"
              value={form.rdap_rate_limit_delay}
              onChange={(e) => updateField('rdap_rate_limit_delay', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label htmlFor="batch_check_limit">Batch Check Limit</label>
            <input
              id="batch_check_limit"
              type="number"
              min="1"
              max="1000"
              value={form.batch_check_limit}
              onChange={(e) => updateField('batch_check_limit', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label htmlFor="discovery_tlds">Default Discovery TLDs (comma-separated)</label>
            <input
              id="discovery_tlds"
              type="text"
              value={form.discovery_tlds}
              onChange={(e) => updateField('discovery_tlds', e.target.value)}
            />
          </div>
          <button type="submit" className="btn btn-primary">
            Save Settings
          </button>
        </form>
      </section>
    </>
  );
}
