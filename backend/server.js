import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { execFile } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';
import { ObjectId } from 'mongodb';
import { getDb } from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const DEFAULT_TLDS = ['com', 'org', 'net', 'info', 'biz', 'io', 'dev', 'app', 'pk'];

const app = express();
const PORT = Number(process.env.API_PORT || 5000);

app.use(helmet());
app.use(cors());
app.use(express.json());

function serializeDoc(doc) {
  if (!doc) return null;
  const { _id, ...rest } = doc;
  return { id: _id ? String(_id) : undefined, ...rest };
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

app.get('/api/health', async (_req, res) => {
  const db = await getDb();
  res.json({
    status: 'ok',
    dbConnected: Boolean(db),
    timestamp: new Date().toISOString(),
  });
});

app.get('/api/overview', async (_req, res) => {
  const db = await getDb();
  if (!db) {
    return res.status(503).json({ error: 'MongoDB not connected' });
  }

  const [
    totalDomains,
    analyzed,
    expiring30d,
    expiring7d,
    expiring24h,
    expired,
    supportedTlds,
    rdapSuccess,
    rdapFailed,
    expiringSoon,
    recentScans,
  ] = await Promise.all([
    db.collection('domains').countDocuments(),
    db.collection('domains').countDocuments({ rdap_status: 'success' }),
    db.collection('domains').countDocuments({
      expiry_status: { $in: ['expiring_24h', 'expiring_7d', 'expiring_30d'] },
    }),
    db.collection('domains').countDocuments({
      expiry_status: { $in: ['expiring_24h', 'expiring_7d'] },
    }),
    db.collection('domains').countDocuments({ expiry_status: 'expiring_24h' }),
    db.collection('domains').countDocuments({ expiry_status: 'expired' }),
    db.collection('tlds').countDocuments({ rdap_supported: true }),
    db.collection('rdap_records').countDocuments({ lookup_success: true }),
    db.collection('rdap_records').countDocuments({ lookup_success: false }),
    db
      .collection('domains')
      .find({
        expiry_status: { $in: ['expiring_24h', 'expiring_7d', 'expiring_30d', 'expired'] },
        expiration_date: { $ne: null },
      })
      .sort({ expiration_date: 1 })
      .limit(10)
      .toArray(),
    db.collection('scan_history').find().sort({ started_at: -1 }).limit(5).toArray(),
  ]);

  res.json({
    stats: {
      total_domains: totalDomains,
      analyzed,
      expiring_30d: expiring30d,
      expiring_7d: expiring7d,
      expiring_24h: expiring24h,
      expired,
      supported_tlds: supportedTlds,
      rdap_success: rdapSuccess,
      rdap_failed: rdapFailed,
    },
    expiringSoon: expiringSoon.map(serializeDoc),
    recentScans: recentScans.map(serializeDoc),
  });
});

app.get('/api/domains', async (req, res) => {
  const db = await getDb();
  if (!db) {
    return res.status(503).json({ error: 'MongoDB not connected' });
  }

  const q = String(req.query.q || '').trim();
  const tld = String(req.query.tld || '').trim().toLowerCase().replace(/^\./, '');
  const status = String(req.query.status || '').trim();
  const daysRaw = String(req.query.days || '').trim().toLowerCase();
  const page = Math.max(1, parseInt(String(req.query.page || '1'), 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(String(req.query.limit || '25'), 10) || 25));
  const skip = (page - 1) * limit;

  const filter = {};
  if (q) {
    const regex = new RegExp(escapeRegex(q), 'i');
    filter.$or = [{ domain_name: regex }, { registrar: regex }];
  }
  if (tld) {
    filter.tld_name = tld;
  }
  if (status) {
    filter.expiry_status = status;
  }

  let sortOrder = { updated_at: -1 };
  if (daysRaw === 'expired') {
    const now = new Date();
    filter.expiration_date = { $ne: null, $lt: now };
    sortOrder = { expiration_date: 1 };
  } else if (daysRaw !== '') {
    const daysNum = parseInt(daysRaw, 10);
    if (Number.isFinite(daysNum) && daysNum >= 1) {
      const now = new Date();
      const cutoff = new Date(now.getTime() + daysNum * 86400 * 1000);
      filter.expiration_date = { $gte: now, $lte: cutoff };
      sortOrder = { expiration_date: 1 };
    }
  }

  const [totalCount, items, tldDocs] = await Promise.all([
    db.collection('domains').countDocuments(filter),
    db
      .collection('domains')
      .find(filter)
      .sort(sortOrder)
      .skip(skip)
      .limit(limit)
      .toArray(),
    db.collection('tlds').find({}, { projection: { tld_name: 1 } }).sort({ tld_name: 1 }).toArray(),
  ]);

  const mergedTlds = Array.from(new Set([...DEFAULT_TLDS, ...tldDocs.map((t) => t.tld_name)])).sort();

  res.json({
    domains: items.map(serializeDoc),
    totalCount,
    page,
    totalPages: Math.max(1, Math.ceil(totalCount / limit)),
    tldOptions: mergedTlds,
  });
});

app.get('/api/domains/:id', async (req, res) => {
  const db = await getDb();
  if (!db) {
    return res.status(503).json({ error: 'MongoDB not connected' });
  }

  const param = String(req.params.id || '').trim();
  let query;
  if (ObjectId.isValid(param) && param.length === 24) {
    query = { _id: new ObjectId(param) };
  } else {
    query = { domain_name: param.toLowerCase() };
  }

  const domain = await db.collection('domains').findOne(query);
  if (!domain) {
    return res.status(404).json({ error: 'Domain not found' });
  }

  const [tldDoc, history, latestRdap] = await Promise.all([
    db.collection('tlds').findOne({ tld_name: domain.tld_name }),
    db
      .collection('domain_history')
      .find({ domain_id: domain._id })
      .sort({ changed_at: -1 })
      .limit(30)
      .toArray(),
    db
      .collection('rdap_records')
      .find({ domain_id: domain._id })
      .sort({ checked_at: -1 })
      .limit(1)
      .toArray(),
  ]);

  res.json({
    domain: {
      ...serializeDoc(domain),
      rdap_server: tldDoc?.rdap_server || null,
    },
    history: history.map(serializeDoc),
    latestRdap: latestRdap[0] ? serializeDoc(latestRdap[0]) : null,
  });
});

app.get('/api/expiring', async (req, res) => {
  const db = await getDb();
  if (!db) {
    return res.status(503).json({ error: 'MongoDB not connected' });
  }

  const windowDays = {
    '24h': 1,
    '7d': 7,
    '30d': 30,
  };
  const win = ['24h', '7d', '30d', 'expired'].includes(req.query.window)
    ? String(req.query.window)
    : '30d';
  const tld = String(req.query.tld || '').trim().toLowerCase().replace(/^\./, '');
  const q = String(req.query.q || '').trim();

  const now = new Date();
  const filter = {};
  if (win === 'expired') {
    filter.expiration_date = { $ne: null, $lt: now };
  } else {
    const cutoff = new Date(now.getTime() + windowDays[win] * 86400 * 1000);
    filter.expiration_date = { $gte: now, $lte: cutoff };
  }

  if (tld) {
    filter.tld_name = tld;
  }
  if (q) {
    const regex = new RegExp(escapeRegex(q), 'i');
    filter.$or = [{ domain_name: regex }, { registrar: regex }];
  }

  const [rows, tldDocs] = await Promise.all([
    db.collection('domains').find(filter).sort({ expiration_date: 1 }).limit(200).toArray(),
    db.collection('tlds').find({}, { projection: { tld_name: 1 } }).sort({ tld_name: 1 }).toArray(),
  ]);

  const mergedTlds = Array.from(new Set([...DEFAULT_TLDS, ...tldDocs.map((t) => t.tld_name)])).sort();

  const enriched = rows.map((doc) => {
    const item = serializeDoc(doc);
    if (item.expiration_date) {
      const diffMs = new Date(item.expiration_date).getTime() - now.getTime();
      item.days_remaining = Math.floor(diffMs / (86400 * 1000));
    }
    return item;
  });

  res.json({
    window: win,
    domains: enriched,
    tldOptions: mergedTlds,
  });
});

app.post('/api/lookup', (req, res) => {
  const domain = String(req.body?.domain || '').trim().toLowerCase();
  if (!/^[a-z0-9.-]+\.[a-z]{2,63}$/.test(domain)) {
    return res.status(400).json({ error: 'Please enter a valid domain name (e.g. example.com).' });
  }

  const pythonExe = path.join(PROJECT_ROOT, 'venv', 'Scripts', 'python.exe');
  const scriptPath = path.join(PROJECT_ROOT, 'scripts', 'run_scanner.py');

  execFile(pythonExe, [scriptPath, '--check-domain', domain], { timeout: 25000 }, (err, stdout) => {
    try {
      const parsed = JSON.parse(stdout || '{}');
      if (err && !parsed.domain) {
        return res.status(502).json({ error: parsed.error || err.message || 'RDAP lookup failed' });
      }
      return res.json(parsed);
    } catch {
      return res.status(502).json({ error: err?.message || 'Failed to parse RDAP lookup output' });
    }
  });
});

app.get('/api/tlds', async (_req, res) => {
  const db = await getDb();
  if (!db) {
    return res.status(503).json({ error: 'MongoDB not connected' });
  }

  const rows = await db
    .collection('tlds')
    .aggregate([
      {
        $lookup: {
          from: 'domains',
          localField: 'tld_name',
          foreignField: 'tld_name',
          as: 'domain_docs',
        },
      },
      {
        $project: {
          _id: 0,
          tld_name: 1,
          rdap_server: 1,
          rdap_supported: 1,
          domain_count: { $size: '$domain_docs' },
          expiring_count: {
            $size: {
              $filter: {
                input: '$domain_docs',
                as: 'd',
                cond: { $in: ['$$d.expiry_status', ['expiring_24h', 'expiring_7d', 'expiring_30d']] },
              },
            },
          },
          expired_count: {
            $size: {
              $filter: {
                input: '$domain_docs',
                as: 'd',
                cond: { $eq: ['$$d.expiry_status', 'expired'] },
              },
            },
          },
        },
      },
      { $sort: { domain_count: -1, tld_name: 1 } },
      { $limit: 250 },
    ])
    .toArray();

  res.json({ tlds: rows });
});

app.get('/api/sources', async (_req, res) => {
  const db = await getDb();
  if (!db) {
    return res.status(503).json({ error: 'MongoDB not connected' });
  }

  const [sources, counts] = await Promise.all([
    db.collection('discovery_sources').find().sort({ name: 1 }).toArray(),
    db
      .collection('domains')
      .aggregate([
        { $unwind: '$sources' },
        { $group: { _id: '$sources', count: { $sum: 1 } } },
      ])
      .toArray(),
  ]);

  const countMap = Object.fromEntries(counts.map((c) => [c._id, c.count]));
  const result = sources
    .map((s) => ({
      ...serializeDoc(s),
      domain_count: countMap[s.name] || 0,
    }))
    .sort((a, b) => b.domain_count - a.domain_count);

  res.json({ sources: result });
});

app.get('/api/scans', async (_req, res) => {
  const db = await getDb();
  if (!db) {
    return res.status(503).json({ error: 'MongoDB not connected' });
  }

  const [scans, errors] = await Promise.all([
    db.collection('scan_history').find().sort({ started_at: -1 }).limit(50).toArray(),
    db.collection('error_logs').find().sort({ created_at: -1 }).limit(50).toArray(),
  ]);

  res.json({
    scans: scans.map(serializeDoc),
    errors: errors.map(serializeDoc),
  });
});

const SETTINGS_DEFAULTS = {
  scan_interval_seconds: '3600',
  recheck_interval_hours: '24',
  rdap_rate_limit_delay: '1.5',
  batch_check_limit: '50',
  discovery_tlds: 'com,org,net,info,biz,io,dev,app,pk',
};

app.get('/api/settings', async (_req, res) => {
  const db = await getDb();
  if (!db) {
    return res.json({ settings: SETTINGS_DEFAULTS, dbConnected: false });
  }

  const docs = await db.collection('system_settings').find().toArray();
  const current = { ...SETTINGS_DEFAULTS };
  for (const d of docs) {
    if (d.setting_key) current[d.setting_key] = String(d.setting_value);
  }
  res.json({ settings: current, dbConnected: true });
});

app.post('/api/settings', async (req, res) => {
  const db = await getDb();
  if (!db) {
    return res.status(503).json({ error: 'MongoDB not connected' });
  }

  const body = req.body || {};
  const scanInterval = Math.max(60, parseInt(body.scan_interval_seconds, 10) || 3600);
  const recheckHours = Math.max(1, parseInt(body.recheck_interval_hours, 10) || 24);
  const rawDelay = Number(body.rdap_rate_limit_delay);
  const rateDelay = Number.isFinite(rawDelay) ? Math.max(0, rawDelay) : 1.5;
  const batchLimit = Math.min(1000, Math.max(1, parseInt(body.batch_check_limit, 10) || 50));

  const cleanTlds = String(body.discovery_tlds || SETTINGS_DEFAULTS.discovery_tlds)
    .split(',')
    .map((t) => t.trim().toLowerCase().replace(/^\./, ''))
    .filter((t) => /^[a-z0-9-]{2,63}$/.test(t));

  if (cleanTlds.length === 0) {
    return res.status(400).json({ error: 'Provide at least one valid TLD.' });
  }

  const validated = {
    scan_interval_seconds: String(scanInterval),
    recheck_interval_hours: String(recheckHours),
    rdap_rate_limit_delay: String(rateDelay),
    batch_check_limit: String(batchLimit),
    discovery_tlds: [...new Set(cleanTlds)].join(','),
  };

  const ops = Object.entries(validated).map(([setting_key, setting_value]) => ({
    updateOne: {
      filter: { setting_key },
      update: {
        $set: { setting_key, setting_value, updated_at: new Date() },
      },
      upsert: true,
    },
  }));

  await db.collection('system_settings').bulkWrite(ops);
  res.json({ message: 'Settings validated and saved to MongoDB.', settings: validated });
});

app.listen(PORT, () => {
  console.log(`NexTLD Express API listening on http://127.0.0.1:${PORT}`);
});
