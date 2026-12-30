const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { execFile } = require("child_process");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const Domain = require("../models/Domain");
const SecurityFinding = require("../models/SecurityFinding");
const Alert = require("../models/Alert");
const { User, Tld, ScanHistory, ScanJob, AuditLog, SystemSetting } = require("../models/Misc");
const { attachUserIfPresent, requireAuth, requireRole, recordAudit, JWT_SECRET } = require("../middleware/auth");

const router = express.Router();
const PROJECT_ROOT = path.resolve(__dirname, "..", "..", "..");
const PYTHON_BIN = process.env.PYTHON_BIN || path.join(PROJECT_ROOT, "venv", "Scripts", "python.exe");
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;

router.use(attachUserIfPresent);

function runPythonCli(args) {
  return new Promise((resolve, reject) => {
    execFile(
      PYTHON_BIN,
      [path.join(PROJECT_ROOT, "main.py"), ...args],
      { cwd: PROJECT_ROOT, timeout: 60000 },
      (err, stdout, stderr) => {
        if (err && !stdout) {
          return reject(new Error(stderr || err.message));
        }
        try {
          return resolve(JSON.parse(stdout));
        } catch {
          return reject(new Error(stderr || stdout || "Invalid JSON from scanner"));
        }
      }
    );
  });
}

function validateDomainParam(raw) {
  const d = String(raw || "").trim().toLowerCase().replace(/\.$/, "");
  if (!DOMAIN_RE.test(d)) return null;
  return d;
}

router.get("/health", (req, res) => {
  res.json({ status: "ok", stack: "MERN + Python", timestamp: new Date().toISOString() });
});

// Public homepage & global statistics (real MongoDB counts)
router.get("/statistics", async (req, res) => {
  const now = new Date();
  const in30d = new Date(now.getTime() + 30 * 86400 * 1000);

  const [
    totalDomains,
    analyzedDomains,
    expiringSoon,
    expired,
    openFindings,
    criticalFindings,
    highFindings,
    mediumFindings,
    lowFindings,
    activeJobs,
    byTld,
    byRegistrar,
    byExpiry,
    bySeverity,
    byCategory,
    dnssecAgg,
    dmarcAgg,
    tlsAgg,
    tlsValidCount,
    tlsExpiredCount,
    tlsExpiring30Count,
    missingCaaCount,
  ] = await Promise.all([
    Domain.countDocuments(),
    Domain.countDocuments({ rdap_status: "success" }),
    Domain.countDocuments({ expiration_date: { $gte: now, $lte: in30d } }),
    Domain.countDocuments({ $or: [{ expiry_status: "expired" }, { expiration_date: { $lt: now } }] }),
    SecurityFinding.countDocuments({ status: "open" }),
    SecurityFinding.countDocuments({ status: "open", severity: "critical" }),
    SecurityFinding.countDocuments({ status: "open", severity: "high" }),
    SecurityFinding.countDocuments({ status: "open", severity: "medium" }),
    SecurityFinding.countDocuments({ status: "open", severity: "low" }),
    ScanJob.countDocuments({ status: { $in: ["queued", "running"] } }),
    Domain.aggregate([{ $group: { _id: "$tld", count: { $sum: 1 } } }, { $sort: { count: -1 } }, { $limit: 10 }]),
    Domain.aggregate([{ $match: { registrar: { $ne: null } } }, { $group: { _id: "$registrar", count: { $sum: 1 } } }, { $sort: { count: -1 } }, { $limit: 10 }]),
    Domain.aggregate([{ $group: { _id: "$expiry_status", count: { $sum: 1 } } }]),
    SecurityFinding.aggregate([{ $match: { status: "open" } }, { $group: { _id: "$severity", count: { $sum: 1 } } }]),
    SecurityFinding.aggregate([{ $match: { status: "open" } }, { $group: { _id: "$category", count: { $sum: 1 } } }]),
    Domain.aggregate([{ $group: { _id: "$dnssec.validation_status", count: { $sum: 1 } } }]),
    Domain.aggregate([{ $group: { _id: "$email_auth.dmarc_policy", count: { $sum: 1 } } }]),
    Domain.aggregate([{ $match: { "tls.key_algorithm": { $ne: null } } }, { $group: { _id: "$tls.key_algorithm", count: { $sum: 1 } } }]),
    Domain.countDocuments({ "tls.chain_valid": true }),
    Domain.countDocuments({ "tls.expiry_status": "expired" }),
    Domain.countDocuments({ "tls.expiry_status": { $in: ["critical", "high", "upcoming"] } }),
    SecurityFinding.countDocuments({ status: "open", title: /CAA/i }),
  ]);

  res.json({
    homepage: {
      total_monitored: totalDomains,
      total_discovered: totalDomains,
      expiring_soon: expiringSoon,
      domains_scanned: analyzedDomains,
      security_findings: openFindings,
      active_jobs: activeJobs,
    },
    domain_stats: { by_tld: byTld, by_registrar: byRegistrar, by_expiry: byExpiry, expired },
    dns_stats: { dnssec: dnssecAgg, missing_caa: missingCaaCount },
    email_stats: { dmarc_policies: dmarcAgg },
    tls_stats: {
      valid: tlsValidCount,
      expired: tlsExpiredCount,
      expiring_30d: tlsExpiring30Count,
      by_algorithm: tlsAgg,
    },
    security_stats: {
      open_findings: openFindings,
      critical: criticalFindings,
      high: highFindings,
      medium: mediumFindings,
      low: lowFindings,
      by_severity: bySeverity,
      by_category: byCategory,
    },
  });
});

// Auth & User Accounts
router.get("/auth/status", async (req, res) => {
  const userCount = await User.countDocuments();
  res.json({ auth_enabled: userCount > 0, current_user: req.user || null });
});

router.post("/auth/register", async (req, res) => {
  const { username, email, password } = req.body || {};
  if (!username || !email || !password || String(password).length < 8) {
    return res.status(400).json({ error: "Username, valid email, and password (min 8 chars) are required." });
  }
  const existing = await User.findOne({ $or: [{ username }, { email: String(email).toLowerCase() }] });
  if (existing) {
    return res.status(409).json({ error: "Username or email already exists." });
  }
  const userCount = await User.countDocuments();
  const role = userCount === 0 ? "super_admin" : "user";
  const password_hash = await bcrypt.hash(String(password), 12);
  const user = await User.create({ username: String(username).trim(), email: String(email).toLowerCase(), password_hash, role });
  const token = jwt.sign({ id: user._id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "12h" });
  return res.status(201).json({ token, user: { username: user.username, email: user.email, role: user.role } });
});

router.post("/auth/login", async (req, res) => {
  const { username, password } = req.body || {};
  const user = await User.findOne({ username: String(username || "") });
  if (!user || !user.is_active || !(await bcrypt.compare(String(password || ""), user.password_hash))) {
    return res.status(401).json({ error: "Invalid credentials" });
  }
  user.last_login_at = new Date();
  await user.save();
  const token = jwt.sign({ id: user._id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "12h" });
  return res.json({
    token,
    user: {
      username: user.username,
      email: user.email,
      role: user.role,
      monitored_domains: user.monitored_domains,
      alert_preferences: user.alert_preferences,
    },
  });
});

router.post("/auth/forgot-password", async (req, res) => {
  const { email } = req.body || {};
  const user = await User.findOne({ email: String(email || "").toLowerCase() });
  if (user) {
    user.reset_token = crypto.randomBytes(24).toString("hex");
    user.reset_token_expires = new Date(Date.now() + 3600 * 1000);
    await user.save();
  }
  return res.json({ message: "If an account exists for that email, a password reset token has been generated." });
});

router.post("/auth/reset-password", async (req, res) => {
  const { token, new_password } = req.body || {};
  if (!token || !new_password || String(new_password).length < 8) {
    return res.status(400).json({ error: "Valid token and password (min 8 chars) required." });
  }
  const user = await User.findOne({ reset_token: String(token), reset_token_expires: { $gt: new Date() } });
  if (!user) return res.status(400).json({ error: "Invalid or expired reset token." });
  user.password_hash = await bcrypt.hash(String(new_password), 12);
  user.reset_token = undefined;
  user.reset_token_expires = undefined;
  await user.save();
  return res.json({ message: "Password updated successfully." });
});

router.get("/auth/me", requireAuth, async (req, res) => {
  if (!req.user?.id) return res.json({ username: req.user.username, role: req.user.role, monitored_domains: [] });
  const user = await User.findById(req.user.id).select("-password_hash -reset_token").lean();
  return res.json(user);
});

router.put("/auth/profile", requireAuth, async (req, res) => {
  if (!req.user?.id) return res.status(400).json({ error: "Profile update requires a registered account." });
  const { monitored_domains, alert_preferences } = req.body || {};
  const update = {};
  if (Array.isArray(monitored_domains)) {
    update.monitored_domains = monitored_domains.map((d) => validateDomainParam(d)).filter(Boolean);
  }
  if (alert_preferences && typeof alert_preferences === "object") {
    update.alert_preferences = {
      email_enabled: Boolean(alert_preferences.email_enabled),
      expiry_threshold_days: Math.max(1, Math.min(365, parseInt(alert_preferences.expiry_threshold_days, 10) || 30)),
    };
  }
  const user = await User.findByIdAndUpdate(req.user.id, update, { new: true }).select("-password_hash").lean();
  await recordAudit(req, "update_profile", req.user.username);
  return res.json(user);
});

// Dedicated Public Lookup Tools (WHOIS/RDAP, DNS, Email Security, TLS, Full Domain)
router.get("/domain/:domain", async (req, res) => {
  const domainName = validateDomainParam(req.params.domain);
  if (!domainName) return res.status(400).json({ error: "Invalid domain name" });

  const [stored, findings, alerts] = await Promise.all([
    Domain.findOne({ domain_name: domainName }).lean(),
    SecurityFinding.find({ domain_name: domainName }).sort({ risk_score: -1 }).lean(),
    Alert.find({ domain_name: domainName }).sort({ created_at: -1 }).lean(),
  ]);
  return res.json({ domain: domainName, stored, findings, alerts });
});

router.get("/domain/:domain/rdap", async (req, res) => {
  const domainName = validateDomainParam(req.params.domain);
  if (!domainName) return res.status(400).json({ error: "Invalid domain name" });
  try {
    const data = await runPythonCli(["--check-domain", domainName]);
    return res.json(data);
  } catch (err) {
    return res.status(502).json({ error: err.message });
  }
});

router.get("/domain/:domain/dns", async (req, res) => {
  const domainName = validateDomainParam(req.params.domain);
  if (!domainName) return res.status(400).json({ error: "Invalid domain name" });
  try {
    const data = await runPythonCli(["dns", domainName, "--no-axfr"]);
    return res.json(data);
  } catch (err) {
    return res.status(502).json({ error: err.message });
  }
});

router.get("/domain/:domain/dns-propagation", async (req, res) => {
  const domainName = validateDomainParam(req.params.domain);
  const rtype = String(req.query.type || "A").trim().toUpperCase();
  if (!domainName) return res.status(400).json({ error: "Invalid domain name" });
  try {
    const data = await runPythonCli(["dns-propagation", domainName, "--type", rtype]);
    return res.json(data);
  } catch (err) {
    return res.status(502).json({ error: err.message });
  }
});

router.get("/domain/:domain/report.pdf", (req, res) => {
  const domainName = validateDomainParam(req.params.domain);
  if (!domainName) return res.status(400).json({ error: "Invalid domain name" });
  const outPath = path.join(PROJECT_ROOT, "reports", `${domainName}.pdf`);
  execFile(
    PYTHON_BIN,
    [path.join(PROJECT_ROOT, "main.py"), "report", domainName, "--output", outPath],
    { cwd: PROJECT_ROOT, timeout: 60000 },
    (err) => {
      if (err) {
        return res.status(502).json({ error: "Failed to generate PDF report" });
      }
      return res.download(outPath, `${domainName}-security-report.pdf`);
    }
  );
});

router.get("/domain/:domain/email-security", async (req, res) => {
  const domainName = validateDomainParam(req.params.domain);
  if (!domainName) return res.status(400).json({ error: "Invalid domain name" });
  try {
    const data = await runPythonCli(["email", domainName]);
    return res.json(data);
  } catch (err) {
    return res.status(502).json({ error: err.message });
  }
});

router.get("/domain/:domain/tls", async (req, res) => {
  const domainName = validateDomainParam(req.params.domain);
  if (!domainName) return res.status(400).json({ error: "Invalid domain name" });
  try {
    const data = await runPythonCli(["tls", domainName]);
    return res.json(data);
  } catch (err) {
    return res.status(502).json({ error: err.message });
  }
});

router.get("/domain/:domain/findings", async (req, res) => {
  const domainName = validateDomainParam(req.params.domain);
  if (!domainName) return res.status(400).json({ error: "Invalid domain name" });
  const items = await SecurityFinding.find({ domain_name: domainName }).sort({ risk_score: -1 }).lean();
  return res.json({ domain: domainName, items });
});

// Async Background Scan Jobs
router.post("/scan", async (req, res) => {
  const domainName = validateDomainParam(req.body?.domain);
  const scanMode = String(req.body?.mode || "full");
  if (!domainName) return res.status(400).json({ error: "Invalid domain name" });

  const job = await ScanJob.create({
    domain_name: domainName,
    scan_mode: scanMode,
    status: "running",
    requested_by: req.user?.username || "public",
    started_at: new Date(),
  });
  await recordAudit(req, "start_scan", domainName, `mode=${scanMode}`);

  // Run asynchronously so user can navigate away and check job status
  setImmediate(async () => {
    try {
      const result = await runPythonCli(["scan", domainName, "--save-mongo"]);
      await ScanJob.findByIdAndUpdate(job._id, {
        status: "completed",
        result,
        completed_at: new Date(),
      });
    } catch (err) {
      await ScanJob.findByIdAndUpdate(job._id, {
        status: "failed",
        error: err.message,
        completed_at: new Date(),
      });
    }
  });

  return res.status(202).json({ scan_id: job._id, domain: domainName, status: "running" });
});

router.get("/scan/:scanId", async (req, res) => {
  const job = await ScanJob.findById(req.params.scanId).lean();
  if (!job) return res.status(404).json({ error: "Scan job not found" });
  return res.json(job);
});

// Domain Inventory & Expiry Intelligence
router.get("/domains", async (req, res) => {
  const q = String(req.query.q || "").trim().toLowerCase();
  const tld = String(req.query.tld || "").trim().toLowerCase();
  const registrar = String(req.query.registrar || "").trim();
  const status = String(req.query.status || "").trim().toLowerCase();
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 25));

  const filter = {};
  if (q) filter.domain_name = { $regex: q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), $options: "i" };
  if (tld) filter.tld = tld;
  if (registrar) filter.registrar = { $regex: registrar.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), $options: "i" };
  if (status) filter.expiry_status = status;

  const [items, total] = await Promise.all([
    Domain.find(filter).sort({ updated_at: -1 }).skip((page - 1) * limit).limit(limit).lean(),
    Domain.countDocuments(filter),
  ]);

  res.json({ items, total, page, limit });
});

router.get("/expiring", async (req, res) => {
  const win = String(req.query.window || "30d").toLowerCase();
  const customDays = req.query.days !== undefined ? parseInt(String(req.query.days), 10) : null;
  const tld = String(req.query.tld || "").trim().toLowerCase();
  const registrar = String(req.query.registrar || "").trim();
  const now = new Date();

  let query = {};
  if (win === "expired") {
    query = { $or: [{ expiry_status: "expired" }, { expiration_date: { $lt: now } }] };
  } else if (win === "unknown") {
    query = { expiration_date: null };
  } else {
    const windowDaysMap = { "24h": 1, "7d": 7, "15d": 15, "30d": 30, "60d": 60, "90d": 90 };
    const days = Number.isFinite(customDays) && customDays >= 0 ? customDays : (windowDaysMap[win] ?? 30);
    const cutoff = new Date(now.getTime() + days * 86400 * 1000);
    query = { expiration_date: { $gte: now, $lte: cutoff } };
  }

  if (tld) query.tld = tld;
  if (registrar) query.registrar = { $regex: registrar.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), $options: "i" };

  const docs = await Domain.find(query).sort({ expiration_date: 1 }).limit(500).lean();
  const items = docs.map((d) => ({
    ...d,
    days_remaining: d.expiration_date
      ? Math.floor((new Date(d.expiration_date).getTime() - now.getTime()) / 86400000)
      : null,
  }));

  if (req.query.format === "csv") {
    const header = "domain_name,tld,registrar,expiration_date,days_remaining,expiry_status\n";
    const lines = items.map((i) =>
      [i.domain_name, i.tld || "", `"${(i.registrar || "").replace(/"/g, '""')}"`, i.expiration_date ? new Date(i.expiration_date).toISOString() : "", i.days_remaining ?? "", i.expiry_status].join(",")
    );
    res.setHeader("Content-Type", "text/csv");
    res.setHeader("Content-Disposition", `attachment; filename="nextld-expiring-${win}.csv"`);
    return res.send(header + lines.join("\n"));
  }

  return res.json({ window: customDays !== null ? `${customDays}d` : win, count: items.length, items });
});

// Findings & Alerts Management
router.get("/findings", async (req, res) => {
  const filter = {};
  if (req.query.severity) filter.severity = String(req.query.severity);
  if (req.query.status) filter.status = String(req.query.status);
  if (req.query.category) filter.category = String(req.query.category);
  const items = await SecurityFinding.find(filter).sort({ risk_score: -1, last_detected_at: -1 }).limit(200).lean();
  res.json({ items });
});

router.patch("/findings/:id", requireAuth, requireRole("super_admin", "admin", "analyst"), async (req, res) => {
  const { status, analyst_notes } = req.body || {};
  const update = {};
  if (status) {
    if (!["open", "reviewed", "resolved", "false_positive"].includes(status)) {
      return res.status(400).json({ error: "Invalid status" });
    }
    update.status = status;
    update.reviewed_by = req.user.username;
    update.reviewed_at = new Date();
  }
  if (analyst_notes !== undefined) {
    update.analyst_notes = String(analyst_notes);
  }
  const updated = await SecurityFinding.findByIdAndUpdate(req.params.id, update, { new: true });
  if (!updated) return res.status(404).json({ error: "Finding not found" });
  await recordAudit(req, "update_finding", updated.domain_name, `status=${updated.status}`);
  return res.json(updated);
});

router.get("/alerts", async (req, res) => {
  const items = await Alert.find().sort({ created_at: -1 }).limit(200).lean();
  res.json({ items });
});

router.patch("/alerts/:id", requireAuth, requireRole("super_admin", "admin", "analyst"), async (req, res) => {
  const { action } = req.body || {};
  const update =
    action === "acknowledge"
      ? { status: "acknowledged", acknowledged_by: req.user.username, acknowledged_at: new Date() }
      : action === "resolve"
      ? { status: "resolved", resolved_at: new Date() }
      : null;

  if (!update) return res.status(400).json({ error: "Invalid alert action" });
  const updated = await Alert.findByIdAndUpdate(req.params.id, update, { new: true });
  if (!updated) return res.status(404).json({ error: "Alert not found" });
  await recordAudit(req, `alert_${action}`, updated.domain_name);
  return res.json(updated);
});

router.get("/audit-logs", requireAuth, requireRole("super_admin", "admin"), async (req, res) => {
  const items = await AuditLog.find().sort({ created_at: -1 }).limit(100).lean();
  res.json({ items });
});

router.get("/tlds", async (req, res) => {
  const items = await Tld.find().sort({ tld_name: 1 }).limit(300).lean();
  res.json({ items });
});

router.get("/scans", async (req, res) => {
  const [history, jobs] = await Promise.all([
    ScanHistory.find().sort({ started_at: -1 }).limit(50).lean(),
    ScanJob.find().sort({ created_at: -1 }).limit(50).lean(),
  ]);
  res.json({ history, jobs });
});

router.get("/settings", requireAuth, async (req, res) => {
  const rows = await SystemSetting.find().lean();
  const obj = {};
  rows.forEach((r) => { obj[r.setting_key] = r.setting_value; });
  res.json(obj);
});

router.put("/settings", requireAuth, requireRole("super_admin", "admin"), async (req, res) => {
  const entries = Object.entries(req.body || {});
  for (const [k, v] of entries) {
    await SystemSetting.findOneAndUpdate(
      { setting_key: String(k) },
      { setting_value: String(v), updated_at: new Date() },
      { upsert: true }
    );
  }
  await recordAudit(req, "update_settings");
  res.json({ saved: true });
});

module.exports = router;
