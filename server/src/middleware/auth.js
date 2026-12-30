const jwt = require("jsonwebtoken");
const { User, AuditLog } = require("../models/Misc");

const JWT_SECRET = process.env.JWT_SECRET || "nextld-dev-secret-change-in-production";

async function attachUserIfPresent(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
  if (!token) {
    req.user = null;
    return next();
  }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
  } catch {
    req.user = null;
  }
  return next();
}

async function requireAuth(req, res, next) {
  const userCount = await User.countDocuments();
  if (userCount === 0 && !req.user) {
    req.user = { username: "setup-admin", role: "super_admin" };
    return next();
  }
  if (!req.user) {
    return res.status(401).json({ error: "Authentication required" });
  }
  return next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: "Authentication required" });
    }
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Insufficient permissions" });
    }
    return next();
  };
}

async function recordAudit(req, action, target = null, details = null) {
  try {
    await AuditLog.create({
      username: req.user?.username || "public",
      role: req.user?.role || "guest",
      action,
      target,
      details,
      ip_address: req.ip,
    });
  } catch {
    // Non-blocking audit log
  }
}

module.exports = { attachUserIfPresent, requireAuth, requireRole, recordAudit, JWT_SECRET };
