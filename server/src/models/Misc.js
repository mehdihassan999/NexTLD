const mongoose = require("mongoose");

const UserSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, unique: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password_hash: { type: String, required: true },
    role: {
      type: String,
      enum: ["super_admin", "admin", "analyst", "user"],
      default: "user",
    },
    monitored_domains: [{ type: String, lowercase: true, trim: true }],
    alert_preferences: {
      email_enabled: { type: Boolean, default: true },
      expiry_threshold_days: { type: Number, default: 30 },
    },
    reset_token: String,
    reset_token_expires: Date,
    is_active: { type: Boolean, default: true },
    last_login_at: Date,
  },
  { timestamps: { createdAt: "created_at", updatedAt: "updated_at" } }
);

const TldSchema = new mongoose.Schema({
  tld_name: { type: String, required: true, unique: true },
  rdap_server: String,
  rdap_supported: { type: Boolean, default: false },
});

const ScanHistorySchema = new mongoose.Schema({
  scan_type: String,
  source_name: String,
  domains_discovered: { type: Number, default: 0 },
  domains_checked: { type: Number, default: 0 },
  domains_succeeded: { type: Number, default: 0 },
  domains_failed: { type: Number, default: 0 },
  status: { type: String, default: "running" },
  started_at: { type: Date, default: Date.now },
  completed_at: Date,
  notes: String,
});

const ScanJobSchema = new mongoose.Schema({
  domain_name: { type: String, required: true, index: true },
  scan_mode: { type: String, default: "full" },
  status: { type: String, enum: ["queued", "running", "completed", "failed"], default: "queued", index: true },
  requested_by: String,
  result: mongoose.Schema.Types.Mixed,
  error: String,
  started_at: Date,
  completed_at: Date,
  created_at: { type: Date, default: Date.now },
});

const AuditLogSchema = new mongoose.Schema({
  username: String,
  role: String,
  action: { type: String, required: true },
  target: String,
  details: String,
  ip_address: String,
  created_at: { type: Date, default: Date.now },
});

const SystemSettingSchema = new mongoose.Schema({
  setting_key: { type: String, required: true, unique: true },
  setting_value: { type: String, required: true },
  updated_at: { type: Date, default: Date.now },
});

module.exports = {
  User: mongoose.model("User", UserSchema, "users"),
  Tld: mongoose.model("Tld", TldSchema, "tlds"),
  ScanHistory: mongoose.model("ScanHistory", ScanHistorySchema, "scan_history"),
  ScanJob: mongoose.model("ScanJob", ScanJobSchema, "scan_jobs"),
  AuditLog: mongoose.model("AuditLog", AuditLogSchema, "audit_logs"),
  SystemSetting: mongoose.model("SystemSetting", SystemSettingSchema, "system_settings"),
};
