const mongoose = require("mongoose");

const SecurityFindingSchema = new mongoose.Schema({
  finding_uid: { type: String, required: true, unique: true },
  domain_name: { type: String, required: true, index: true },
  title: { type: String, required: true },
  category: { type: String, required: true, index: true },
  description: String,
  technical_evidence: String,
  severity: {
    type: String,
    enum: ["critical", "high", "medium", "low", "informational"],
    default: "informational",
    index: true,
  },
  confidence: String,
  verification_status: String,
  risk_score: { type: Number, default: 0 },
  potential_impact: String,
  remediation: String,
  status: {
    type: String,
    enum: ["open", "reviewed", "resolved", "false_positive"],
    default: "open",
    index: true,
  },
  analyst_notes: { type: String, default: "" },
  reviewed_by: String,
  reviewed_at: Date,
  first_detected_at: { type: Date, default: Date.now },
  last_detected_at: { type: Date, default: Date.now },
});

module.exports = mongoose.model("SecurityFinding", SecurityFindingSchema, "security_findings");
