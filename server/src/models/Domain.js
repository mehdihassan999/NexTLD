const mongoose = require("mongoose");

const DomainSchema = new mongoose.Schema(
  {
    domain_name: { type: String, required: true, unique: true, lowercase: true, trim: true },
    tld: { type: String, index: true },
    registrar: String,
    registration_date: Date,
    expiration_date: { type: Date, index: true },
    last_updated_date: Date,
    days_remaining: Number,
    expiry_status: {
      type: String,
      enum: ["expired", "critical", "high", "upcoming", "healthy", "unknown"],
      default: "unknown",
      index: true,
    },
    rdap_status: { type: String, default: "pending" },
    nameservers: [String],
    statuses: [String],
    dnssec: mongoose.Schema.Types.Mixed,
    email_auth: mongoose.Schema.Types.Mixed,
    tls: mongoose.Schema.Types.Mixed,
    overall_risk: { type: String, default: "informational", index: true },
    risk_score: { type: Number, default: 0 },
    last_checked_at: Date,
  },
  { timestamps: { createdAt: "created_at", updatedAt: "updated_at" } }
);

module.exports = mongoose.model("Domain", DomainSchema, "domains");
