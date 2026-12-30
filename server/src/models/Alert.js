const mongoose = require("mongoose");

const AlertSchema = new mongoose.Schema({
  alert_key: { type: String, required: true },
  domain_name: { type: String, index: true },
  alert_type: String,
  severity: { type: String, default: "medium" },
  title: String,
  message: String,
  status: { type: String, enum: ["open", "acknowledged", "resolved"], default: "open", index: true },
  acknowledged_by: String,
  acknowledged_at: Date,
  resolved_at: Date,
  created_at: { type: Date, default: Date.now },
});

AlertSchema.index({ alert_key: 1, status: 1 }, { unique: true });

module.exports = mongoose.model("Alert", AlertSchema, "alerts");
