# Security Methodology & Risk Scoring

## Verification Categories
NexTLD never labels an unverified condition as a confirmed vulnerability:
- `confirmed_vulnerability` (1.0x): Directly verified exploitable condition (e.g., unauthorized AXFR, SPF `+all`, expired/mismatched TLS cert).
- `verified_misconfiguration` (0.9x): Confirmed policy/config weakness (e.g., missing SPF/DMARC, >10 SPF lookups, DNSSEC validation failure).
- `confirmed_observation` (0.85x): Verified operational state (e.g., approaching expiry).
- `potential_security_issue` (0.7x): Indicators requiring analyst review (e.g., dangling CNAME).
- `informational_observation` (0.5x): Best-practice notes (e.g., missing CAA, DNSSEC not deployed, `p=none`).
- `inconclusive_result` (0.3x): Insufficient data (e.g., no common DKIM selector matched).

## Scoring Model
`risk_score = min(10.0, severity_weight * confidence_multiplier * verification_multiplier)`
- Severity weights: `critical=9.5`, `high=7.5`, `medium=5.0`, `low=2.5`, `informational=0.5`.
- Confidence multipliers: `high=1.0`, `medium=0.8`, `low=0.5`.
