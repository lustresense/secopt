# Indonesia PDP Technical Hygiene Guide (`secopt`)

> **Disclaimer:** This document is a practical engineering checklist for developer teams. It is **not legal advice** and does not replace review by qualified Indonesian legal counsel or your Data Protection Officer (PPDP).

## 1. What `secopt` sends over the network (none)

`secopt` runs locally as a single static Go binary:

- **Offline by default:** Scanning, hook evaluation, gating, and `secopt fix` perform no network requests.
- **Zero telemetry:** `secopt` does not phone home, upload findings, or send repository metadata to Lustresense.
- **No LLM calls:** `secopt` uses deterministic local rules and consumes 0 external LLM tokens.

Compliance exposure arises **downstream** when teams pipe `secopt` outputs (`JSON`, `SARIF`, or hook output) into cloud AI CLIs or cross-border CI/CD artifacts.

## 2. Regulatory context (UU 27/2022 & PP 33/2026)

- **UU No. 27 Tahun 2022 (UU PDP):** Primary Indonesian personal data protection statute covering legal basis, security safeguards, cross-border transfers, and 3 x 24-hour breach notification.
- **PP No. 33 Tahun 2026:** Implementing regulation enacted **16 July 2026** and effective **16 January 2027**, covering processor agreements (Article 14), sub-processor approval (Article 15), technical security & data minimization (Articles 123-124), and PPDP/DPO duties (Article 145).

## 3. Practical engineering checklist

1. **Before piping `secopt` output into cloud LLMs:** Redact live credentials and scrub local paths containing customer/tenant names. Verify vendor DPA / sub-processor alignment under UU 27/2022 and PP 33/2026 Articles 14-15.
2. **Cross-border CI/CD artifacts (SARIF / JSON):** Apply data minimization (PP 33/2026 Article 124), set short artifact retention, and restrict Code Scanning access to authorized engineers.
3. **Avoid PII in repository fixtures:** Replace real KTP/NIK, phone numbers, emails, and production SQL dumps with synthetic placeholders; keep `*.sql.bak` / `*.dump` in `.gitignore`.
4. **3 x 24-hour breach readiness:** Maintain an internal escalation path from developers to Security / PPDP so leaked credentials or committed PII are rotated, purged, and escalated within hours.
