# Cybersecurity Awareness Recommendation Engine

## 1. Algorithmic Mapping
The Awareness Engine maps discrete behavioral risk factors to relevant educational modules:

| Risk Factor Code | Mapped Awareness Category | Targeted Educational Topic |
|---|---|---|
| `FAILED_AUTH_SEQUENCE` | `authentication-security`, `mfa` | Credential Hygiene & MFA Fatigue |
| `AUTH_SUCCESS_AFTER_FAILS` | `authentication-security`, `mfa` | Brute Force & Password Managers |
| `MALICIOUS_URL_CONFIRMED` | `phishing-social-engineering`, `safe-browsing` | Spear-Phishing & Domain Lookalikes |
| `SUSPICIOUS_URL_ACCESS` | `safe-browsing`, `phishing-social-engineering` | URL Inspection & Deceptive Links |
| `SUSPICIOUS_FILE_DOWNLOAD` | `malware-prevention` | Safe Downloads & Double Extensions |
| `SUSPICIOUS_PROCESS_EXECUTION`| `malware-prevention` | Living-off-the-Land & Macro Defense |
| `CONFIRMED_MALWARE_DETECTION` | `malware-prevention` | Endpoint Threat Containment |
| `UNUSUAL_LOGIN_CONTEXT` | `authentication-security` | Off-Hours Computing & Identity Verification |
| `REPEATED_SECURITY_INCIDENTS`| `data-protection`, `phishing-social-engineering` | Chronic Behavioral Remediation |

## 2. Server-Side Quiz Grading & Outcomes
- Multiple-choice questions test core concepts.
- Correct answers are validated exclusively on the Django backend upon POST submission.
- Passing threshold is set to 70.0%.
- When an employee passes the quiz, their `AwarenessAssignment` is atomically marked `COMPLETED`, recording completion timestamps and attempt scores for behavioral analytics.

