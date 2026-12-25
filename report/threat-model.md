# Vidyanta College Portal: Threat Model and Secure Configuration

Defensive exercise on a **fictional** system. Nothing was scanned or tested. Every claim points to a line in the supplied `config/` snapshots or to a fact in `portal-overview.md`.

## 1. Scope

**Situation.** A student portal on one rented server. In the last two months: about 300 failed admin logins from overseas in one night (September) and a faculty laptop stolen while still logged in (October). Exams start in three weeks. One developer, about 40 hours, free tools only. The portal must stay up during exams.

**In scope:** nginx, Portal API, PostgreSQL, Redis, uploads folder, admin panel, backup job, SSH, and the data flows to PayRail, MailDrift and the backup bucket.

**Out of scope:** college Wi-Fi and email servers, PayRail's and MailDrift's own systems, physical security (except the stolen-laptop lesson).

## 2. System at a glance

| Role | Count | Can do |
|---|---|---|
| Student | about 1,480 | Read notices, see own marks and fee receipts, upload assignments (PDF or DOCX, 20 MB), edit phone number |
| Faculty | 40 | Post notices, enter marks, download uploads, export class lists |
| Admin (IT office) | 3 | Manage accounts, reset passwords, export all student records, read the audit log |
| PayRail (external) | - | Takes fee payments, calls the portal webhook |

## 3. Diagram

![Threat model diagram](../Threat%20Model/diagram/Vidyanta%20Portal%20Exposure%20Architecture-2026-12-25-135642.png)

Source: `diagram/threat-model-diagram.mmd`. Red boxes are entry points; red dashed lines are paths that should not exist (open ports 3000 and 5432, public backup bucket). Flows keep the numbering F1 to F11 from the overview. One change from the original diagram: the PayRail webhook (F8) enters through nginx `/api/` (`config/nginx.conf:30-33`), not directly into the API.

### Trust boundaries

| ID | Boundary | Why it matters |
|---|---|---|
| TB0 | Internet (untrusted) to the server | Everything that enters at nginx, sshd or an open port is untrusted input |
| TB1 | Server (host) | One server holds the app, database, sessions, uploads and backup script |
| TB2 | Docker containers (API, PostgreSQL, Redis) | Should be internal only; ports 3000 and 5432 are published to the internet |
| TB3 | External services (PayRail, MailDrift, backup bucket) | We do not control them; data and calls cross here (F6, F7, F8, F9) |

### Entry points

| ID | Entry point | Evidence |
|---|---|---|
| EP1 | nginx 80 and 443, including `/admin/`, `/uploads/`, `/api/` (and the webhook, upload and login paths behind it) | `config/nginx.conf`; `ufw-status.txt` rules 2, 3 |
| EP2 | Portal API port 3000, direct | `docker-compose.yml:7`; `ufw-status.txt` rule 4 |
| EP3 | PostgreSQL port 5432, direct | `docker-compose.yml:19`; `ufw-status.txt` rule 5 |
| EP4 | SSH port 22 | `sshd_config.txt`; `ufw-status.txt` rule 1 |
| EP5 | Backup bucket `vidyanta-backups` (public read) | `backup.sh:5` |

## 4. Assets

| ID | Asset | Examples | Where | What matters most |
|---|---|---|---|---|
| A1 | Student data | Profiles (name, roll number, date of birth, phones, address), assignment files; includes minors | PostgreSQL `students`, `/srv/portal/uploads` | Confidentiality |
| A2 | Marks | Internal and exam marks | PostgreSQL `marks` | Integrity |
| A3 | Account office data | Fee records, receipt numbers, PayRail references (no card data) | PostgreSQL `fees` | Integrity |

Backups, the database and the server hold all three, so those risks list A1, A2, A3. Password hashes, sessions and the audit trail support these assets.

## 5. Method

1. Drew users, data, trust boundaries and external dependencies (section 3).
2. Went through each data flow and element and listed threats with STRIDE (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege).
3. Scored each risk: **Likelihood (1-5) x Impact (1-5)**. Critical 20-25, High 12-16, Medium 6-10, Low 1-5.

Related weaknesses were merged into one risk where one fix covers them (R-12). The full register with preconditions, existing controls, evidence and verification is in `vidyanta-risk-register.xlsx`.

## 6. Risk summary

| ID | Asset | Element or flow | STRIDE | L | I | Score | Rating |
|---|---|---|---|---|---|---|---|
| R-01 | A1 | API error responses; nginx headers and TLS | I | 3 | 2 | 6 | Medium |
| R-02 | A2 | Application log and nginx access log; admin panel actions | R | 4 | 3 | 12 | High |
| R-03 | A3 | F8: PayRail webhook POST /api/payments/webhook | S | 3 | 4 | 12 | High |
| R-04 | A1, A2, A3 | PostgreSQL 13, port 5432 (F3) | I | 4 | 5 | 20 | Critical |
| R-05 | A1 | F5b: nginx /uploads/ served from disk | I | 5 | 4 | 20 | Critical |
| R-06 | A1, A2, A3 | F11: /admin/ login via nginx | S | 5 | 5 | 25 | Critical |
| R-07 | A1, A2, A3 | F9: backup.sh to bucket vidyanta-backups | I | 4 | 5 | 20 | Critical |
| R-08 | A1, A2, A3 | Portal API container with Docker socket | E | 3 | 5 | 15 | High |
| R-09 | A1 | F5: upload endpoint (API to uploads folder) | T | 3 | 4 | 12 | High |
| R-10 | A1, A2, A3 | Portal API port 3000 (bypasses nginx, F1/F2) | S | 4 | 4 | 16 | High |
| R-11 | A2 | F1/F2: nginx and API (no rate limits) | D | 3 | 3 | 9 | Medium |
| R-12 | A1, A2 | F4: Redis sessions / browser cookie (also F1 over plain HTTP) | S | 4 | 4 | 16 | High |
| R-13 | A1, A2, A3 | F10: sshd port 22 | E | 3 | 5 | 15 | High |
| R-14 | A1, A2, A3 | Portal API image: Node 16 and old npm packages | E | 3 | 4 | 12 | High |
| R-15 | A1, A2, A3 | F9: backup job and restore process | D | 3 | 4 | 12 | High |

Totals: Critical 4, High 9, Medium 2 (15 risks).

STRIDE coverage: S 4, T 1, R 1, I 4, D 2, E 3.

## 7. Highest risks (score 16 or more)

### R-06 (Critical, score 25): F11: /admin/ login via nginx

- **Asset:** A1, A2, A3  |  **STRIDE:** S  |  **Likelihood 5 x Impact 5**
- **Threat:** Attacker brute-forces or guesses an admin password on the internet-facing login and gets full control: resets passwords, exports all student records.
- **Evidence:** config/app.env.example:15 (LOGIN_RATE_LIMIT=off); :16 (ADMIN_MFA_REQUIRED=false); :14 (PASSWORD_MIN_LENGTH=6); :13 (BCRYPT_COST=8); config/nginx.conf:40-42 (/admin/ open to all); overview: about 300 failed admin logins from overseas in one night in September
- **Why this rating:** Likelihood 5: attack already observed; no rate limit, no MFA. Impact 5: admins can export all student records and reset any password.
- **Fix:** Enable ADMIN_MFA_REQUIRED; turn on login rate limit and lockout; restrict /admin/ to college IP ranges or VPN; raise minimum password length to 12; raise BCRYPT_COST to 12 (rehash at next login).
- **Verify:** After 5 wrong passwords the account or IP is throttled. /admin/ from a non-allowed address returns 403. Admin login asks for a second factor.

### R-04 (Critical, score 20): PostgreSQL 13, port 5432 (F3)

- **Asset:** A1, A2, A3  |  **STRIDE:** I  |  **Likelihood 4 x Impact 5**
- **Threat:** Attacker connects to PostgreSQL from the internet, guesses the default password, then reads or changes student data, marks and fee records.
- **Evidence:** config/docker-compose.yml:19 (5432:5432 published); docker-compose.yml:17 (POSTGRES_PASSWORD portal123); config/ufw-status.txt rule [5] (5432 from Anywhere); backup.sh:4 (same password in script)
- **Why this rating:** Likelihood 4: open to the whole internet with a guessable password. Impact 5: full read/write of personal data and marks (marks integrity matters most, per overview).
- **Fix:** Remove the 5432 published port (or bind to 127.0.0.1); delete ufw rule 5; set a long random DB password; give the reporting tool a read-only account reached through VPN or SSH tunnel.
- **Verify:** From outside the server, a connection to port 5432 is refused or times out. Portal login and marks pages still work.

### R-05 (Critical, score 20): F5b: nginx /uploads/ served from disk

- **Asset:** A1  |  **STRIDE:** I  |  **Likelihood 5 x Impact 4**
- **Threat:** Any visitor browses the /uploads/ directory listing or guesses file names (roll number + course code) and downloads other students' assignments.
- **Evidence:** config/nginx.conf:35-38 (/uploads/ alias, autoindex on); overview: files saved as /uploads/2026/<roll number>-<course code>.pdf; IT office: assignments open if you guess the address
- **Why this rating:** Likelihood 5: already happened and is trivial. Impact 4: private student work and roll numbers exposed (not marks or money).
- **Fix:** Remove the nginx /uploads/ location and autoindex; serve files through the API with a check that the requester is the owner or the course faculty; use random file names.
- **Verify:** Open /uploads/ and a known file URL while logged out. Expected: 403/404. The owner can still download their file; another student cannot.

### R-07 (Critical, score 20): F9: backup.sh to bucket vidyanta-backups

- **Asset:** A1, A2, A3  |  **STRIDE:** I  |  **Likelihood 4 x Impact 5**
- **Threat:** Anyone who finds the bucket or a dump filename downloads the full database: student profiles, marks, fee records and password hashes.
- **Evidence:** config/backup.sh:5 (--acl-public); backup.sh:6 (old dumps kept forever)
- **Why this rating:** Likelihood 4: public read, predictable names, kept forever. Impact 5: all personal data including minors, plus hashes that are cheap to crack (BCRYPT_COST=8, app.env.example:13).
- **Fix:** Make bucket and objects private; remove the public ACL from all existing dumps; delete old dumps; treat the DB password and user passwords as exposed and rotate them.
- **Verify:** Request an old dump URL from a private browser window. Expected: access denied (403), no download.

### R-10 (High, score 16): Portal API port 3000 (bypasses nginx, F1/F2)

- **Asset:** A1, A2, A3  |  **STRIDE:** S  |  **Likelihood 4 x Impact 4**
- **Threat:** Attacker connects directly to port 3000 and skips nginx, so protections placed in nginx (rate limits, IP restrictions, size limits) do not apply.
- **Evidence:** config/ufw-status.txt rule [4] (3000 from Anywhere, 'testing, June 2026'); docker-compose.yml:7 (3000:3000 published); app.env.example:5 (HOST=0.0.0.0)
- **Why this rating:** Likelihood 4: open since June, no login needed to reach it. Impact 4: defeats other fixes, including the admin IP restriction.
- **Fix:** Change the mapping to 127.0.0.1:3000:3000 (nginx proxies to 127.0.0.1:3000, nginx.conf:31); delete ufw rule 4.
- **Verify:** From outside the server, port 3000 is closed. The portal still works through nginx.

### R-12 (High, score 16): F4: Redis sessions / browser cookie (also F1 over plain HTTP)

- **Asset:** A1, A2  |  **STRIDE:** S  |  **Likelihood 4 x Impact 4**
- **Threat:** An attacker takes over a logged-in session: with a stolen logged-in laptop (sessions last 30 days), by reading the cookie on plain HTTP (no Secure flag), through a malicious website that sends requests with the user's cookie (SameSite none, CORS open), or by using the guessable default session secret.
- **Evidence:** config/app.env.example:9 (SESSION_TTL_DAYS=30); :10 (COOKIE_SECURE=false); :11 (COOKIE_SAMESITE=none); :12 (CORS_ORIGIN=*); :8 (SESSION_SECRET=change-me); config/nginx.conf:4-13 and :6 (HTTP on port 80, redirect still a TODO); overview: faculty laptop stolen in October with the portal still logged in
- **Why this rating:** Likelihood 4: the stolen laptop case already happened and the other paths are easy on shared networks. Impact 4: marks and student data read or changed under a faculty or student identity. Merged from four weaknesses; rating follows the most likely one. Whether the app has its own CSRF protection is not visible in these files (assumption).
- **Fix:** Session lifetime 1 day (shorter idle timeout for faculty and admin); let IT end a user's sessions; COOKIE_SECURE=true; SameSite=Lax; CORS_ORIGIN set to the portal domain; new random SESSION_SECRET; redirect port 80 to HTTPS; add HSTS.
- **Verify:** A session older than the limit is rejected. After IT ends a user's sessions the old cookie goes to login. http:// returns 301. Cookie shows Secure and SameSite=Lax. A request from another origin is blocked. Old cookies stop working after the secret change.

## 8. Hardening plan

14 controls in priority order (risk score first, effort second). Full table with where, exact changes, verification and expected result: `hardening-plan.xlsx`.

| Priority | Control | Risk IDs | Effort |
|---|---|---|---|
| 1 | Close API and DB ports | R-04, R-10 | S |
| 2 | Replace the DB password | R-04, R-07 | S |
| 3 | Make backups private | R-07 | S |
| 4 | Harden admin login | R-06 | L |
| 5 | Uploads behind login, PDF/DOCX only | R-05, R-09 | L |
| 6 | Safer sessions, cookies, HTTPS | R-12 | M |
| 7 | Harden SSH | R-13 | M |
| 8 | Remove the Docker socket | R-08 | M |
| 9 | Verify PayRail webhook signatures | R-03 | M |
| 10 | Log logins and admin actions; keep logs 90 days | R-02 | M |
| 11 | Test a backup restore | R-15 | M |
| 12 | Update packages and base image | R-14 | L |
| 13 | Limit request size and rate | R-11 | M |
| 14 | Production mode without error details | R-01 | S |

Effort: S up to 1.5 hours, M 2 to 3 hours, L 5 hours or more. Estimated total about 38.5 hours, inside the 40-hour budget (hours are estimates, not measured).

**Safe delivery during exams.** Config-only fixes (priorities 1 to 3, 10, 11, 14) come first. Changes that can break logins or uploads (4 to 9, 12, 13) need a test window outside exam hours, a saved copy of each file before editing, and a rollback step: restore the saved file and restart. Priority 12 (packages and base image) goes last and can be reduced if time runs short. Keep a second SSH session open while changing SSH.

## 9. Not doing before exams

- Moving to a second server, managed database or failover: too large and risky for three weeks.
- Rewriting login or the application: fix the settings and gaps above instead.
- Paid tools or a web application firewall: out of scope (free tools only).
- Wi-Fi, email servers, PayRail and MailDrift systems: out of scope.

## 10. Assumptions and limits

- Line numbers were counted from the config snapshots as supplied; re-check against the originals.
- Scales (Likelihood and Impact meanings) are my own wording of 1 to 5; scores use the Critical, High, Medium, Low bands above.
- Not verified: real SSH password strength (R-13), exploitable package versions (R-14, needs `npm audit`), and whether the app has its own CSRF protection (R-12).
- Hour estimates are not measured.
- A3 is taken to mean the account office's fee records.

## 11. Files in this repository

| File | Content |
|---|---|
| `diagram/` | Threat-model diagram (PNG, SVG, Mermaid source) |
| `vidyanta-risk-register.xlsx` | Full risk register, top 10, STRIDE coverage |
| `vidyanta-risk-register.xlsx` | Prioritized hardening checklist |
| `report/threat-model.md` | This document |