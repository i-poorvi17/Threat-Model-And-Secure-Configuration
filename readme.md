# Vidyanta College Portal: Threat Model and Secure Configuration

Defensive security exercise on a **fictional** system. No real systems were scanned or tested. All work is based on the supplied description and config snapshots.

## Scenario
A college student portal on one rented server. Recent events: about 300 failed admin logins in one night, and a stolen faculty laptop that stayed logged in. Exams start in 3 weeks; one developer has about 40 hours.

## Files
| File | What it is |
|---|---|
| `diagram/` | Architecture diagram with trust boundaries and entry points |
| `vidyanta-risk-register.xlsx` | 15 risks (STRIDE, likelihood x impact), top 10, hardening plan |
| `report/threat-model.md` | Scope, assets, threats, priorities |

## Method
1. Diagrammed users, data, trust boundaries and external dependencies.
2. Listed threats per data flow using STRIDE.
3. Scored each risk: Likelihood (1-5) x Impact (1-5). Critical 20-25, High 12-16, Medium 6-10, Low 1-5.
4. Wrote a hardening plan ordered by risk reduced per hour, with verification and rollback steps.

## Key findings
- Public backup bucket (`backup.sh:5`)
- Database port 5432 open to the internet with a weak password
- `/uploads/` has no login and directory listing is on
- Admin login has no rate limit and no MFA
- PayRail webhook signature check is disabled

## Hardening plan
14 fixes, about 38.5 hours, listed in the "Hardening plan" sheet. Quick config fixes first; code changes and updates last, inside a test window.

## Assumptions
Line numbers come from the config snapshots as supplied. Package vulnerabilities were not verified with `npm audit`.