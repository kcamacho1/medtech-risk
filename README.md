# MedTech Risk Dashboard v2

Medical-device cyber risk and remediation workflow with a synthetic asset inventory. **[Live browser demo](https://kcamacho1.github.io/medtech-risk/)**.

## What is implemented

| Phase | Implementation |
|---|---|
| 2 | Persistent SQLite inventory and status history; browser demo uses local storage |
| 3 | Automated risk monitoring every 60 seconds, persisted active alerts and run history, manual checks |
| 4 | Server-enforced viewer/analyst/admin roles, scrypt password hashing, expiring hashed sessions, audit trail, request protection and automated regression tests |

## Run the local database and API
Python 3.10+; no external packages. Clone this repository and enter the directory. Set up your own accounts (no default password):

```sh
python app.py --create-user key-admin --role admin
python app.py --create-user analyst --role analyst
python app.py --create-user reader --role viewer
python app.py
```

You'll be prompted privately for a password of at least 12 characters for each account. Open http://localhost:8102, sign in in the Access and storage section, and explore the synthetic data. The database defaults to `~/.medtech-risk.sqlite3`, outside the repository; a different external file can be selected with `--db /path/to/db.sqlite3`. Use the same external path with account creation and server commands. The local server binds exclusively to loopback.

| Role | Inventory | Change status | Run monitor | Add asset / audit trail |
|---|---|---|---|---|
| Viewer | Read | No | No | No |
| Analyst | Read | Yes | Yes | No |
| Admin | Read | Yes | Yes | Yes |

The login endpoint issues an HttpOnly, SameSite=Strict cookie; the database stores a hash of the random session token, not the token. Sessions expire after an hour. Passwords are individually salted and scrypt-hashed. Local HTTP is intentional for the loopback-only lab; never deploy this unmodified to the public internet. The public Pages demo explicitly does not offer actual authentication, shared SQLite or role enforcement and stores synthetic status updates locally in the browser.

## Monitoring and audit
The monitor recomputes record-based risk rules every minute while the local server runs. Alerts flag unresolved high/critical records and end-of-support assets; the lifecycle alert remains even after an assessment is verified. Run history is bounded to 100 checks. No medical equipment is contacted, scanned, patched or reconfigured. To run a single check:

```sh
python app.py --monitor-once
```

The administrator can add synthetic MD- identifiers and inspect the audit trail of record creation and status changes. CSV export and priority filtering are available in both modes. Risk = clinical criticality + network exposure + lifecycle + vulnerability signal; this is an illustrative model, not a validated clinical assessment.

## Verify
```sh
python app.py --test
```

9 automated tests use temporary databases and cover persistence, risk scoring, authentication, actual HTTP role denial and logout, audit, monitoring, duplicate assets, request security, and file non-exposure. GitHub Actions runs Python tests and JS syntax validation. Test data never uses real clinical records.

## Scope
This is a portfolio engineering lab, not a hospital system or clinical decision tool. Do not enter patient data, confidential inventory, credentials other than local lab accounts, or employer details. Actual deployments require approved security/clinical governance, TLS, enterprise identity, backup, monitoring, threat modeling and independent security review.
