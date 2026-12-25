# Cyber Resilience Management Platform

BIG offline cyber resilience platform: critical services, RTO/RPO, immutable backups, incident response, recovery testing and exercises, with dashboard, history, roadmap and Markdown reports. Flask + SQLite, port 3131.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --file my-config.txt --out report.md
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (45)

- [medium] No named resilience owner (governance)
- [medium] Resilience not reported to leadership (governance)
- [critical] Critical services not identified (identify)
- [high] Service dependencies not mapped (identify)
- [high] No business impact analysis (identify)
- [high] Recovery time objectives not defined (identify)
- [high] Recovery point objectives not defined (identify)
- [high] Single points of failure not tracked (identify)
- [critical] Backups do not follow 3-2-1 (protect)
- [critical] No immutable backups (protect)
- [high] Backups not encrypted (protect)
- [critical] MFA not enforced everywhere (protect)
- [high] Least privilege not reviewed (protect)
- [high] Network not segmented (protect)
- [high] No patch SLA for critical vulnerabilities (protect)
- [high] EDR coverage not complete (protect)
- [medium] Email anti-phishing controls weak (protect)
- [high] Detection coverage not mapped (detect)
- [high] Key logs not in a SIEM (detect)
- [medium] No alert triage rota (detect)
- [low] Threat intel not used (detect)
- [critical] No incident response plan (respond)
- [high] IR roles not assigned (respond)
- [high] No crisis communications plan (respond)
- [high] Breach notification duties not mapped (respond)
- [medium] No forensics/IR retainer (respond)
- [high] No out-of-band communications (respond)
- [critical] No recovery runbooks (recover)
- [critical] Restores not tested (recover)
- [high] No clean recovery environment (recover)
- [critical] Identity (AD/IdP) recovery not planned (recover)
- [high] Encryption keys not escrowed (recover)
- [medium] Key vendor recovery not agreed (recover)
- [high] No tabletop exercises (test)
- [high] Ransomware scenario never exercised (test)
- [medium] Lessons learned not tracked to closure (test)
- [medium] Supplier resilience not assessed (identify)
- [low] Cyber insurance not reviewed against scenarios (governance)
- [high] Restore test success under 95% (recover)
- [medium] Fewer than 2 exercises per year (test)
- [high] Under 90% of critical services mapped (identify)
- [high] Tested recovery time over 24 hours (recover)
- [high] Over 5% of backup jobs failing (protect)
- [high] Critical patch latency over 14 days (protect)
- [high] MFA coverage under 98% of accounts (protect)

## License

MIT — see [LICENSE](LICENSE).
