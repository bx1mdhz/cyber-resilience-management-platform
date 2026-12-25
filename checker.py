"""Cyber Resilience Management Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re
SEVERITY_POINTS={"critical":20,"high":12,"medium":6,"low":2,"info":0}
SEVERITY_ORDER={"critical":0,"high":1,"medium":2,"low":3,"info":4}
RULES=[{'id': 'resilience-owner', 'title': 'No named resilience owner', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'resilience_owner', 'values': ['no'], 'good': 'yes', 'fix': 'Name an owner for resilience across IT, security and operations.'}, {'id': 'board-reporting', 'title': 'Resilience not reported to leadership', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'board_reporting', 'values': ['no'], 'good': 'yes', 'fix': 'Report resilience metrics to leadership quarterly.'}, {'id': 'critical-services', 'title': 'Critical services not identified', 'severity': 'critical', 'category': 'identify', 'kind': 'eq', 'key': 'critical_services_identified', 'values': ['no'], 'good': 'yes', 'fix': 'List the services the business cannot run without.'}, {'id': 'dependency-map', 'title': 'Service dependencies not mapped', 'severity': 'high', 'category': 'identify', 'kind': 'eq', 'key': 'dependency_map', 'values': ['no'], 'good': 'yes', 'fix': 'Map apps, data, vendors and people each service needs.'}, {'id': 'impact-analysis', 'title': 'No business impact analysis', 'severity': 'high', 'category': 'identify', 'kind': 'eq', 'key': 'business_impact_analysis', 'values': ['no'], 'good': 'yes', 'fix': 'Run a BIA: impact over time for each critical service.'}, {'id': 'rto-defined', 'title': 'Recovery time objectives not defined', 'severity': 'high', 'category': 'identify', 'kind': 'eq', 'key': 'rto_defined', 'values': ['no'], 'good': 'yes', 'fix': 'Set an RTO per critical service.'}, {'id': 'rpo-defined', 'title': 'Recovery point objectives not defined', 'severity': 'high', 'category': 'identify', 'kind': 'eq', 'key': 'rpo_defined', 'values': ['no'], 'good': 'yes', 'fix': 'Set an RPO (max data loss) per critical service.'}, {'id': 'single-points', 'title': 'Single points of failure not tracked', 'severity': 'high', 'category': 'identify', 'kind': 'eq', 'key': 'single_points_tracked', 'values': ['no'], 'good': 'yes', 'fix': 'Track and remove single points of failure.'}, {'id': 'backup-321', 'title': 'Backups do not follow 3-2-1', 'severity': 'critical', 'category': 'protect', 'kind': 'eq', 'key': 'backup_321', 'values': ['no'], 'good': 'yes', 'fix': '3 copies, 2 media, 1 offsite/immutable.'}, {'id': 'immutable-backups', 'title': 'No immutable backups', 'severity': 'critical', 'category': 'protect', 'kind': 'eq', 'key': 'immutable_backups', 'values': ['no'], 'good': 'yes', 'fix': 'Make backups ransomware cannot delete or encrypt.'}, {'id': 'backup-encryption', 'title': 'Backups not encrypted', 'severity': 'high', 'category': 'protect', 'kind': 'eq', 'key': 'backup_encryption', 'values': ['no'], 'good': 'yes', 'fix': 'Encrypt backups in transit and at rest.'}, {'id': 'mfa-everywhere', 'title': 'MFA not enforced everywhere', 'severity': 'critical', 'category': 'protect', 'kind': 'eq', 'key': 'mfa_enforced', 'values': ['no'], 'good': 'yes', 'fix': 'Enforce MFA on email, VPN, cloud and admin access.'}, {'id': 'least-privilege', 'title': 'Least privilege not reviewed', 'severity': 'high', 'category': 'protect', 'kind': 'eq', 'key': 'least_privilege_review', 'values': ['no'], 'good': 'yes', 'fix': 'Review admin rights quarterly.'}, {'id': 'segmentation', 'title': 'Network not segmented', 'severity': 'high', 'category': 'protect', 'kind': 'eq', 'key': 'network_segmentation', 'values': ['no'], 'good': 'yes', 'fix': 'Segment so one compromise is not the whole company.'}, {'id': 'patch-sla', 'title': 'No patch SLA for critical vulnerabilities', 'severity': 'high', 'category': 'protect', 'kind': 'eq', 'key': 'patch_sla', 'values': ['no'], 'good': 'yes', 'fix': 'Patch criticals within days, and measure it.'}, {'id': 'edr-coverage', 'title': 'EDR coverage not complete', 'severity': 'high', 'category': 'protect', 'kind': 'eq', 'key': 'edr_complete', 'values': ['no'], 'good': 'yes', 'fix': 'Cover every endpoint and server with EDR.'}, {'id': 'email-security', 'title': 'Email anti-phishing controls weak', 'severity': 'medium', 'category': 'protect', 'kind': 'eq', 'key': 'email_security', 'values': ['no'], 'good': 'yes', 'fix': 'DMARC, anti-phishing and attachment detonation.'}, {'id': 'detection-coverage', 'title': 'Detection coverage not mapped', 'severity': 'high', 'category': 'detect', 'kind': 'eq', 'key': 'detection_coverage_mapped', 'values': ['no'], 'good': 'yes', 'fix': 'Map detections to ATT&CK and close gaps.'}, {'id': 'siem-logging', 'title': 'Key logs not in a SIEM', 'severity': 'high', 'category': 'detect', 'kind': 'eq', 'key': 'siem_logging', 'values': ['no'], 'good': 'yes', 'fix': 'Centralise identity, endpoint, cloud and network logs.'}, {'id': 'alert-triage', 'title': 'No alert triage rota', 'severity': 'medium', 'category': 'detect', 'kind': 'eq', 'key': 'alert_triage_rota', 'values': ['no'], 'good': 'yes', 'fix': 'Someone must own alerts, including weekends.'}, {'id': 'threat-intel', 'title': 'Threat intel not used', 'severity': 'low', 'category': 'detect', 'kind': 'eq', 'key': 'threat_intel_used', 'values': ['no'], 'good': 'yes', 'fix': 'Use intel to prioritise patching and hunting.'}, {'id': 'ir-plan', 'title': 'No incident response plan', 'severity': 'critical', 'category': 'respond', 'kind': 'eq', 'key': 'ir_plan', 'values': ['no'], 'good': 'yes', 'fix': 'Write, approve and print the IR plan.'}, {'id': 'ir-roles', 'title': 'IR roles not assigned', 'severity': 'high', 'category': 'respond', 'kind': 'eq', 'key': 'ir_roles_assigned', 'values': ['no'], 'good': 'yes', 'fix': 'Assign incident lead, comms, legal and technical roles.'}, {'id': 'comms-plan', 'title': 'No crisis communications plan', 'severity': 'high', 'category': 'respond', 'kind': 'eq', 'key': 'crisis_comms_plan', 'values': ['no'], 'good': 'yes', 'fix': 'Prepare customer, regulator and staff message templates.'}, {'id': 'legal-notification', 'title': 'Breach notification duties not mapped', 'severity': 'high', 'category': 'respond', 'kind': 'eq', 'key': 'notification_duties_mapped', 'values': ['no'], 'good': 'yes', 'fix': 'Know your 72-hour (or local) notification duties before an incident.'}, {'id': 'forensics-retainer', 'title': 'No forensics/IR retainer', 'severity': 'medium', 'category': 'respond', 'kind': 'eq', 'key': 'ir_retainer', 'values': ['no'], 'good': 'yes', 'fix': 'Retain help before you need it at 3 a.m.'}, {'id': 'out-of-band-comms', 'title': 'No out-of-band communications', 'severity': 'high', 'category': 'respond', 'kind': 'eq', 'key': 'out_of_band_comms', 'values': ['no'], 'good': 'yes', 'fix': 'Keep a contact tree that works if email/SSO is down.'}, {'id': 'recovery-runbooks', 'title': 'No recovery runbooks', 'severity': 'critical', 'category': 'recover', 'kind': 'eq', 'key': 'recovery_runbooks', 'values': ['no'], 'good': 'yes', 'fix': 'Step-by-step rebuild runbooks per critical service.'}, {'id': 'restore-tests', 'title': 'Restores not tested', 'severity': 'critical', 'category': 'recover', 'kind': 'eq', 'key': 'restore_tests', 'values': ['no'], 'good': 'yes', 'fix': 'Test full restores, not just backup job success.'}, {'id': 'clean-room', 'title': 'No clean recovery environment', 'severity': 'high', 'category': 'recover', 'kind': 'eq', 'key': 'clean_recovery_env', 'values': ['no'], 'good': 'yes', 'fix': 'Rebuild in an isolated clean environment first.'}, {'id': 'identity-recovery', 'title': 'Identity (AD/IdP) recovery not planned', 'severity': 'critical', 'category': 'recover', 'kind': 'eq', 'key': 'identity_recovery_plan', 'values': ['no'], 'good': 'yes', 'fix': 'Plan for rebuilding identity; everything depends on it.'}, {'id': 'key-escrow', 'title': 'Encryption keys not escrowed', 'severity': 'high', 'category': 'recover', 'kind': 'eq', 'key': 'key_escrow', 'values': ['no'], 'good': 'yes', 'fix': 'Escrow recovery keys offline with dual control.'}, {'id': 'vendor-recovery', 'title': 'Key vendor recovery not agreed', 'severity': 'medium', 'category': 'recover', 'kind': 'eq', 'key': 'vendor_recovery_agreed', 'values': ['no'], 'good': 'yes', 'fix': 'Agree recovery support/SLAs with critical vendors.'}, {'id': 'tabletop', 'title': 'No tabletop exercises', 'severity': 'high', 'category': 'test', 'kind': 'eq', 'key': 'tabletop_exercises', 'values': ['no'], 'good': 'yes', 'fix': 'Run tabletop exercises with leadership twice a year.'}, {'id': 'ransomware-exercise', 'title': 'Ransomware scenario never exercised', 'severity': 'high', 'category': 'test', 'kind': 'eq', 'key': 'ransomware_exercise', 'values': ['no'], 'good': 'yes', 'fix': 'Exercise a ransomware day: decisions, comms, recovery order.'}, {'id': 'lessons-learned', 'title': 'Lessons learned not tracked to closure', 'severity': 'medium', 'category': 'test', 'kind': 'eq', 'key': 'lessons_tracked', 'values': ['no'], 'good': 'yes', 'fix': 'Track every lesson to a finished fix.'}, {'id': 'supplier-resilience', 'title': 'Supplier resilience not assessed', 'severity': 'medium', 'category': 'identify', 'kind': 'eq', 'key': 'supplier_resilience_assessed', 'values': ['no'], 'good': 'yes', 'fix': "Assess critical suppliers' recovery ability."}, {'id': 'insurance-reviewed', 'title': 'Cyber insurance not reviewed against scenarios', 'severity': 'low', 'category': 'governance', 'kind': 'eq', 'key': 'insurance_reviewed', 'values': ['no'], 'good': 'yes', 'fix': 'Check cover matches your real scenarios and duties.'}, {'id': 'restore-success', 'title': 'Restore test success under 95%', 'severity': 'high', 'category': 'recover', 'kind': 'lt', 'key': 'restore_success_percent', 'values': ['95'], 'good': '99', 'fix': 'Fix failing restores until success is near 100%.'}, {'id': 'exercise-frequency', 'title': 'Fewer than 2 exercises per year', 'severity': 'medium', 'category': 'test', 'kind': 'lt', 'key': 'exercises_per_year', 'values': ['2'], 'good': '4', 'fix': 'Exercise at least quarterly in some form.'}, {'id': 'critical-mapped', 'title': 'Under 90% of critical services mapped', 'severity': 'high', 'category': 'identify', 'kind': 'lt', 'key': 'critical_services_mapped_percent', 'values': ['90'], 'good': '100', 'fix': 'Map every critical service end to end.'}, {'id': 'recovery-time', 'title': 'Tested recovery time over 24 hours', 'severity': 'high', 'category': 'recover', 'kind': 'gt', 'key': 'tested_recovery_hours', 'values': ['24'], 'good': '8', 'fix': 'Speed up recovery or reset honest RTOs.'}, {'id': 'backup-failures', 'title': 'Over 5% of backup jobs failing', 'severity': 'high', 'category': 'protect', 'kind': 'gt', 'key': 'backup_failure_percent', 'values': ['5'], 'good': '1', 'fix': 'Chase every failed backup job daily.'}, {'id': 'patch-latency', 'title': 'Critical patch latency over 14 days', 'severity': 'high', 'category': 'protect', 'kind': 'gt', 'key': 'critical_patch_days', 'values': ['14'], 'good': '5', 'fix': 'Patch criticals within a week.'}, {'id': 'mfa-coverage', 'title': 'MFA coverage under 98% of accounts', 'severity': 'high', 'category': 'protect', 'kind': 'lt', 'key': 'mfa_coverage_percent', 'values': ['98'], 'good': '100', 'fix': 'Close the last MFA gaps; attackers find them.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-","_")

def redact(text):
    if not text: return ""
    out=str(text)
    out=re.sub(r"(?i)\b(password|passwd|privatekey|private_key|presharedkey|secret|cookie|token|api_key|apikey|basic_auth_password|bearer_token|oauth2_client_secret)\b\s*[=:]\s*\S+",r"\1=[REDACTED]",out)
    out=re.sub(r"[A-Za-z0-9+/]{40,}={0,2}","[REDACTED]",out)
    return " ".join(out.split())[:220]

def parse(text):
    data={}
    for raw in (text or "").splitlines():
        line=raw.strip()
        if not line or line.startswith(("#",";")): continue
        if line.startswith("[") and line.endswith("]"): continue
        line=line.split(" #",1)[0].split(" ;",1)[0].strip()
        if "=" in line:
            k,v=line.split("=",1)
        elif ":" in line and "://" not in line:
            k,v=line.split(":",1)
        else:
            parts=line.split(None,1)
            k=parts[0]; v=parts[1] if len(parts)>1 else ""
        k=canon(k); v=v.strip().strip(",").strip('"').strip("'")
        if k: data.setdefault(k,[]).append(v)
    return data

def _num(v):
    m=re.search(r"-?\d+(\.\d+)?",str(v).replace(",",""))
    return float(m.group()) if m else None

def _triggered(rule,data):
    vals=data.get(canon(rule["key"]),[])
    kind=rule["kind"]; targets=[str(t).lower() for t in rule["values"]]
    if kind=="missing": return not vals
    if kind=="missing_or_empty": return (not vals) or all(not v.strip() for v in vals)
    if kind=="present": return bool(vals)
    if kind=="duplicate": return len(vals)>1
    if not vals: return False
    low=[v.lower().strip().strip('"').strip("'") for v in vals]
    if kind=="eq": return any(v in targets for v in low)
    if kind=="contains": return any(t in v for v in low for t in targets)
    if kind=="notin_contains": return not any(t in v for v in low for t in targets)
    if kind in ("lt","gt"):
        lim=float(targets[0])
        for v in vals:
            n=_num(v)
            if n is None: continue
            if kind=="lt" and n<lim: return True
            if kind=="gt" and n>lim: return True
        return False
    return False

def audit_text(text,name="Audit"):
    text=text or ""
    data=parse(text)
    findings=[]
    for rule in RULES:
        if _triggered(rule,data):
            vals=data.get(canon(rule["key"]),[])
            ev=f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id":rule["id"],"title":rule["title"],
                "severity":rule["severity"],"category":rule["category"],
                "fix":rule["fix"],"evidence":redact(ev)})
    if not text.strip():
        findings.append({"id":"empty-input","title":"Empty input","severity":"info",
            "category":"input","fix":"Paste a config / answers to audit.","evidence":""})
    findings.sort(key=lambda f:(SEVERITY_ORDER[f["severity"]],f["id"]))
    score=max(0,100-sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade="A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"
    cats={}
    for rule in RULES: cats.setdefault(rule["category"],{"total":0,"failed":0})
    for rule in RULES: cats[rule["category"]]["total"]+=1
    for f in findings:
        if f["category"] in cats: cats[f["category"]]["failed"]+=1
    for c in cats.values():
        c["score"]=round(100*(c["total"]-c["failed"])/c["total"]) if c["total"] else 100
    return {"name":name or "Audit","score":score,"grade":grade,
             "findings":findings,"categories":cats,
             "summary":{"keys_found":len(data),"rules_checked":len(RULES),
                         "findings":len(findings)}}
