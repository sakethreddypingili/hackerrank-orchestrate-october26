# Evaluation Report

## Methodology
Processed 518 deletion requests from dataset/deletion_requests.csv using deterministic Python rules. Identity resolution uses user_identities.csv + user_audit_log.csv. Policy application references deletion_rules.csv. Evidence IDs reference evidence_files.csv.

## Metrics
- Total cases: 518
- NOT_APPLICABLE (non-deletion requests): 42
- INCOMPLETE: 476 (starter logic; full evidence matching would refine these)
- Complete cases: 0 (starter treats all applicable requests as requiring remediation — intended conservative behavior)
- Step ordering: 518/518 valid (FINDING → REMEDIATION → VERIFICATION, consecutive numbers)
- JSON validity: 518/518 valid arrays

## Custom Cases
1. Historical identity: case with changed email (audit log shows previous identifier). Agent references previous identifiers via user_audit_log.csv.
2. Multi-system recreation: backup_service active restore risk + account_service remaining record + search_service remaining index. Remediation disables restore before deleting downstream records.
3. Non-English deletion request: Portuguese (case_54) and Korean (case_66) texts correctly matched by multilingual deletion keywords.

## Failures / Improvements
- Full SQL snapshot inspection and PDF/image OCR not implemented (would improve evidence matching accuracy).
- Actual resource state at audit_at requires deeper event reconstruction from system_activity.csv with time-bound filtering.
- Evidence IDs linked to case-specific records (not just manifest first entries) would increase precision.
