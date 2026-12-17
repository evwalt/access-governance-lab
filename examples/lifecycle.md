# Lifecycle

Findings: 4

| Rule | Subject | Detail | Controls | Evidence |
| --- | --- | --- | --- | --- |
| retained-prior-role | alex@dept.example | entra_groups: 20000000-0000-4000-8000-000000000001, ad_groups: Case-Workers | AC-2; AC-6; 164.308(a)(4) | HR CHG-1002, employee E001 |
| enabled-leaver | bea@dept.example | An effective leaver is still enabled. | AC-2; AC-6; 164.308(a)(4) | HR CHG-1003, employee E002 |
| inactive-90-days | gio@dept.example | Last successful sign-in was at least 90 days ago. | AC-2; AC-6; 164.308(a)(4) | 2026-07-17T18:00:00Z |
| orphan | orphan@dept.example | No HR record. | AC-2; AC-6; 164.308(a)(4) | Accounts employee X001 |
