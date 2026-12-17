# Monitoring

Findings: 6

| Rule | Subject | Detail | Controls | Evidence |
| --- | --- | --- | --- | --- |
| disabled-account-signin | bea@dept.example | Successful sign-in after disablement or departure. | AU-6; 164.312(b); AC-2 | SIGN-D1 |
| disabled-account-signin | state-only@dept.example | Successful sign-in after disablement or departure. | AU-6; 164.312(b); AC-2 | SIGN-D5 |
| mfa-fatigue | alex@dept.example | 3 MFA denials followed by a successful push. | AU-6; 164.312(b); IA-2 | SIGN-M0, SIGN-M1, SIGN-M2, SIGN-M3 |
| impossible-travel | eli@dept.example | 8498 km in 0.50 hours. | AU-6; 164.312(b) | SIGN-V1, SIGN-V2 |
| password-spray | 198.51.100.20 | 5 users failed password checks in the 2026-10-15T08:00:00+00:00 window. | AU-6; 164.312(b); IA-2 | SIGN-S1, SIGN-S2, SIGN-S3, SIGN-S4, SIGN-S5 |
| unapproved-role-add | admin-alex@dept.example | admin-dev@dept.example assigned User Administrator without a matching approval. | AU-6; 164.312(b); AC-2; AC-6 | AUD-02 |
