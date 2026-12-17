# Privileged

Findings: 5

| Rule | Subject | Detail | Controls | Evidence |
| --- | --- | --- | --- | --- |
| permanent-active-admin | admin-alex@dept.example | User Administrator | AC-2; AC-6 | Entra directory role / Identity operations / User Administrator |
| expired-role-access | admin-lee@dept.example | Assignment for Backup Operators ended 2026-10-10. | AC-2; AC-6 | AD protected group / Directory operations / Backup Operators |
| admin-without-resistant-mfa | admin-alex@dept.example | No phishing-resistant method is registered. | IA-2 | Authentication methods: admin-alex@dept.example |
| daily-use-admin | admin-alex@dept.example | Privileged account also serves as a daily-use mailbox. | AC-6 | Privileged account register: admin-alex@dept.example |
| sod-conflict | E001 | User Administrator + Audit log administrator | AC-5 | Privileged register and business roles: E001 |
