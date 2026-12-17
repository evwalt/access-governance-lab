# Data access

Findings: 4

| Rule | Subject | Detail | Controls | Evidence |
| --- | --- | --- | --- | --- |
| broad-sensitive-acl | \\files.dept.example\records\Health | DEPT\Domain Users has inherited ReadAndExecute. | AC-6; AU-6; 164.312(a)(1); 164.312(b) | DEPT\Domain Users |
| outside-owning-group | guest@dept.example | \\files.dept.example\records\Health\October | AC-6; AU-6; 164.312(a)(1); 164.312(b) | FILE-04 |
| labeled-permission-change | alex@dept.example | \\files.dept.example\records\Health | AC-6; AU-6; 164.312(a)(1); 164.312(b) | FILE-06 |
| unusual-bulk-read | alex@dept.example | 67 sensitive files read versus a 20-file daily baseline. | AC-6; AU-6; 164.312(a)(1); 164.312(b) | 2026-10-15 |
