# Exposure

Findings: 7

| Rule | Subject | Detail | Controls | Evidence |
| --- | --- | --- | --- | --- |
| password-never-expires | svc-case | Indicator present for CN=svc-case,OU=Service,DC=dept,DC=example. | IA-2 | CN=svc-case,OU=Service,DC=dept,DC=example |
| kerberoastable-user | svc-case | Indicator present for CN=svc-case,OU=Service,DC=dept,DC=example. | AC-6; IA-2 | CN=svc-case,OU=Service,DC=dept,DC=example |
| unconstrained-delegation | svc-case | Indicator present for CN=svc-case,OU=Service,DC=dept,DC=example. | AC-6 | CN=svc-case,OU=Service,DC=dept,DC=example |
| stale-privileged-account | old-backup | Replicated LastLogonDate is at least 90 days old for CN=old-backup,OU=Admins,DC=dept,DC=example. | AC-2; AC-6 | CN=old-backup,OU=Admins,DC=dept,DC=example |
| orphaned-admincount | former-admin | Indicator present for CN=former-admin,OU=Staff,DC=dept,DC=example. | AC-6 | CN=former-admin,OU=Staff,DC=dept,DC=example |
| password-not-required | legacy-user | Indicator present for CN=legacy-user,OU=Staff,DC=dept,DC=example. | IA-2 | CN=legacy-user,OU=Staff,DC=dept,DC=example |
| pre-windows-2000-member | legacy-user | Indicator present for CN=legacy-user,OU=Staff,DC=dept,DC=example. | AC-6 | CN=legacy-user,OU=Staff,DC=dept,DC=example |
