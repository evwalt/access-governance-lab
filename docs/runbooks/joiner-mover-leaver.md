# Joiner, mover, and leaver

1. HR records the stable employee ID, effective UTC date, job code, and employment event. The manager and entitlement owner approve the request and record the change ticket.
2. Identity operations generates the latest plan and reviews it against the HR record. Confirm that the account source, identity match, effective time, and managed scope are correct.
3. For a joiner, create the account in AD for synced users or in Entra for cloud-only users. Assign groups and the approved license, and track SaaS role assignment with the app owner.
4. For a mover, remove obsolete managed assignments and grant those authorized by the new job code. Check for conflicting duties and review retained exceptions with their owners.
5. For a leaver, disable the authoritative identity, revoke sessions, and remove managed entitlements. Ask the app owner to invalidate local sessions and apply records retention instructions before mailbox or license changes.
6. Wait for synchronization and obtain refreshed exports. Verify account state, license and memberships, and SaaS entitlement removal. Record the final evidence and close the ticket after reconciliation.
