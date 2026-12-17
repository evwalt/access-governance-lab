# Break-glass accounts

1. Maintain two cloud-only emergency Global Administrator accounts under dual custody. Use phishing-resistant credentials independent of normal admin authentication, with separate custody and recovery paths.
2. Document the identity IDs, owner, approval, and reason for each exclusion. The lab exempts the pair from MFA and device policies for modern recovery flows and retains the legacy protocol block. Validate the designated recovery flow when policies change.
3. Alert on any sign-in or credential change. The incident commander authorizes each use, and the operator records purpose, time, actions, and closure in the incident.
4. Exercise both accounts at least every 90 days from designated secure workstations. Confirm alert delivery and custody, and review continued need and exclusions after each use.
