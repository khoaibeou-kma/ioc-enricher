# Security policy

## Reporting a vulnerability

Use the repository's **Security → Report a vulnerability** flow if private reporting is enabled. Otherwise, contact a maintainer through a private channel. Include the affected version, impact and reproduction steps with credentials and sensitive indicators removed. Keep reports with sensitive details out of public issues.

## If a credential is exposed

1. Revoke the exposed key immediately in VirusTotal or AbuseIPDB, then issue a replacement and update your environment or secret manager.
2. Review provider activity for unexpected use and identify affected logs, exports and repository copies. If the file was cloud-synced, review shared links and version history with the storage administrator.
3. Remove the exposed value from files and clean the Git history after revocation. Coordinate any history rewrite with collaborators, and request removal of cached public copies when appropriate.
4. Stage the corrected files and run `python scripts/check_secrets.py` and the pre-commit hooks.
