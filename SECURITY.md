# Security policy

AgentShield is preparing its first release candidate. The published repository should identify supported versions once maintainers have approved and tagged a release.

## Report a vulnerability privately

In the canonical GitHub repository, open **Security and quality** → **Advisories** → **Report a vulnerability** when private vulnerability reporting is enabled. Maintainers must enable and verify that channel before publication. If the button is unavailable, contact the maintainer through an established private channel for the repository. Keep the disclosure out of public issues and pull requests. [GitHub private reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

Include the affected version or commit, affected component, prerequisites, observed impact, and sanitized evidence. Describe the authority and data involved using synthetic identifiers. Remove credentials, session cookies, private endpoints, customer records, and unredacted logs or payloads.

Test only environments you own or where you have explicit authorization. Coordinate disclosure privately with maintainers. After a fix is verified, maintainers can publish a GitHub security advisory with affected versions and mitigation steps. [Repository security advisories](https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/repository-security-advisories)

## Operator references

- [Threat model and trust boundaries](docs/THREAT_MODEL.md)
- [Deployment, credential rotation and recovery](docs/STARTUP_INSTRUCTIONS.md)
- [Release validation and limitations](docs/FINAL_PROJECT_REPORT.md)
