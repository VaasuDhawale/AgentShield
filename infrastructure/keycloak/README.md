# Keycloak Realm Configuration & Role Mappings

This directory stores the declarative Keycloak realm export (`agentshield-realm.json`) used by the local development environment and production identity federation.

### Predefined Platform Roles:
- `SOC_ADMIN`: Full administrative control, policy authoring, tenant configuration.
- `SECURITY_OPERATOR`: Real-time threat triage, alert disposition, HITL approval execution.
- `AUDITOR`: Read-only access to tamper-evident audit logs and compliance reports.
- `AGENT_SERVICE`: Programmatic machine-to-machine service account role for AI agent gateway ingestion.
