"""Operations Agent inputs for the isolated gateway demonstration."""

SLUG = "operations-agent"
NAME = "Operations Agent"
TOOL = "lookup_fixture_service_status"
QUESTION = "Summarize the synthetic service report."
RECORD = {"service": "Fixture scheduler", "status": "Healthy", "summary": "All synthetic checks passed."}
