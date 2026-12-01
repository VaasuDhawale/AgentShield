\set ON_ERROR_STOP on
\getenv fixture_marker PHASE16_INSTANCE_MARKER

CREATE SCHEMA phase16_qa;
CREATE TABLE phase16_qa.target_marker (marker text PRIMARY KEY);
INSERT INTO phase16_qa.target_marker (marker) VALUES (:'fixture_marker');
GRANT USAGE ON SCHEMA phase16_qa TO agentshield_migrator, agentshield_app;
GRANT SELECT ON phase16_qa.target_marker TO agentshield_migrator, agentshield_app;
