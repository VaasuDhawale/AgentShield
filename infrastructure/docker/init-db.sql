-- ==============================================================================
-- AgentShield PostgreSQL Initialization Script
-- The container bootstrap role runs this script once against the configured database.
-- ==============================================================================

\set ON_ERROR_STOP on
\getenv app_password AGENTSHIELD_APP_DB_PASSWORD
\getenv migrator_password AGENTSHIELD_MIGRATOR_DB_PASSWORD
\set backup_password ''
\getenv backup_password AGENTSHIELD_BACKUP_DB_PASSWORD
SELECT length(:'backup_password') >= 16 AS enable_backup_role \gset

BEGIN;

CREATE ROLE agentshield_app WITH LOGIN PASSWORD :'app_password'
    NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE agentshield_migrator WITH LOGIN PASSWORD :'migrator_password'
    NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Grant schema privileges
GRANT USAGE, CREATE ON SCHEMA public TO agentshield_migrator;
GRANT USAGE ON SCHEMA public TO agentshield_app;

-- Default privileges: Any tables created by migrator grant DML to application role
ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO agentshield_app;

ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO agentshield_app;

\if :enable_backup_role
CREATE ROLE agentshield_backup WITH LOGIN PASSWORD :'backup_password'
    NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT USAGE ON SCHEMA public TO agentshield_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
    GRANT SELECT ON TABLES TO agentshield_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
    GRANT SELECT ON SEQUENCES TO agentshield_backup;
\endif

COMMIT;
