\set ON_ERROR_STOP on
INSERT INTO tenants (id, name, slug, status, tier, settings, created_at, updated_at)
VALUES (gen_random_uuid(), 'Phase 17 recovery fixture', 'fixture-phase17-restore',
        'ACTIVE', 'ENTERPRISE', '{}'::jsonb, now(), now());
