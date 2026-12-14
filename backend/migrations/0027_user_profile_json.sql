-- Migrate legacy name columns to profile_data JSON (if an older 0026 draft was applied).

CREATE SCHEMA IF NOT EXISTS auth;

ALTER TABLE auth.users
    ADD COLUMN IF NOT EXISTS profile_data JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE auth.tenants
    ADD COLUMN IF NOT EXISTS user_profile_schema JSONB NOT NULL DEFAULT '[
        {"key":"last_name","label":"Фамилия","field_type":"string","required":true,"visible":true,"manager_fills":true},
        {"key":"first_name","label":"Имя","field_type":"string","required":true,"visible":true,"manager_fills":true},
        {"key":"middle_name","label":"Отчество","field_type":"string","required":false,"visible":true,"manager_fills":true}
    ]'::jsonb;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'auth' AND table_name = 'users' AND column_name = 'first_name'
    ) THEN
        UPDATE auth.users
        SET profile_data = COALESCE(profile_data, '{}'::jsonb)
            || jsonb_strip_nulls(jsonb_build_object(
                'last_name', last_name,
                'first_name', first_name,
                'middle_name', middle_name
            ))
        WHERE (last_name IS NOT NULL OR first_name IS NOT NULL OR middle_name IS NOT NULL)
          AND profile_data = '{}'::jsonb;

        ALTER TABLE auth.users DROP COLUMN IF EXISTS first_name;
        ALTER TABLE auth.users DROP COLUMN IF EXISTS last_name;
        ALTER TABLE auth.users DROP COLUMN IF EXISTS middle_name;
    END IF;
END $$;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'auth' AND table_name = 'user_invitations' AND column_name = 'first_name'
    ) THEN
        UPDATE auth.user_invitations
        SET profile_data = COALESCE(profile_data, '{}'::jsonb)
            || jsonb_strip_nulls(jsonb_build_object(
                'last_name', last_name,
                'first_name', first_name,
                'middle_name', middle_name
            ))
        WHERE (last_name IS NOT NULL OR first_name IS NOT NULL OR middle_name IS NOT NULL)
          AND profile_data = '{}'::jsonb;

        ALTER TABLE auth.user_invitations DROP COLUMN IF EXISTS first_name;
        ALTER TABLE auth.user_invitations DROP COLUMN IF EXISTS last_name;
        ALTER TABLE auth.user_invitations DROP COLUMN IF EXISTS middle_name;
    END IF;
END $$;

ALTER TABLE auth.user_invitations
    ADD COLUMN IF NOT EXISTS profile_data JSONB NOT NULL DEFAULT '{}'::jsonb;
