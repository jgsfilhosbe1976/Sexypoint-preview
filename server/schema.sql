CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  full_name TEXT NOT NULL,
  date_of_birth DATE,
  phone TEXT,
  country_code CHAR(2) NOT NULL,
  city TEXT NOT NULL,
  professional_details JSONB NOT NULL DEFAULT '{}'::jsonb,
  role TEXT NOT NULL CHECK (role IN ('client','professional','moderator','admin')),
  status TEXT NOT NULL DEFAULT 'pending_email' CHECK (status IN ('pending_email','pending_verification','active','suspended','closed')),
  email_verified_at TIMESTAMPTZ,
  age_verified_at TIMESTAMPTZ,
  identity_verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS email_verification_tokens (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS profiles (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  display_name TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('women','men','trans','other')),
  appearance TEXT,
  country_code CHAR(2) NOT NULL,
  city TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending_verification' CHECK (status IN ('draft','pending_verification','pending_review','published','rejected','suspended')),
  is_online BOOLEAN NOT NULL DEFAULT FALSE,
  moderation_notes TEXT,
  approved_by BIGINT REFERENCES users(id),
  approved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS profiles_public_idx ON profiles(status, country_code, city);
CREATE TABLE IF NOT EXISTS consent_records (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  document_version TEXT NOT NULL,
  consent_type TEXT NOT NULL,
  accepted BOOLEAN NOT NULL,
  ip_hash TEXT,
  user_agent TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS booking_requests (
  id BIGSERIAL PRIMARY KEY,
  client_id BIGINT NOT NULL REFERENCES users(id),
  profile_id BIGINT NOT NULL REFERENCES profiles(id),
  requested_at TIMESTAMPTZ NOT NULL,
  duration_hours SMALLINT NOT NULL CHECK (duration_hours BETWEEN 1 AND 12),
  message TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'requested' CHECK (status IN ('requested','accepted','rejected','cancelled','completed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS booking_client_idx ON booking_requests(client_id, created_at DESC);
CREATE INDEX IF NOT EXISTS booking_profile_idx ON booking_requests(profile_id, requested_at);
CREATE TABLE IF NOT EXISTS safety_reports (
  id BIGSERIAL PRIMARY KEY,
  reporter_id BIGINT REFERENCES users(id),
  profile_id BIGINT REFERENCES profiles(id),
  booking_id BIGINT REFERENCES booking_requests(id),
  reason TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','reviewing','resolved','dismissed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at TIMESTAMPTZ,
  resolved_by BIGINT REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS audit_events (
  id BIGSERIAL PRIMARY KEY,
  actor_id BIGINT REFERENCES users(id),
  event_type TEXT NOT NULL,
  entity_type TEXT,
  entity_id BIGINT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users ALTER COLUMN date_of_birth DROP NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS professional_details JSONB NOT NULL DEFAULT '{}'::jsonb;


CREATE TABLE IF NOT EXISTS admin_login_codes (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS admin_login_codes_user_idx ON admin_login_codes(user_id, expires_at);


ALTER TABLE profiles ADD COLUMN IF NOT EXISTS appearance TEXT;
ALTER TABLE profiles DROP CONSTRAINT IF EXISTS profiles_appearance_check;
ALTER TABLE profiles ADD CONSTRAINT profiles_appearance_check CHECK (appearance IS NULL OR appearance IN ('blonde','brunette','redhead','black','asian'));
CREATE INDEX IF NOT EXISTS profiles_appearance_idx ON profiles(appearance);


-- Expand the account model to four independent account categories.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('client','professional','moderator','admin'));


-- Owner-issued, single-use moderator invitations (24-hour validity).
CREATE TABLE IF NOT EXISTS moderator_invitations (
  id BIGSERIAL PRIMARY KEY,
  email TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  invited_by BIGINT NOT NULL REFERENCES users(id),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS moderator_invitations_active_idx
  ON moderator_invitations(email, expires_at)
  WHERE consumed_at IS NULL AND revoked_at IS NULL;
