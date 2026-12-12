# SexyPoint platform

SexyPoint is an adults-only discovery platform for the Netherlands and Belgium. The public website remains a static site; the account and data layer is a separate Node.js API.

## Repository layout
- `index.html`: public site and client account interface
- `admin.html`: administrator interface preview
- `workflow.html`: booking workflow preview
- `server/index.js`: API, authentication, account, profile, booking and moderation routes
- `server/schema.sql`: PostgreSQL schema
- `server/create-admin.js`: one-time initial administrator creation
- `site-config.json`: launch markets and baseline requirements

## Services
- Existing Render Static Site: public frontend
- Render Web Service `sexypoint-api`: Node.js API
- Render PostgreSQL: required before enabling live accounts and platform data
- Transactional email provider (Resend adapter currently): required for email verification
- Private object storage: still to be connected for profile images; identity documents must be handled by a specialist verification provider, not stored in the public site.

## API configuration
Set these environment variables on the API service:
- `DATABASE_URL`: private Render PostgreSQL connection string
- `SESSION_SECRET`: unique random secret of at least 32 bytes
- `APP_ORIGIN`: exact public website origin
- `RESEND_API_KEY`: transactional email API key
- `EMAIL_FROM`: sender address on a verified domain
- `NODE_ENV=production`
- `PGSSLMODE=require` when required by the database connection

The API exposes `/health`, `/api/config`, `/api/auth/register`, `/api/auth/verify-email`, `/api/auth/login`, `/api/auth/logout`, `/api/auth/me`, `/api/profiles`, `/api/bookings`, `/api/reports`, and protected `/api/admin/*` routes.

## Initial administrator
After the database is provisioned and the schema has been applied, run `npm run admin:create` with `DATABASE_URL`, `ADMIN_EMAIL`, and a unique `ADMIN_PASSWORD` (minimum 16 characters). Do not commit credentials or put them in source files.

## Current implementation boundary
The API and account interface are being connected in stages. Live registration remains disabled until PostgreSQL, a verified sender domain, and the required environment variables are configured. Profiles cannot be published until independent age and identity checks have been reviewed. Payment processing, profile image storage, automated identity verification, password recovery, and final legal documents are not yet connected. No real identity documents should be uploaded to this prototype.

## Security and launch requirements
Before accepting real users: complete country-specific legal review, privacy impact assessment, age/identity verification vendor setup, moderation and reporting operations, data retention and deletion workflows, incident response, backup/restore testing, and processor approval for the exact business model. Payment integration must not be enabled until the provider confirms in writing that the business category and platform activity are permitted.

## Local development
1. Copy `.env.example` to `.env` and set local values.
2. Install dependencies with `npm install`.
3. Start the API with `npm run dev`.
4. The frontend calls `https://sexypoint-api.onrender.com`; set the local API URL in the frontend when developing locally.
