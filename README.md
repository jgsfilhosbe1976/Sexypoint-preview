# SexyPoint platform

SexyPoint is an adults-only discovery platform for the Netherlands and Belgium. The responsive static website and the Node.js API use one central Render PostgreSQL database.

## Architecture
- Render Static Site: public website and private `/control` Master panel
- Render Web Service: Node.js API for authentication, accounts, profiles, booking requests and moderation
- Render PostgreSQL: single source of truth for all platform records
- Resend: transactional email for account verification and Master one-time sign-in codes

## Repository layout
- `index.html`: responsive public website and client/professional account area
- `control/index.html`: private Master panel, authenticated through the PostgreSQL-backed API
- `server/index.js`: API routes
- `server/schema.sql`: PostgreSQL schema and migrations
- `server/create-admin.js`: one-time Master account provisioning utility
- `site-config.json`: launch markets and baseline requirements

## Required API environment variables
- `DATABASE_URL`: Render PostgreSQL internal connection string
- `SESSION_SECRET`: long, random secret used to sign sessions
- `APP_ORIGIN`: exact public website origin allowed by CORS
- `NODE_ENV=production`
- `RESEND_API_KEY`: Resend API key
- `EMAIL_FROM`: verified sender address in Resend

## Master account setup
The Master account is a PostgreSQL `users` row with role `admin`. Public admin registration is disabled. Provision it once using the Render Shell or a one-off command with `ADMIN_EMAIL`, `ADMIN_PASSWORD` (at least 16 characters), and optional `ADMIN_NAME`, then run `npm run admin:create`. Do not put credentials in source control or chat.

Master sign-in uses password plus a short-lived one-time code delivered to the registered email address. The Master panel calls only the Node.js API; it no longer connects directly to Supabase.

## API scripts
- `npm start`: start the API and apply the SQL schema
- `npm run db:check`: verify PostgreSQL connectivity and schema
- `npm run admin:create`: create the initial Master account

## Production readiness
Before public launch, complete independent age and identity assurance, country-specific legal review, GDPR privacy notice and data-subject workflows, human moderation and reporting operations, data retention and deletion, secure account recovery, backups and restore drills, rate-limit review, load testing, and end-to-end testing of registration, email verification, login, profile publishing, bookings and Master controls. Keep the platform closed to public registrations until the email sender and all required controls have been verified.
