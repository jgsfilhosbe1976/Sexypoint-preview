# SexyPoint platform

SexyPoint is an adults-only discovery platform for the Netherlands and Belgium. The public website remains a static site; the account and data layer is a separate Node.js API.

## Repository layout
- `index.html`: public site and client account interface
- `control.html`: private Master panel, served only through `/control`
- `workflow.html`: booking workflow preview
- `server/index.js`: API, legacy client/professional authentication and data routes
- `server/schema.sql`: legacy API PostgreSQL schema
- `site-config.json`: launch markets and baseline requirements

## Services
- Render Static Site: public frontend and `/control` route
- Supabase project: Master authentication, phone MFA and platform data with RLS
- Render Web Service: legacy client/professional API (kept separate from Master access)
- Transactional email provider (Resend adapter currently): required for email verification

## Master access setup
1. Open the Supabase Dashboard for project `oiocqwrmnkquitkvqbnc`.
2. Create the owner's account under Authentication > Users. Do not enable public administrator registration.
3. In that user's trusted `app_metadata`, set `role` to `master_admin`. Never set this in editable `user_metadata`.
4. Configure an SMS provider under Authentication > Providers / Phone. Supabase Phone MFA uses the configured phone messaging provider.
5. Visit `/control`, sign in with the owner's email and password, and enroll/verify the phone factor. The panel and database policies require `aal2` and the trusted `master_admin` role.
6. Keep the Supabase secret/service-role key out of the frontend. The browser uses only the project's publishable key; RLS is the security boundary for all data operations.

The Master account is not created by this repository and no credentials are committed. The initial Supabase project has no Auth users yet; the owner account must be provisioned before the panel can be entered.

## Public routes
- `/control` -> Master panel
- `/admin` -> redirects to the public home page; the old demo panel is removed

## Security notes
- Master authorization is checked using Supabase `app_metadata.role = master_admin`.
- Master RLS authorization also requires JWT `aal = aal2` (verified MFA).
- SMS delivery depends on the SMS provider being configured in Supabase Auth.
- Do not expose service-role/secret keys in static frontend code.
- Complete country-specific legal review, age/identity verification vendor setup, moderation and reporting operations, data retention and deletion workflows, incident response, backup/restore testing, and processor approval before launch.
