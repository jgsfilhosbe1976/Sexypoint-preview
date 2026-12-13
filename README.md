# SexyPoint platform

SexyPoint is an adults-only discovery platform for the Netherlands and Belgium. The public website is a responsive static frontend; account and data operations are handled by a separate Node.js API.

## Repository layout
- `index.html`: responsive public website and authenticated client/professional account area
- `control/index.html`: private Master panel
- `server/index.js`: production API for registration, authentication, profiles, booking requests and safety reports
- `server/schema.sql`: PostgreSQL schema
- `site-config.json`: launch markets and baseline requirements

## Services
- Render Static Site: public frontend and private `/control` route
- Supabase: Master authentication, phone MFA and platform data with row-level security
- Render Web Service: Node.js API for client and professional accounts
- Transactional email provider (Resend adapter): required for email verification

## Master access setup
1. Open the Supabase Dashboard for project `oiocqwrmnkquitkvqbnc`.
2. Create the owner's account under Authentication > Users. Do not enable public administrator registration.
3. In that user's trusted `app_metadata`, set `role` to `master_admin`. Never set this in editable `user_metadata`.
4. Configure an SMS provider under Authentication > Providers / Phone.
5. Visit `/control`, sign in with the owner's email and password, and enroll/verify the phone factor. The panel and database policies require `aal2` and the trusted `master_admin` role.
6. Keep the Supabase secret/service-role key out of the frontend. The browser uses only the project's publishable key; RLS is the security boundary for all data operations.

The Master account is not created by this repository and no credentials are committed. The owner account must be provisioned before the panel can be entered.

## Public routes
- `/control` -> Master panel
- `/admin` -> redirects to the public home page

## Production readiness
- Database and session secrets must be configured before API registration or sign-in can work.
- Email verification must be configured with a verified sender domain.
- Complete country-specific legal review, age/identity verification vendor setup, moderation and reporting operations, data retention and deletion workflows, incident response, backup/restore testing, and processor approval before launch.
- Test the production API, registration, login, profile publishing, booking requests, MFA and database access controls before opening the platform publicly.
