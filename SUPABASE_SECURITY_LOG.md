# Supabase security changes log

This file records the Supabase SQL changes and checks discussed in this chat.
It is a **record, not a migration**: do not run the whole file as a script.
The status below is based on results shared in chat, not a fresh database check.

## Changes reported as run

### Removed table and sequence access from the API roles

The following transaction was run in the Supabase SQL Editor:

```sql
BEGIN;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public
  FROM anon, authenticated;

REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public
  FROM anon, authenticated;

REVOKE USAGE ON SCHEMA public
  FROM anon, authenticated;

COMMIT;
```

The later permission check reported that `anon` and `authenticated` had
`0` SELECT, INSERT, UPDATE, and DELETE privileges across the 103 public tables
checked. A schema-usage check still returned `true` for both roles; that result
alone does not grant table read/write access.

### Changed defaults for objects created by `postgres`

These commands were run successfully:

```sql
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM anon, authenticated;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM anon, authenticated;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM anon, authenticated;
```

These affect future objects created by `postgres`; they do not change
permissions on existing objects.

## Attempt reported as unsuccessful

Changing default privileges for `supabase_admin` failed with
`permission denied to change default privileges`. Treat those defaults as
unchanged. Do not retry by assuming or bypassing that role.

## Read-only checks reported

- 103 public tables were reported with RLS disabled and no policies found in
  the policy query.
- Before the table/sequence revokes, `anon` and `authenticated` were reported
  as having CRUD access to all 103 checked tables.
- A function-permission query returned 10 public functions. All showed
  `security_definer = false`, `fixed_settings = null`, and EXECUTE permission
  for both `anon` and `authenticated`.
- Supabase Advisor showed 10 mutable-search-path warnings, 2 duplicate-index
  warnings, and 124 unindexed-foreign-key suggestions. These are Advisor
  findings, not proof of an exploit or an application error.

## Changes reported as run

The following transaction was run successfully in the Supabase SQL Editor.
The screenshot showed “Success. No rows returned,” which is expected for
`REVOKE` commands:

```sql
REVOKE EXECUTE ON FUNCTION
  public.create_notification_for_project(integer, text, integer, text, integer, text)
  FROM PUBLIC, anon, authenticated;

REVOKE EXECUTE ON FUNCTION
  public.mark_notification_read(integer, text, integer)
  FROM PUBLIC, anon, authenticated;

REVOKE EXECUTE ON FUNCTION
  public.mark_all_notifications_read_for_recipient(text, integer)
  FROM PUBLIC, anon, authenticated;
```

The app source checked in this chat did not call these RPC functions directly.
The screenshot confirms the commands ran, but the effective permissions should
still be verified with `has_function_privilege`. The first function,
`create_notification_for_project`, was checked afterward and returned
`false` for both `anon` and `authenticated`. The other two functions have not
yet been verified.

## Application authorization work

Project-membership checks were added in the workspace backend after routes
were found that did not consistently check project membership. The Client
membership check was also corrected because Clients are linked through
`projects.client_id`, not `assignments_view`.

These are code changes, not Supabase SQL changes. The chat did not confirm
whether they have been deployed to Render.

## Important context

The app appears to send browser requests to its Node.js backend, which connects
to PostgreSQL using `DATABASE_URL`. The actual Render database role has not
been confirmed. RLS has not been enabled; do not enable it globally without
designing and testing policies that work with the app's custom JWT login.
