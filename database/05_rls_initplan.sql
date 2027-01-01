-- ============================================================
-- 05_rls_initplan.sql  ·  RLS performance fix
-- The `profiles_read` and `cases_read` policies called
-- `auth.uid()` directly, which Postgres re-evaluates once per
-- row. Wrapping it as `(select auth.uid())` makes it an InitPlan
-- evaluated once per query. Behaviour is identical; only faster
-- at scale. (documents_read / audit_read go through
-- owns_case()/is_admin() and are unaffected.)
-- Ref: Supabase linter 0003_auth_rls_initplan.
-- ============================================================

drop policy if exists profiles_read on public.profiles;
create policy profiles_read on public.profiles
  for select to authenticated
  using ( id = (select auth.uid()) or public.is_admin() );

drop policy if exists cases_read on public.cases;
create policy cases_read on public.cases
  for select to authenticated
  using ( owner = (select auth.uid()) or public.is_admin() );
