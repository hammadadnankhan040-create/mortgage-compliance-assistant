-- ============================================================
-- 02_rls.sql  ·  Row-level security
-- RLS is ON and FORCED for every table. The app (authenticated
-- role) can SELECT only what it owns; it can never INSERT /
-- UPDATE / DELETE directly — those go through the functions in
-- 03_functions.sql. Admins read everything.
-- ============================================================

alter table public.profiles   enable row level security;
alter table public.cases      enable row level security;
alter table public.documents  enable row level security;
alter table public.audit_log  enable row level security;

alter table public.profiles   force row level security;
alter table public.cases      force row level security;
alter table public.documents  force row level security;
alter table public.audit_log  force row level security;

-- ---------- profiles ----------------------------------------
-- A user can read their own profile; an admin can read all.
drop policy if exists profiles_read on public.profiles;
create policy profiles_read on public.profiles
  for select to authenticated
  using ( id = auth.uid() or public.is_admin() );

-- ---------- cases -------------------------------------------
-- A user sees only their own cases; an admin sees all.
drop policy if exists cases_read on public.cases;
create policy cases_read on public.cases
  for select to authenticated
  using ( owner = auth.uid() or public.is_admin() );

-- ---------- documents ---------------------------------------
-- Visible only if you can see the parent case.
drop policy if exists documents_read on public.documents;
create policy documents_read on public.documents
  for select to authenticated
  using ( public.owns_case(case_id) );

-- ---------- audit_log ---------------------------------------
-- Admin-only read. Writes happen through audit() (definer).
drop policy if exists audit_read on public.audit_log;
create policy audit_read on public.audit_log
  for select to authenticated
  using ( public.is_admin() );

-- No INSERT / UPDATE / DELETE policies exist for the authenticated
-- role anywhere. That is deliberate: the client cannot write.
