-- AUTO-GENERATED: run this whole file in the Supabase SQL editor for a new project.
-- 01→04 concatenated, then the first-admin seed. Edit the admin password in the seed block.
-- No storage bucket: documents are read on-device and never uploaded; only results are stored.

-- ===================== 01_schema.sql =====================
-- ============================================================
-- 01_schema.sql  ·  Mortgage Compliance Assistant
-- Tables, helpers, and the security spine.
-- Pattern mirrors the Alif app: RLS forced on every table,
-- the app role gets SELECT only, every write goes through a
-- SECURITY DEFINER function that checks role + ownership.
-- ============================================================

create extension if not exists pgcrypto;      -- crypt(), gen_salt(), gen_random_uuid()

-- ---------- profiles: one row per user -----------------------
-- role is 'admin' or 'user'. There is no third role.
-- must_change_password forces a password change at first sign-in.
create table if not exists public.profiles (
  id                   uuid primary key references auth.users(id) on delete cascade,
  login                text unique not null,
  full_name            text,
  role                 text not null default 'user' check (role in ('admin','user')),
  active               boolean not null default true,
  must_change_password boolean not null default true,
  created_at           timestamptz not null default now()
);

-- ---------- cases: one mortgage case, owned by one user ------
create table if not exists public.cases (
  id             uuid primary key default gen_random_uuid(),
  owner          uuid not null references public.profiles(id) on delete cascade,
  client_name    text not null default '',
  mortgage_type  text not null default 'regulated'
                   check (mortgage_type in ('regulated','non_regulated')),
  income         numeric default 0,
  property_value numeric default 0,
  deposit        numeric default 0,
  term_years     integer default 25,
  -- extra inputs (expenditure, secondary income, property details) as one JSON blob
  inputs         jsonb not null default '{}'::jsonb,
  -- the generated compliance report (verdicts, scenarios, cross-doc flags)
  report         jsonb,
  status         text not null default 'open' check (status in ('open','archived')),
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);
create index if not exists cases_owner_idx on public.cases(owner);

-- ---------- documents: uploaded files + their analysis -------
create table if not exists public.documents (
  id         uuid primary key default gen_random_uuid(),
  case_id    uuid not null references public.cases(id) on delete cascade,
  doc_type   text not null,            -- id_doc, bank_statements, payslips, ...
  file_name  text not null,
  file_path  text not null,            -- path inside the private 'docs' storage bucket
  result     jsonb,                    -- the AI analysis (key_data, flags, summary...)
  status     text not null default 'queued'
               check (status in ('queued','analysing','done','error')),
  created_at timestamptz not null default now()
);
create index if not exists documents_case_idx on public.documents(case_id);

-- ---------- append-only audit log ---------------------------
create table if not exists public.audit_log (
  id         bigint generated always as identity primary key,
  actor      uuid,
  action     text not null,
  detail     jsonb,
  at         timestamptz not null default now()
);

-- ============================================================
-- Helper functions (all with a pinned search_path)
-- ============================================================

-- my_role(): the caller's role, or null if not signed in / no profile
create or replace function public.my_role()
returns text language sql stable security definer set search_path = public, auth as $$
  select role from public.profiles where id = auth.uid() and active;
$$;

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public, auth as $$
  select coalesce(public.my_role() = 'admin', false);
$$;

-- require_admin(): raise if caller is not an active admin
create or replace function public.require_admin()
returns void language plpgsql stable security definer set search_path = public, auth as $$
begin
  if not public.is_admin() then
    raise exception 'admin only';
  end if;
end;
$$;

-- owns_case(): true if caller owns the case, or is admin
create or replace function public.owns_case(p_case uuid)
returns boolean language sql stable security definer set search_path = public, auth as $$
  select public.is_admin()
      or exists (select 1 from public.cases c where c.id = p_case and c.owner = auth.uid());
$$;

create or replace function public.audit(p_action text, p_detail jsonb default '{}'::jsonb)
returns void language sql security definer set search_path = public, auth as $$
  insert into public.audit_log(actor, action, detail) values (auth.uid(), p_action, p_detail);
$$;

-- ===================== 02_rls.sql =====================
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

-- ===================== 03_functions.sql =====================
-- ============================================================
-- 03_functions.sql  ·  All writes (SECURITY DEFINER)
-- Every function checks role/ownership, pins search_path, and
-- is granted only to 'authenticated' (revoked from public/anon).
-- ============================================================

-- ------------------------------------------------------------
-- USER MANAGEMENT  (admin only)
-- Users are created by writing directly to auth.users /
-- auth.identities, same pattern as the Alif app. Login is a
-- username; the auth email is '<login>@mortgageapp.local'.
-- NOTE: this touches Supabase internal auth tables — re-check
-- if Supabase changes them.
-- ------------------------------------------------------------

create or replace function public._make_user(
  p_login text, p_password text, p_full_name text, p_role text default 'user'
) returns uuid
language plpgsql security definer set search_path = public, auth, extensions as $$
declare
  uid   uuid := gen_random_uuid();
  mail  text := lower(p_login) || '@mortgageapp.local';
begin
  perform public.require_admin();
  if p_role not in ('admin','user') then raise exception 'bad role'; end if;
  if exists (select 1 from public.profiles where login = lower(p_login)) then
    raise exception 'login already exists';
  end if;

  insert into auth.users (
    instance_id, id, aud, role, email, encrypted_password,
    email_confirmed_at, created_at, updated_at,
    raw_app_meta_data, raw_user_meta_data,
    -- GoTrue scans these into non-null strings; they must be '' not NULL,
    -- or sign-in fails with "converting NULL to string is unsupported".
    confirmation_token, recovery_token, email_change_token_new, email_change,
    email_change_token_current, phone_change, phone_change_token, reauthentication_token
  ) values (
    '00000000-0000-0000-0000-000000000000', uid, 'authenticated', 'authenticated',
    mail, crypt(p_password, gen_salt('bf')),
    now(), now(), now(),
    '{"provider":"email","providers":["email"]}'::jsonb, '{}'::jsonb,
    '', '', '', '', '', '', '', ''
  );

  insert into auth.identities (
    provider_id, user_id, identity_data, provider,
    last_sign_in_at, created_at, updated_at
  ) values (
    uid::text, uid,
    jsonb_build_object('sub', uid::text, 'email', mail, 'email_verified', true),
    'email', now(), now(), now()
  );

  insert into public.profiles(id, login, full_name, role, active, must_change_password)
  values (uid, lower(p_login), p_full_name, p_role, true, true);

  perform public.audit('user.create', jsonb_build_object('login', lower(p_login), 'role', p_role));
  return uid;
end;
$$;

-- Admin resets a user's password; forces a change at next sign-in.
create or replace function public.admin_reset_password(p_user uuid, p_password text)
returns void
language plpgsql security definer set search_path = public, auth, extensions as $$
begin
  perform public.require_admin();
  update auth.users
     set encrypted_password = crypt(p_password, gen_salt('bf')), updated_at = now()
   where id = p_user;
  update public.profiles set must_change_password = true where id = p_user;
  perform public.audit('user.reset_password', jsonb_build_object('user', p_user));
end;
$$;

-- A user changes their own password (clears the must-change flag).
create or replace function public.change_my_password(p_password text)
returns void
language plpgsql security definer set search_path = public, auth, extensions as $$
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  if length(p_password) < 8 then raise exception 'password too short'; end if;
  update auth.users
     set encrypted_password = crypt(p_password, gen_salt('bf')), updated_at = now()
   where id = auth.uid();
  update public.profiles set must_change_password = false where id = auth.uid();
end;
$$;

create or replace function public.admin_set_active(p_user uuid, p_active boolean)
returns void
language plpgsql security definer set search_path = public, auth as $$
begin
  perform public.require_admin();
  update public.profiles set active = p_active where id = p_user;
  perform public.audit('user.set_active', jsonb_build_object('user', p_user, 'active', p_active));
end;
$$;

create or replace function public.admin_update_user(p_user uuid, p_full_name text, p_role text)
returns void
language plpgsql security definer set search_path = public, auth as $$
begin
  perform public.require_admin();
  if p_role not in ('admin','user') then raise exception 'bad role'; end if;
  update public.profiles set full_name = p_full_name, role = p_role where id = p_user;
end;
$$;

-- Admin list of all users (the People page).
create or replace function public.admin_list_users()
returns table(id uuid, login text, full_name text, role text, active boolean,
              must_change_password boolean, cases bigint, created_at timestamptz)
language sql security definer set search_path = public, auth as $$
  select p.id, p.login, p.full_name, p.role, p.active, p.must_change_password,
         (select count(*) from public.cases c where c.owner = p.id) as cases,
         p.created_at
    from public.profiles p
   where public.is_admin()
   order by p.created_at;
$$;

-- whoami: the signed-in user's own profile (used at boot).
create or replace function public.whoami()
returns table(id uuid, login text, full_name text, role text, must_change_password boolean)
language sql security definer set search_path = public, auth as $$
  select id, login, full_name, role, must_change_password
    from public.profiles where id = auth.uid() and active;
$$;

-- ------------------------------------------------------------
-- CASES
-- ------------------------------------------------------------

create or replace function public.create_case(p_client_name text, p_mortgage_type text)
returns uuid
language plpgsql security definer set search_path = public, auth as $$
declare cid uuid;
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  if p_mortgage_type not in ('regulated','non_regulated') then raise exception 'bad type'; end if;
  insert into public.cases(owner, client_name, mortgage_type)
  values (auth.uid(), coalesce(p_client_name,''), p_mortgage_type)
  returning id into cid;
  return cid;
end;
$$;

-- Save the case inputs (figures, expenditure, property details).
create or replace function public.save_case(
  p_case uuid, p_client_name text, p_mortgage_type text,
  p_income numeric, p_property_value numeric, p_deposit numeric,
  p_term_years integer, p_inputs jsonb
) returns void
language plpgsql security definer set search_path = public, auth as $$
begin
  if not public.owns_case(p_case) then raise exception 'no access to this case'; end if;
  update public.cases set
    client_name   = coalesce(p_client_name, client_name),
    mortgage_type = coalesce(p_mortgage_type, mortgage_type),
    income = p_income, property_value = p_property_value, deposit = p_deposit,
    term_years = coalesce(p_term_years, term_years),
    inputs = coalesce(p_inputs, inputs),
    updated_at = now()
  where id = p_case;
end;
$$;

-- Store the generated report blob.
create or replace function public.save_report(p_case uuid, p_report jsonb)
returns void
language plpgsql security definer set search_path = public, auth as $$
begin
  if not public.owns_case(p_case) then raise exception 'no access to this case'; end if;
  update public.cases set report = p_report, updated_at = now() where id = p_case;
end;
$$;

create or replace function public.delete_case(p_case uuid)
returns void
language plpgsql security definer set search_path = public, auth as $$
begin
  if not public.owns_case(p_case) then raise exception 'no access to this case'; end if;
  delete from public.cases where id = p_case;   -- documents cascade
end;
$$;

-- List the caller's cases (admin sees all), newest first.
create or replace function public.my_cases()
returns table(id uuid, client_name text, mortgage_type text,
              owner_login text, recommendation text,
              doc_count bigint, created_at timestamptz, updated_at timestamptz)
language sql security definer set search_path = public, auth as $$
  select c.id, c.client_name, c.mortgage_type,
         pr.login as owner_login,
         (c.report->>'recommendation') as recommendation,
         (select count(*) from public.documents d where d.case_id = c.id) as doc_count,
         c.created_at, c.updated_at
    from public.cases c
    join public.profiles pr on pr.id = c.owner
   where (c.owner = auth.uid() or public.is_admin()) and c.status = 'open'
   order by c.updated_at desc;
$$;

-- Full case screen: the case row + its documents.
create or replace function public.case_screen(p_case uuid)
returns jsonb
language sql security definer set search_path = public, auth as $$
  select case when not public.owns_case(p_case) then null else
    jsonb_build_object(
      'case', (select to_jsonb(c) from public.cases c where c.id = p_case),
      'documents', coalesce((
        select jsonb_agg(to_jsonb(d) order by d.created_at)
          from public.documents d where d.case_id = p_case), '[]'::jsonb)
    )
  end;
$$;

-- ------------------------------------------------------------
-- DOCUMENTS
-- ------------------------------------------------------------

-- Register an uploaded file (after the client has put it in Storage).
create or replace function public.add_document(
  p_case uuid, p_doc_type text, p_file_name text, p_file_path text
) returns uuid
language plpgsql security definer set search_path = public, auth as $$
declare did uuid;
begin
  if not public.owns_case(p_case) then raise exception 'no access to this case'; end if;
  insert into public.documents(case_id, doc_type, file_name, file_path, status)
  values (p_case, p_doc_type, p_file_name, p_file_path, 'queued')
  returning id into did;
  return did;
end;
$$;

-- Store the analysis result for a document.
create or replace function public.set_document_result(
  p_doc uuid, p_result jsonb, p_status text
) returns void
language plpgsql security definer set search_path = public, auth as $$
declare cid uuid;
begin
  select case_id into cid from public.documents where id = p_doc;
  if cid is null or not public.owns_case(cid) then raise exception 'no access'; end if;
  update public.documents
     set result = p_result,
         status = coalesce(p_status, status)
   where id = p_doc;
end;
$$;

create or replace function public.delete_document(p_doc uuid)
returns void
language plpgsql security definer set search_path = public, auth as $$
declare cid uuid;
begin
  select case_id into cid from public.documents where id = p_doc;
  if cid is null or not public.owns_case(cid) then raise exception 'no access'; end if;
  delete from public.documents where id = p_doc;
end;
$$;

-- ============================================================
-- GRANTS: revoke from public/anon, grant to authenticated only
-- ============================================================
do $$
declare fn text;
begin
  for fn in
    select format('%I(%s)', p.proname, pg_get_function_identity_arguments(p.oid))
      from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public'
       and p.proname in (
         '_make_user','admin_reset_password','change_my_password','admin_set_active',
         'admin_update_user','admin_list_users','whoami','create_case','save_case',
         'save_report','delete_case','my_cases','case_screen','add_document',
         'set_document_result','delete_document','my_role','is_admin','owns_case')
  loop
    execute format('revoke all on function public.%s from public, anon;', fn);
    execute format('grant execute on function public.%s to authenticated;', fn);
  end loop;
end $$;

-- ===================== 04_tighten_grants.sql =====================
-- ============================================================
-- 04_tighten_grants.sql  ·  lock down internal helpers
-- These are only ever called from other SECURITY DEFINER
-- functions (which run as the owner), so the client needs no
-- EXECUTE on them. Prevents anon/auth from calling them directly
-- (e.g. spamming audit()).
-- ============================================================
revoke all on function public.audit(text, jsonb)   from public, anon, authenticated;
revoke all on function public.require_admin()       from public, anon, authenticated;
revoke all on function public.my_role()             from public, anon, authenticated;
revoke all on function public.is_admin()            from public, anon, authenticated;
revoke all on function public.owns_case(uuid)       from public, anon, authenticated;

-- ===================== _first_admin.sql =====================
-- ============================================================
-- _first_admin.sql  ·  run ONCE after the schema, to create the
-- very first admin. CHANGE the login and password below first.
-- After signing in you'll be forced to set a new password.
-- ============================================================
do $$
declare uid uuid := gen_random_uuid();
declare mail text := 'admin@mortgageapp.local';
begin
  if exists (select 1 from public.profiles where login='admin') then
    raise notice 'admin already exists, skipping'; return;
  end if;
  insert into auth.users (instance_id,id,aud,role,email,encrypted_password,
    email_confirmed_at,created_at,updated_at,raw_app_meta_data,raw_user_meta_data,
    -- these must be '' not NULL or GoTrue sign-in fails
    confirmation_token,recovery_token,email_change_token_new,email_change,
    email_change_token_current,phone_change,phone_change_token,reauthentication_token)
  values ('00000000-0000-0000-0000-000000000000',uid,'authenticated','authenticated',
    mail, crypt('ChangeMe-8chars!', gen_salt('bf')), now(),now(),now(),
    '{"provider":"email","providers":["email"]}'::jsonb,'{}'::jsonb,
    '','','','','','','','');
  insert into auth.identities (provider_id,user_id,identity_data,provider,last_sign_in_at,created_at,updated_at)
  values (uid::text,uid,jsonb_build_object('sub',uid::text,'email',mail,'email_verified',true),'email',now(),now(),now());
  insert into public.profiles(id,login,full_name,role,active,must_change_password)
  values (uid,'admin','Administrator','admin',true,true);
end $$;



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


-- ============================================================
-- 06_auth_null_tokens.sql  ·  fix GoTrue sign-in
-- Users inserted directly into auth.users (the seed and
-- _make_user) left the token columns NULL. This project's GoTrue
-- refuses to scan NULL into a string, so EVERY sign-in failed with
-- 500 "Database error querying schema"
-- ("converting NULL to string is unsupported").
-- Fix: those columns must be '' not NULL.
--   (1) backfill any existing rows;
--   (2) patch _make_user so new users get '' (the seed in
--       _first_admin.sql / SETUP was patched in the same change).
-- ============================================================

-- (1) backfill existing users
update auth.users set
  confirmation_token          = coalesce(confirmation_token, ''),
  recovery_token              = coalesce(recovery_token, ''),
  email_change_token_new      = coalesce(email_change_token_new, ''),
  email_change                = coalesce(email_change, ''),
  email_change_token_current  = coalesce(email_change_token_current, ''),
  phone_change                = coalesce(phone_change, ''),
  phone_change_token          = coalesce(phone_change_token, ''),
  reauthentication_token      = coalesce(reauthentication_token, ''),
  email_change_confirm_status = coalesce(email_change_confirm_status, 0)
where confirmation_token is null
   or recovery_token is null
   or email_change_token_new is null
   or email_change is null
   or email_change_token_current is null
   or phone_change is null
   or phone_change_token is null
   or reauthentication_token is null
   or email_change_confirm_status is null;

-- (2) patch _make_user to set '' for the token columns
create or replace function public._make_user(
  p_login text, p_password text, p_full_name text, p_role text default 'user'
) returns uuid
language plpgsql security definer set search_path = public, auth, extensions as $$
declare
  uid   uuid := gen_random_uuid();
  mail  text := lower(p_login) || '@mortgageapp.local';
begin
  perform public.require_admin();
  if p_role not in ('admin','user') then raise exception 'bad role'; end if;
  if exists (select 1 from public.profiles where login = lower(p_login)) then
    raise exception 'login already exists';
  end if;
  insert into auth.users (
    instance_id, id, aud, role, email, encrypted_password,
    email_confirmed_at, created_at, updated_at, raw_app_meta_data, raw_user_meta_data,
    -- must be '' not NULL or GoTrue sign-in fails
    confirmation_token, recovery_token, email_change_token_new, email_change,
    email_change_token_current, phone_change, phone_change_token, reauthentication_token
  ) values (
    '00000000-0000-0000-0000-000000000000', uid, 'authenticated', 'authenticated',
    mail, crypt(p_password, gen_salt('bf')), now(), now(), now(),
    '{"provider":"email","providers":["email"]}'::jsonb, '{}'::jsonb,
    '', '', '', '', '', '', '', ''
  );
  insert into auth.identities (
    provider_id, user_id, identity_data, provider, last_sign_in_at, created_at, updated_at
  ) values (
    uid::text, uid,
    jsonb_build_object('sub', uid::text, 'email', mail, 'email_verified', true),
    'email', now(), now(), now()
  );
  insert into public.profiles(id, login, full_name, role, active, must_change_password)
  values (uid, lower(p_login), p_full_name, p_role, true, true);
  perform public.audit('user.create', jsonb_build_object('login', lower(p_login), 'role', p_role));
  return uid;
end;
$$;

revoke all on function public._make_user(text, text, text, text) from public, anon;
grant execute on function public._make_user(text, text, text, text) to authenticated;


-- ============================================================
-- 07_reg_updates.sql  ·  Regulatory updates feed
-- Stores the monthly digest of regulatory changes (FCA / gov.uk /
-- Bank of England) shown in-app under "Regulatory updates".
-- These are general (not per-user): every signed-in user may read.
-- Rows are written by the scheduled digest agent (via privileged
-- connector), not by the client.
-- ============================================================

create table if not exists public.reg_updates (
  id           bigint generated always as identity primary key,
  title        text not null,
  source       text,                -- e.g. 'FCA', 'gov.uk', 'Bank of England'
  summary      text,
  url          text,
  severity     text check (severity in ('HIGH','MEDIUM','LOW')),
  published_at date,
  created_at   timestamptz not null default now()
);

alter table public.reg_updates enable row level security;
alter table public.reg_updates force row level security;

-- Any signed-in user may read the feed (general regulatory info).
drop policy if exists reg_updates_read on public.reg_updates;
create policy reg_updates_read on public.reg_updates
  for select to authenticated using ( true );
-- No INSERT/UPDATE/DELETE policy for authenticated: the client cannot write.

create or replace function public.list_reg_updates()
returns setof public.reg_updates
language sql stable security definer set search_path = public, auth as $$
  select * from public.reg_updates
   order by published_at desc nulls last, created_at desc
   limit 100;
$$;

revoke all on function public.list_reg_updates() from public, anon;
grant execute on function public.list_reg_updates() to authenticated;


-- ============================================================
-- 08_app_settings.sql  ·  Admin-editable rule settings
-- Single-row jsonb of thresholds (income multiple, stress rate,
-- EDD trigger, age caps, BTL ICR, indicative rates). The client
-- reads via get_settings() and falls back to built-in DEFAULTS for
-- any missing key. Only admins can save (save_settings merges).
-- ============================================================

create table if not exists public.app_settings (
  id         smallint primary key default 1 check (id = 1),
  data       jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
insert into public.app_settings(id, data) values (1, '{}'::jsonb)
  on conflict (id) do nothing;

alter table public.app_settings enable row level security;
alter table public.app_settings force row level security;
-- No direct client policies: reads go through get_settings() (definer),
-- writes through save_settings() (definer, admin-checked).

create or replace function public.get_settings()
returns jsonb language sql stable security definer set search_path = public, auth as $$
  select coalesce((select data from public.app_settings where id = 1), '{}'::jsonb);
$$;

create or replace function public.save_settings(p_data jsonb)
returns jsonb language plpgsql security definer set search_path = public, auth as $$
declare result jsonb;
begin
  perform public.require_admin();
  insert into public.app_settings(id, data) values (1, coalesce(p_data, '{}'::jsonb))
  on conflict (id) do update
    set data = app_settings.data || excluded.data, updated_at = now()
  returning data into result;
  perform public.audit('settings.save', coalesce(p_data, '{}'::jsonb));
  return result;
end;
$$;

revoke all on function public.get_settings()          from public, anon;
revoke all on function public.save_settings(jsonb)     from public, anon;
grant execute on function public.get_settings()        to authenticated;
grant execute on function public.save_settings(jsonb)  to authenticated;
