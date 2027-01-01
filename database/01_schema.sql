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
