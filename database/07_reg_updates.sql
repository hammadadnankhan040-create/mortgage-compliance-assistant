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
