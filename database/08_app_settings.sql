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
