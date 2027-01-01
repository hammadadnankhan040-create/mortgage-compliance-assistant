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
