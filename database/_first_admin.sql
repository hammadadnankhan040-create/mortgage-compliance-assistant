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
