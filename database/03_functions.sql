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
