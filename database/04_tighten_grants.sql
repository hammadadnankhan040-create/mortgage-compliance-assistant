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
