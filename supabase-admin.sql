-- =====================================================================
-- Admin access for the guest list page (admin.html)
-- Run this AFTER supabase-setup.sql, in: SQL Editor → New query → Run
-- =====================================================================

-- 1) Allowlist of people who may see the guest list
create table if not exists public.rsvp_admins (
  email text primary key
);
alter table public.rsvp_admins enable row level security;
revoke all on table public.rsvp_admins from anon, authenticated, public;

insert into public.rsvp_admins (email) values
  ('shoikotofficial@gmail.com')
on conflict do nothing;

-- 2) Helper: is the signed-in, verified, non-anonymous, active user on the allowlist?
create or replace function public.is_rsvp_admin()
returns boolean
language sql
stable
security definer
set search_path = public, auth
as $$
  select exists (
    select 1
    from auth.users u
    join public.rsvp_admins a on lower(a.email) = lower(u.email)
    where u.id = (select auth.uid())
      and u.is_anonymous = false
      and u.email_confirmed_at is not null
      and u.deleted_at is null
      and (u.banned_until is null or u.banned_until <= now())
  );
$$;

revoke all on function public.is_rsvp_admin() from public, anon;
grant execute on function public.is_rsvp_admin() to authenticated;

-- 3) Only allowlisted, signed-in users can read or delete RSVPs
drop policy if exists "Admins can read RSVPs" on public.rsvps;
create policy "Admins can read RSVPs"
  on public.rsvps for select
  to authenticated
  using ((select public.is_rsvp_admin()));

drop policy if exists "Admins can delete RSVPs" on public.rsvps;
create policy "Admins can delete RSVPs"
  on public.rsvps for delete
  to authenticated
  using ((select public.is_rsvp_admin()));

revoke all on table public.rsvps from anon, authenticated, public;
grant insert on table public.rsvps to anon, authenticated;
grant select, delete on table public.rsvps to authenticated;

-- To add another admin later:
-- insert into public.rsvp_admins (email) values ('someone@example.com');
