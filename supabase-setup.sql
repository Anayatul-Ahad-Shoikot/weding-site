-- =====================================================================
-- Initial Supabase setup for the wedding RSVP site (index.html)
-- Run this BEFORE supabase-admin.sql
-- =====================================================================

create table if not exists public.rsvps (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  name text not null check (char_length(trim(name)) between 1 and 120),
  phone text check (phone is null or char_length(phone) <= 30),
  side text not null check (side in ('bride', 'groom')),
  attending boolean not null,
  adults integer not null default 0 check (adults between 0 and 30),
  children integer not null default 0 check (children between 0 and 30),
  message text check (message is null or char_length(message) <= 1000),
  constraint rsvps_non_attending_zero_guests check (attending or (adults = 0 and children = 0))
);

create index if not exists rsvps_created_at_idx
  on public.rsvps (created_at desc);

alter table public.rsvps enable row level security;

-- Least-privilege Data API grants: guests may only INSERT; admins get SELECT/DELETE in supabase-admin.sql
revoke all on table public.rsvps from anon, authenticated, public;
grant insert on table public.rsvps to anon, authenticated;

drop policy if exists "Anyone can submit an RSVP" on public.rsvps;
create policy "Anyone can submit an RSVP"
  on public.rsvps for insert
  to anon, authenticated
  with check (char_length(trim(name)) between 1 and 120);

-- Private schema for IP-based anti-spam rate limiting (not exposed via Data API)
create schema if not exists private;
revoke all on schema private from anon, authenticated, public;

create table if not exists private.rsvp_rate_limits (
  id bigint generated always as identity primary key,
  ip inet not null,
  created_at timestamptz not null default now()
);

create index if not exists rsvp_rate_limits_ip_created_idx
  on private.rsvp_rate_limits (ip, created_at desc);

create or replace function private.enforce_rsvp_security()
returns trigger
language plpgsql
security definer
set search_path = public, private
as $$
declare
  hdrs jsonb;
  raw_ip text;
  client_ip inet;
  recent_count integer;
begin
  new.name := btrim(new.name);
  if new.phone is not null then
    new.phone := nullif(btrim(new.phone), '');
  end if;
  if new.message is not null then
    new.message := nullif(btrim(new.message), '');
  end if;

  if new.attending = false then
    new.adults := 0;
    new.children := 0;
  end if;

  begin
    hdrs := nullif(current_setting('request.headers', true), '')::jsonb;
    raw_ip := coalesce(
      nullif(btrim(hdrs ->> 'cf-connecting-ip'), ''),
      nullif(btrim(split_part(coalesce(hdrs ->> 'x-forwarded-for', ''), ',', 1)), ''),
      nullif(btrim(hdrs ->> 'x-real-ip'), '')
    );
    if raw_ip is not null then
      client_ip := raw_ip::inet;
    end if;
  exception when others then
    client_ip := null;
  end;

  if client_ip is not null then
    delete from private.rsvp_rate_limits
    where created_at < now() - interval '1 hour';

    select count(*) into recent_count
    from private.rsvp_rate_limits
    where ip = client_ip
      and created_at > now() - interval '10 minutes';

    if recent_count >= 10 then
      raise exception 'Too many RSVP submissions. Please wait a few minutes.'
        using errcode = '42501';
    end if;

    insert into private.rsvp_rate_limits (ip) values (client_ip);
  end if;

  return new;
end;
$$;

revoke all on function private.enforce_rsvp_security() from public, anon, authenticated;

drop trigger if exists trg_rsvps_security on public.rsvps;
create trigger trg_rsvps_security
  before insert on public.rsvps
  for each row
  execute function private.enforce_rsvp_security();
