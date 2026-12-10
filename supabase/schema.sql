-- HisabiPlus secure backend foundation for Supabase
-- Run in Supabase SQL Editor. Then create the first owner account and assign role=owner
-- manually from the trusted Supabase dashboard only. Never put service_role keys in the app.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null,
  role text not null default 'subscriber' check (role in ('owner','subscriber')),
  status text not null default 'pending' check (status in ('pending','active','suspended')),
  created_at timestamptz not null default now()
);

create table if not exists public.subscription_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  edition text not null check (edition in ('internet','shops')),
  amount numeric(14,2) not null check (amount >= 0),
  currency text not null check (currency in ('IQD','USD')),
  receipt_path text not null,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.licenses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  edition text not null check (edition in ('internet','shops')),
  license_code text not null unique default upper(encode(gen_random_bytes(12),'hex')),
  status text not null default 'active' check (status in ('active','suspended','revoked')),
  approved_request_id uuid references public.subscription_requests(id),
  created_at timestamptz not null default now()
);

create table if not exists public.subscription_prices (
  edition text primary key check (edition in ('internet','shops')),
  amount numeric(14,2) not null default 0 check (amount >= 0),
  currency text not null default 'IQD' check (currency in ('IQD','USD')),
  updated_at timestamptz not null default now()
);

insert into public.subscription_prices(edition) values ('internet'),('shops')
on conflict (edition) do nothing;

create or replace function public.is_owner()
returns boolean language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'owner' and p.status = 'active'
  );
$$;

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer
set search_path = public
as $
begin
  insert into public.profiles(id, display_name, role, status)
  values (new.id, coalesce(new.raw_user_meta_data->>'display_name', split_part(new.email,'@',1)), 'subscriber', 'pending')
  on conflict (id) do nothing;
  return new;
end;
$;

drop trigger if exists on_auth_user_created_hisabiplus on auth.users;
create trigger on_auth_user_created_hisabiplus
after insert on auth.users
for each row execute procedure public.handle_new_user();

alter table public.profiles enable row level security;
alter table public.subscription_requests enable row level security;
alter table public.licenses enable row level security;
alter table public.subscription_prices enable row level security;

drop policy if exists "profile read own or owner" on public.profiles;
create policy "profile read own or owner" on public.profiles
for select using (id = auth.uid() or public.is_owner());

drop policy if exists "profile owner update" on public.profiles;
create policy "profile owner update" on public.profiles
for update using (public.is_owner()) with check (public.is_owner());

drop policy if exists "request read own or owner" on public.subscription_requests;
create policy "request read own or owner" on public.subscription_requests
for select using (user_id = auth.uid() or public.is_owner());

drop policy if exists "subscriber submit request" on public.subscription_requests;
create policy "subscriber submit request" on public.subscription_requests
for insert with check (user_id = auth.uid() and status = 'pending' and reviewed_by is null and reviewed_at is null);

drop policy if exists "owner review request" on public.subscription_requests;
create policy "owner review request" on public.subscription_requests
for update using (public.is_owner()) with check (public.is_owner());

drop policy if exists "license read own or owner" on public.licenses;
create policy "license read own or owner" on public.licenses
for select using (user_id = auth.uid() or public.is_owner());

drop policy if exists "owner manage licenses" on public.licenses;
create policy "owner manage licenses" on public.licenses
for all using (public.is_owner()) with check (public.is_owner());

drop policy if exists "prices visible to authenticated" on public.subscription_prices;
create policy "prices visible to authenticated" on public.subscription_prices
for select to authenticated using (true);

drop policy if exists "owner manage prices" on public.subscription_prices;
create policy "owner manage prices" on public.subscription_prices
for all using (public.is_owner()) with check (public.is_owner());

insert into storage.buckets(id, name, public)
values ('payment-receipts', 'payment-receipts', false)
on conflict (id) do nothing;

drop policy if exists "receipt upload own folder" on storage.objects;
create policy "receipt upload own folder" on storage.objects
for insert to authenticated
with check (
  bucket_id = 'payment-receipts'
  and (storage.foldername(name))[1] = auth.uid()::text
);

drop policy if exists "receipt read own or owner" on storage.objects;
create policy "receipt read own or owner" on storage.objects
for select to authenticated
using (
  bucket_id = 'payment-receipts'
  and ((storage.foldername(name))[1] = auth.uid()::text or public.is_owner())
);

drop policy if exists "receipt delete owner" on storage.objects;
create policy "receipt delete owner" on storage.objects
for delete to authenticated
using (bucket_id = 'payment-receipts' and public.is_owner());

-- Assign the first owner role manually from the trusted Supabase SQL Editor
-- after the owner's auth user has been created:
-- update public.profiles set role='owner', status='active' where id='<AUTH-USER-UUID>';
