-- Run this in the Supabase SQL Editor. Frontend clients use only the anon key;
-- all write permissions are enforced here by RLS and database functions.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('donor','receiver')),
  name text not null,
  email text not null,
  organization_name text not null,
  phone text not null,
  address text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.food_donations (
  id uuid primary key default gen_random_uuid(),
  donor_id uuid not null references public.profiles(id) on delete cascade,
  food_name text not null check (length(trim(food_name)) between 2 and 120),
  description text not null check (length(trim(description)) between 2 and 2000),
  category text not null,
  quantity numeric not null check (quantity > 0),
  quantity_unit text not null default 'portions',
  servings integer not null check (servings > 0),
  preparation_date date not null,
  expiry_date date not null,
  pickup_address text not null,
  pickup_time text not null,
  image_url text,
  status text not null default 'available' check (status in ('available','reserved','completed','expired')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (expiry_date >= preparation_date)
);

create table if not exists public.food_requests (
  id uuid primary key default gen_random_uuid(),
  donation_id uuid not null references public.food_donations(id) on delete cascade,
  receiver_id uuid not null references public.profiles(id) on delete cascade,
  message text check (message is null or length(message) <= 1000),
  status text not null default 'pending' check (status in ('pending','accepted','rejected','completed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- There can only be one live claim for a donation. A rejected request releases it.
create unique index if not exists one_active_request_per_donation
  on public.food_requests(donation_id) where status in ('pending','accepted');
create index if not exists food_donations_browse_idx on public.food_donations(status, expiry_date, created_at desc);
create index if not exists food_requests_receiver_idx on public.food_requests(receiver_id, created_at desc);
create index if not exists food_requests_donation_idx on public.food_requests(donation_id, created_at desc);

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles(id, role, name, email, organization_name, phone, address)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'role','receiver'),
    coalesce(new.raw_user_meta_data->>'name',''),
    coalesce(new.email,''),
    coalesce(new.raw_user_meta_data->>'organization_name',''),
    coalesce(new.raw_user_meta_data->>'phone',''),
    coalesce(new.raw_user_meta_data->>'address','')
  );
  return new;
end;
$$;
drop trigger if exists on_auth_user_created_foodloop on auth.users;
create trigger on_auth_user_created_foodloop after insert on auth.users
for each row execute function public.handle_new_user();

-- Restore profiles for accounts created before the FoodLoop tables existed.
-- Only accounts that already carry a valid role in their signup metadata are backfilled.
insert into public.profiles(id, role, name, email, organization_name, phone, address)
select u.id,
       u.raw_user_meta_data->>'role',
       coalesce(nullif(u.raw_user_meta_data->>'name',''), split_part(coalesce(u.email,''),'@',1)),
       coalesce(u.email,''),
       coalesce(u.raw_user_meta_data->>'organization_name',''),
       coalesce(u.raw_user_meta_data->>'phone',''),
       coalesce(u.raw_user_meta_data->>'address','')
from auth.users u
where u.raw_user_meta_data->>'role' in ('donor','receiver')
on conflict (id) do nothing;

-- Narrow public view: only currently available donations and non-sensitive donor identity.
create or replace view public.available_food as
select d.id, d.donor_id, d.food_name, d.description, d.category, d.quantity,
       d.quantity_unit, d.servings, d.preparation_date, d.expiry_date,
       d.pickup_address, d.pickup_time, d.image_url, d.status, d.created_at,
       p.name as donor_name, p.organization_name
from public.food_donations d
join public.profiles p on p.id = d.donor_id
where d.status = 'available' and d.expiry_date >= current_date;

-- Aggregate-only metrics for the public impact section; no account data is exposed.
create or replace view public.food_impact_totals as
select count(*)::bigint as food_shares,
       coalesce(sum(servings), 0)::bigint as potential_servings,
       count(distinct donor_id)::bigint as community_donors
from public.food_donations;

-- SECURITY DEFINER helpers avoid policy recursion while disclosing no profile fields themselves.
create or replace function public.can_view_food_profile(p_profile_id uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select p_profile_id = auth.uid() or exists (
    select 1 from public.food_requests r join public.food_donations d on d.id = r.donation_id
    where (r.receiver_id = p_profile_id and d.donor_id = auth.uid())
       or (r.receiver_id = auth.uid() and d.donor_id = p_profile_id)
  );
$$;
create or replace function public.receiver_requested_food(p_donation_id uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.food_requests r where r.donation_id = p_donation_id and r.receiver_id = auth.uid());
$$;

alter table public.profiles enable row level security;
alter table public.food_donations enable row level security;
alter table public.food_requests enable row level security;

drop policy if exists "Profiles are visible to their owner and request counterparties" on public.profiles;
create policy "Profiles are visible to their owner and request counterparties"
on public.profiles for select to authenticated using (public.can_view_food_profile(id));
drop policy if exists "Users can create their own profile" on public.profiles;
create policy "Users can create their own profile" on public.profiles for insert to authenticated with check (id = (select auth.uid()));
drop policy if exists "Users can update their own profile" on public.profiles;

drop policy if exists "Food is visible to the public when available" on public.food_donations;
create policy "Food is visible to the public when available" on public.food_donations for select to anon, authenticated using (status = 'available' and expiry_date >= current_date);
drop policy if exists "Donors can read their donations" on public.food_donations;
create policy "Donors can read their donations" on public.food_donations for select to authenticated using (donor_id = (select auth.uid()));
drop policy if exists "Receivers can read food they requested" on public.food_donations;
create policy "Receivers can read food they requested" on public.food_donations for select to authenticated using (public.receiver_requested_food(id));
drop policy if exists "Donors can create donations" on public.food_donations;
create policy "Donors can create donations" on public.food_donations for insert to authenticated with check (
  donor_id = (select auth.uid()) and exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'donor')
);
drop policy if exists "Donors can update their donations" on public.food_donations;
create policy "Donors can update their donations" on public.food_donations for update to authenticated using (donor_id = (select auth.uid())) with check (donor_id = (select auth.uid()));

drop policy if exists "Request parties can read requests" on public.food_requests;
create policy "Request parties can read requests" on public.food_requests for select to authenticated using (
  receiver_id = (select auth.uid()) or exists (select 1 from public.food_donations d where d.id = donation_id and d.donor_id = (select auth.uid()))
);
drop policy if exists "Receivers can request available food" on public.food_requests;
create policy "Receivers can request available food" on public.food_requests for insert to authenticated with check (
  receiver_id = (select auth.uid()) and exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'receiver')
  and exists (select 1 from public.food_donations d where d.id = donation_id and d.status = 'available' and d.expiry_date >= current_date)
);

-- Atomic donor decision; accepting reserves the donation in the same transaction.
create or replace function public.respond_to_food_request(p_request_id uuid, p_status text)
returns void language plpgsql security definer set search_path = '' as $$
declare target_donation uuid; current_status text;
begin
  if p_status not in ('accepted','rejected') then raise exception 'Invalid response status'; end if;
  select r.donation_id, r.status into target_donation, current_status
  from public.food_requests r join public.food_donations d on d.id = r.donation_id
  where r.id = p_request_id and d.donor_id = auth.uid()
  for update of r, d;
  if target_donation is null then raise exception 'Request not found for this donor'; end if;
  if current_status <> 'pending' then raise exception 'This request has already been handled'; end if;
  if p_status = 'accepted' then
    update public.food_donations set status = 'reserved', updated_at = now()
    where id = target_donation and status = 'available';
    if not found then raise exception 'This donation is no longer available'; end if;
  end if;
  update public.food_requests set status = p_status, updated_at = now() where id = p_request_id;
end;
$$;
revoke all on function public.respond_to_food_request(uuid,text) from public;
grant execute on function public.respond_to_food_request(uuid,text) to authenticated;

create or replace function public.complete_food_handover(p_donation_id uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare current_status text;
begin
  select status into current_status from public.food_donations
  where id = p_donation_id and donor_id = auth.uid() for update;
  if current_status is null then raise exception 'Donation not found for this donor'; end if;
  if current_status <> 'reserved' then raise exception 'Only a reserved donation can be completed'; end if;
  update public.food_donations set status = 'completed', updated_at = now() where id = p_donation_id;
  update public.food_requests set status = 'completed', updated_at = now()
    where donation_id = p_donation_id and status = 'accepted';
end;
$$;
revoke all on function public.complete_food_handover(uuid) from public;
grant execute on function public.complete_food_handover(uuid) to authenticated;

grant select, insert on public.profiles to authenticated;
grant select, insert, update on public.food_donations to authenticated;
grant select, insert on public.food_requests to authenticated;
grant select on public.available_food to anon, authenticated;
grant select on public.food_impact_totals to anon, authenticated;

-- Food images are public for display; uploads are scoped to the authenticated donor folder.
insert into storage.buckets(id, name, public, file_size_limit, allowed_mime_types)
values ('food-images','food-images',true,5242880,array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set public = true, file_size_limit = 5242880, allowed_mime_types = array['image/jpeg','image/png','image/webp'];
drop policy if exists "Food images are publicly readable" on storage.objects;
create policy "Food images are publicly readable" on storage.objects for select to anon, authenticated using (bucket_id = 'food-images');
drop policy if exists "Donors can upload food images to their folder" on storage.objects;
create policy "Donors can upload food images to their folder" on storage.objects for insert to authenticated with check (
  bucket_id = 'food-images' and (storage.foldername(name))[1] = (select auth.uid())::text
  and exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'donor')
);
