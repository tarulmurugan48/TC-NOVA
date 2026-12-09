create table if not exists public.profile_private (
  user_id uuid primary key references auth.users(id) on delete cascade,
  date_of_birth date,
  gender text check (gender is null or gender in ('Male','Female','Other','Prefer not to say')),
  marital_status text check (marital_status is null or marital_status in ('Single','Married','Divorced','Widowed','Prefer not to say')),
  city text,
  state text,
  pincode text check (pincode is null or pincode ~ '^[0-9]{6}$'),
  phone_number text,
  updated_at timestamptz not null default now()
);
alter table public.profile_private enable row level security;
create policy "Users read own private profile" on public.profile_private for select to authenticated using ((select auth.uid()) = user_id);
create policy "Users create own private profile" on public.profile_private for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "Users update own private profile" on public.profile_private for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
grant select, insert, update on public.profile_private to authenticated;
revoke all on public.profile_private from anon;

create or replace function public.tc_nova_handle_new_user()
returns trigger language plpgsql security definer set search_path = public, pg_temp
as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, coalesce(nullif(new.raw_user_meta_data->>'display_name',''), 'TC NOVA Member'))
  on conflict (id) do update set display_name = excluded.display_name, updated_at = now();
  insert into public.profile_private
    (user_id, date_of_birth, gender, marital_status, city, state, pincode, phone_number)
  values (
    new.id,
    nullif(new.raw_user_meta_data->>'date_of_birth','')::date,
    nullif(new.raw_user_meta_data->>'gender',''),
    nullif(new.raw_user_meta_data->>'marital_status',''),
    nullif(new.raw_user_meta_data->>'city',''),
    nullif(new.raw_user_meta_data->>'state',''),
    nullif(new.raw_user_meta_data->>'pincode',''),
    nullif(new.raw_user_meta_data->>'phone_number','')
  ) on conflict (user_id) do nothing;
  return new;
end;
$$;
revoke all on function public.tc_nova_handle_new_user() from public, anon, authenticated;
drop trigger if exists tc_nova_auth_user_created on auth.users;
create trigger tc_nova_auth_user_created after insert on auth.users
for each row execute function public.tc_nova_handle_new_user();

create table if not exists public.tc_auth_email_limits (
  email_hash text not null,
  flow text not null check (flow in ('signup','recovery')),
  sent_count integer not null default 0,
  window_started_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (email_hash, flow)
);
alter table public.tc_auth_email_limits enable row level security;
revoke all on public.tc_auth_email_limits from anon, authenticated;
grant all on public.tc_auth_email_limits to service_role;

insert into public.profile_private (user_id)
select id from auth.users on conflict (user_id) do nothing;
