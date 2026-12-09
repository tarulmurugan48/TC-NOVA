create or replace function public.tc_nova_prevent_email_change()
returns trigger language plpgsql set search_path = public, pg_temp
as $$
begin
  if new.email is distinct from old.email then
    raise exception 'TC NOVA email addresses cannot be changed after registration.';
  end if;
  return new;
end;
$$;
revoke all on function public.tc_nova_prevent_email_change() from public, anon, authenticated;
drop trigger if exists tc_nova_email_immutable on auth.users;
create trigger tc_nova_email_immutable
before update of email on auth.users
for each row execute function public.tc_nova_prevent_email_change();
