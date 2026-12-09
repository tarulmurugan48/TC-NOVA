alter table public.posts add column if not exists image_url text;
grant select, insert, update, delete on public.posts to authenticated;
