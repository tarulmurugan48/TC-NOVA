alter table public.posts add column if not exists media_type text;
alter table public.posts add constraint posts_media_type_check check (media_type is null or media_type in ('image','video'));
