create table events(id uuid primary key default gen_random_uuid(), owner uuid not null default auth.uid(),
  name text not null, code uuid not null default gen_random_uuid(), created_at timestamptz default now());
create table members(event_id uuid references events on delete cascade, user_id uuid, primary key(event_id,user_id));
create table photos(id uuid primary key default gen_random_uuid(), event_id uuid not null references events on delete cascade,
  uploader uuid not null default auth.uid(), path text not null unique, created_at timestamptz default now());

create function is_owner(e uuid) returns boolean language sql security definer set search_path=public as
$$ select exists(select 1 from events where id=e and owner=auth.uid()) $$;
create function is_member(e uuid) returns boolean language sql security definer set search_path=public as
$$ select is_owner(e) or exists(select 1 from members where event_id=e and user_id=auth.uid()) $$;
create function join_event(c uuid) returns uuid language plpgsql security definer set search_path=public as
$$ declare e uuid; begin
  select id into e from events where code=c;
  if e is not null then insert into members values(e,auth.uid()) on conflict do nothing; end if;
  return e;
end $$;

alter table events enable row level security;
alter table members enable row level security;
alter table photos enable row level security;
create policy a on events for select using (owner=auth.uid() or is_member(id));
create policy b on events for insert with check (owner=auth.uid());
create policy c on photos for select using (is_member(event_id));
create policy d on photos for insert with check (uploader=auth.uid() and is_member(event_id) and split_part(path,'/',1)=event_id::text);
create policy e on photos for delete using (uploader=auth.uid() or is_owner(event_id));

insert into storage.buckets(id,name,public) values('photos','photos',false);
create policy photos_read on storage.objects for select to authenticated
  using (bucket_id='photos' and is_member(((storage.foldername(name))[1])::uuid));
create policy photos_add on storage.objects for insert to authenticated
  with check (bucket_id='photos' and is_member(((storage.foldername(name))[1])::uuid));
create policy photos_remove on storage.objects for delete to authenticated
  using (bucket_id='photos' and (owner_id=auth.uid()::text or is_owner(((storage.foldername(name))[1])::uuid)));
