-- CultureConnect database setup.
-- Run once in the SQL Editor of a new Supabase project.

begin;

-- ---------- Tables ----------

-- Public details for each user. Emails stay private in auth.users.
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  first_name text,
  second_name text,
  bio text,
  avatar_url text
);

create table public.events (
  event_id bigint generated always as identity primary key,
  host_id uuid not null references public.profiles (id) on delete cascade,
  title text not null check (title <> ''),
  address text,
  location jsonb not null, -- { "latitude": number, "longitude": number }
  date timestamptz not null,
  max_attendees integer,
  description text,
  image text
);

create table public.attendees (
  ticket_id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles (id) on delete cascade,
  event_id bigint not null references public.events (event_id) on delete cascade,
  unique (user_id, event_id)
);

-- created_by lets someone open a chat before its members are added.
create table public.chats (
  id bigint generated always as identity primary key,
  created_by uuid not null default auth.uid()
    references public.profiles (id) on delete cascade,
  created_at timestamptz not null default now()
);

create table public.chat_users (
  chats_id bigint not null references public.chats (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  primary key (chats_id, user_id)
);

create table public.messages (
  id bigint generated always as identity primary key,
  chat_id bigint not null references public.chats (id) on delete cascade,
  author_id uuid not null references public.profiles (id) on delete cascade,
  content text not null check (content <> ''),
  created_at timestamptz not null default now()
);

create index on public.messages (chat_id, created_at);

-- ---------- Functions ----------

-- Copies the sign-up details into profiles when an account is created.
create function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, first_name, second_name, bio, avatar_url)
  values (
    new.id,
    new.raw_user_meta_data ->> 'first_name',
    new.raw_user_meta_data ->> 'second_name',
    new.raw_user_meta_data ->> 'bio',
    new.raw_user_meta_data ->> 'avatar_url'
  );
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Is the signed-in user in this chat? "security definer" skips the rules on
-- chat_users, which would otherwise call this function in an endless loop.
create function public.is_chat_member(chat bigint)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.chat_users
    where chats_id = chat and user_id = auth.uid()
  );
$$;

-- Finds the chats two people share. The rules below still apply here, so
-- nobody can look up other people's chats.
create function public.get_chat_ids(currentuser uuid, host uuid)
returns table (chats_id bigint)
language sql
stable
set search_path = ''
as $$
  select mine.chats_id
  from public.chat_users mine
  join public.chat_users theirs on theirs.chats_id = mine.chats_id
  where mine.user_id = currentuser and theirs.user_id = host
  order by mine.chats_id;
$$;

-- ---------- Permissions: what signed-in users can do at all ----------

revoke all on public.profiles, public.events, public.attendees,
  public.chats, public.chat_users, public.messages from anon, authenticated;

grant select on public.profiles to authenticated;
grant update (first_name, second_name, bio, avatar_url)
  on public.profiles to authenticated;
grant select, insert, delete on public.events, public.attendees to authenticated;
grant select, insert on public.chats, public.chat_users, public.messages
  to authenticated;

revoke execute on function public.handle_new_user(),
  public.is_chat_member(bigint), public.get_chat_ids(uuid, uuid)
  from public, anon, authenticated;
grant execute on function public.is_chat_member(bigint),
  public.get_chat_ids(uuid, uuid) to authenticated;

-- ---------- Row level security: which rows they can do it to ----------

alter table public.profiles enable row level security;
alter table public.events enable row level security;
alter table public.attendees enable row level security;
alter table public.chats enable row level security;
alter table public.chat_users enable row level security;
alter table public.messages enable row level security;

create policy "Signed-in users can read profiles" on public.profiles
  for select to authenticated using (true);
create policy "Users can edit their own profile" on public.profiles
  for update to authenticated
  using (id = (select auth.uid())) with check (id = (select auth.uid()));

create policy "Signed-in users can read events" on public.events
  for select to authenticated using (true);
create policy "Users can host events as themselves" on public.events
  for insert to authenticated with check (host_id = (select auth.uid()));
create policy "Hosts can delete their events" on public.events
  for delete to authenticated using (host_id = (select auth.uid()));

create policy "Users can see their own tickets" on public.attendees
  for select to authenticated using (user_id = (select auth.uid()));
create policy "Users can attend as themselves" on public.attendees
  for insert to authenticated with check (user_id = (select auth.uid()));
create policy "Users can cancel their own tickets" on public.attendees
  for delete to authenticated using (user_id = (select auth.uid()));

create policy "Members can read their chats" on public.chats
  for select to authenticated
  using (created_by = (select auth.uid()) or public.is_chat_member(id));
create policy "Users can start chats" on public.chats
  for insert to authenticated with check (created_by = (select auth.uid()));

create policy "Members can see who is in their chats" on public.chat_users
  for select to authenticated using (public.is_chat_member(chats_id));
create policy "Chat creators can add members" on public.chat_users
  for insert to authenticated with check (
    exists (
      select 1 from public.chats
      where id = chats_id and created_by = (select auth.uid())
    )
  );

create policy "Members can read messages" on public.messages
  for select to authenticated using (public.is_chat_member(chat_id));
create policy "Members can send messages as themselves" on public.messages
  for insert to authenticated with check (
    author_id = (select auth.uid()) and public.is_chat_member(chat_id)
  );

-- ---------- Realtime ----------

alter publication supabase_realtime add table public.chats, public.messages;

-- ---------- Image storage ----------

insert into storage.buckets (id, name, public)
values ('avatars', 'avatars', false), ('event_images', 'event_images', false);

create policy "Signed-in users can view images" on storage.objects
  for select to authenticated using (bucket_id in ('avatars', 'event_images'));
create policy "Signed-in users can upload images" on storage.objects
  for insert to authenticated
  with check (bucket_id in ('avatars', 'event_images'));

commit;
