-- Can a signed-in person promote themselves? scripts/supabase-check.sh runs `check` on this.
create table public.plain (id uuid primary key, name text, role text not null default 'member');
alter table public.plain enable row level security;
revoke all on public.plain from anon, authenticated;
grant select on public.plain to authenticated;
create policy see_own on public.plain for select to authenticated using (auth.uid() = id);
grant update on public.plain to authenticated;
create policy edit_own on public.plain for update to authenticated using (auth.uid() = id);

create table public.select_form (id uuid primary key, name text, role text not null default 'member');
alter table public.select_form enable row level security;
revoke all on public.select_form from anon, authenticated;
grant select on public.select_form to authenticated;
create policy see_own on public.select_form for select to authenticated using (auth.uid() = id);
grant update on public.select_form to authenticated;
create policy edit_own on public.select_form for update to authenticated using ((select auth.uid()) = id);

create table public.public_role (id uuid primary key, name text, role text not null default 'member');
alter table public.public_role enable row level security;
revoke all on public.public_role from anon, authenticated;
grant select on public.public_role to authenticated;
create policy see_own on public.public_role for select to authenticated using (auth.uid() = id);
grant update on public.public_role to authenticated;
create policy edit_own on public.public_role for update using (auth.uid() = id);

create table public.by_check (id uuid primary key, name text, role text not null default 'member');
alter table public.by_check enable row level security;
revoke all on public.by_check from anon, authenticated;
grant select on public.by_check to authenticated;
create policy see_own on public.by_check for select to authenticated using (auth.uid() = id);
grant update on public.by_check to authenticated;
create policy edit_own on public.by_check for update to authenticated using (auth.uid() = id) with check (auth.uid() = id and role = 'member');

create table public.by_grant (id uuid primary key, name text, role text not null default 'member');
alter table public.by_grant enable row level security;
revoke all on public.by_grant from anon, authenticated;
grant select on public.by_grant to authenticated;
create policy see_own on public.by_grant for select to authenticated using (auth.uid() = id);
grant update (name) on public.by_grant to authenticated;
create policy edit_own on public.by_grant for update to authenticated using (auth.uid() = id);

create table public.by_trigger (id uuid primary key, name text, role text not null default 'member');
alter table public.by_trigger enable row level security;
revoke all on public.by_trigger from anon, authenticated;
grant select on public.by_trigger to authenticated;
create policy see_own on public.by_trigger for select to authenticated using (auth.uid() = id);
grant update on public.by_trigger to authenticated;
create policy edit_own on public.by_trigger for update to authenticated using (auth.uid() = id);

create table public.by_restrictive (id uuid primary key, name text, role text not null default 'member');
alter table public.by_restrictive enable row level security;
revoke all on public.by_restrictive from anon, authenticated;
grant select on public.by_restrictive to authenticated;
create policy see_own on public.by_restrictive for select to authenticated using (auth.uid() = id);
grant update on public.by_restrictive to authenticated;
create policy edit_own on public.by_restrictive for update to authenticated using (auth.uid() = id);

create table public.other_trigger (id uuid primary key, name text, role text not null default 'member');
alter table public.other_trigger enable row level security;
revoke all on public.other_trigger from anon, authenticated;
grant select on public.other_trigger to authenticated;
create policy see_own on public.other_trigger for select to authenticated using (auth.uid() = id);
grant update on public.other_trigger to authenticated;
create policy edit_own on public.other_trigger for update to authenticated using (auth.uid() = id);

create function public.keep_role() returns trigger language plpgsql set search_path = '' as $$
begin
  if new.role is distinct from old.role then raise exception 'role is fixed'; end if;
  return new;
end $$;
create trigger keep_role before update on public.by_trigger for each row execute function public.keep_role();
create function public.touch() returns trigger language plpgsql set search_path = '' as $$
begin new.name := coalesce(new.name, ''); return new; end $$;
create trigger touch before update on public.other_trigger for each row execute function public.touch();
create policy fixed_role on public.by_restrictive as restrictive for update to authenticated
  using (true) with check (role = 'member');
insert into public.plain (id) values ('00000000-0000-0000-0000-000000000001');
insert into public.select_form (id) values ('00000000-0000-0000-0000-000000000001');
insert into public.public_role (id) values ('00000000-0000-0000-0000-000000000001');
insert into public.by_check (id) values ('00000000-0000-0000-0000-000000000001');
insert into public.by_grant (id) values ('00000000-0000-0000-0000-000000000001');
insert into public.by_trigger (id) values ('00000000-0000-0000-0000-000000000001');
insert into public.by_restrictive (id) values ('00000000-0000-0000-0000-000000000001');
insert into public.other_trigger (id) values ('00000000-0000-0000-0000-000000000001');
