-- Who can a guest (anonymous sign-in) reach? scripts/supabase-check.sh runs `check --guests` on
-- this on a real Supabase, so the conditions are matched as PostgreSQL writes them back.
create table public.open_to_members (id int primary key);
create table public.role_no_to (id int primary key);
create table public.role_select (id int primary key);
create table public.adds (id int primary key);
create table public.guarded (id int primary key);
alter table public.open_to_members enable row level security;
alter table public.role_no_to enable row level security;
alter table public.role_select enable row level security;
alter table public.adds enable row level security;
alter table public.guarded enable row level security;
grant select, insert on public.open_to_members, public.role_no_to, public.role_select,
  public.adds, public.guarded to authenticated;
create policy p on public.open_to_members for select to authenticated using (true);
create policy p on public.role_no_to for select using (auth.role() = 'authenticated');
create policy p on public.role_select for select to authenticated
  using ((select auth.role()) = 'authenticated');
create policy p on public.adds for insert to authenticated with check (true);
create policy p on public.guarded for select to authenticated using (true);
create policy no_guests on public.guarded as restrictive for select to authenticated
  using ((select (auth.jwt()->>'is_anonymous')::boolean) is false);
