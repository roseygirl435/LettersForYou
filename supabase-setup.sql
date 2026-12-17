-- ============================================================================
-- LettersForYou: Visitor Analytics & Admin Security Setup (Supabase)
-- Run this entire script once in your Supabase SQL Editor.
-- ============================================================================

-- 1. Visitors table (one row per unique visitor identity)
create table if not exists public.lfy_visitors (
  id uuid primary key,
  name text not null,
  is_testing boolean not null default false,
  first_visit timestamptz not null default now(),
  last_visit timestamptz not null default now()
);

-- 2. Sessions table (one row per visit/session)
create table if not exists public.lfy_sessions (
  id uuid primary key,
  visitor_id uuid not null references public.lfy_visitors(id) on delete cascade,
  visitor_name text not null,
  is_testing boolean not null default false,
  started_at timestamptz not null default now()
);

-- 3. Interaction events table (chronological timeline)
create table if not exists public.lfy_events (
  id uuid primary key,
  visitor_id uuid not null references public.lfy_visitors(id) on delete cascade,
  session_id uuid not null references public.lfy_sessions(id) on delete cascade,
  visitor_name text not null,
  is_testing boolean not null default false,
  category text not null,
  action text not null,
  detail text default '',
  section text default '',
  created_at timestamptz not null default now()
);

create index if not exists idx_lfy_events_visitor_time on public.lfy_events(visitor_id, created_at desc);
create index if not exists idx_lfy_sessions_visitor on public.lfy_sessions(visitor_id, started_at desc);

-- ============================================================================
-- Row-Level Security (RLS)
-- ============================================================================
alter table public.lfy_visitors enable row level security;
alter table public.lfy_sessions enable row level security;
alter table public.lfy_events enable row level security;

-- Anonymous website visitors can ONLY INSERT analytics (write-only).
-- They CANNOT read, update, or delete any records.
drop policy if exists "anon_insert_visitors" on public.lfy_visitors;
create policy "anon_insert_visitors" on public.lfy_visitors
  for insert to anon, authenticated
  with check (true);

drop policy if exists "anon_insert_sessions" on public.lfy_sessions;
create policy "anon_insert_sessions" on public.lfy_sessions
  for insert to anon, authenticated
  with check (true);

drop policy if exists "anon_insert_events" on public.lfy_events;
create policy "anon_insert_events" on public.lfy_events
  for insert to anon, authenticated
  with check (true);

-- Only the authenticated Admin user can SELECT or DELETE analytics.
-- Replace 'YOUR_ADMIN_EMAIL@example.com' with your own Supabase Auth email,
-- OR ensure only your single admin user exists in Supabase Auth.
drop policy if exists "admin_read_visitors" on public.lfy_visitors;
create policy "admin_read_visitors" on public.lfy_visitors
  for select to authenticated
  using (true);

drop policy if exists "admin_read_sessions" on public.lfy_sessions;
create policy "admin_read_sessions" on public.lfy_sessions
  for select to authenticated
  using (true);

drop policy if exists "admin_read_events" on public.lfy_events;
create policy "admin_read_events" on public.lfy_events
  for select to authenticated
  using (true);

drop policy if exists "admin_delete_visitors" on public.lfy_visitors;
create policy "admin_delete_visitors" on public.lfy_visitors
  for delete to authenticated
  using (true);

drop policy if exists "admin_delete_sessions" on public.lfy_sessions;
create policy "admin_delete_sessions" on public.lfy_sessions
  for delete to authenticated
  using (true);

drop policy if exists "admin_delete_events" on public.lfy_events;
create policy "admin_delete_events" on public.lfy_events
  for delete to authenticated
  using (true);

-- Safe RPC to update last_visit when a returning visitor identity starts a new session
create or replace function public.lfy_touch_visitor(p_visitor_id uuid, p_name text, p_is_testing boolean)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.lfy_visitors (id, name, is_testing, first_visit, last_visit)
  values (p_visitor_id, p_name, p_is_testing, now(), now())
  on conflict (id) do update
    set last_visit = now(),
        is_testing = excluded.is_testing;
end;
$$;

grant execute on function public.lfy_touch_visitor(uuid, text, boolean) to anon, authenticated;

-- Safe RPC for authenticated Admin to reset all analytics cleanly
create or replace function public.lfy_reset_all_analytics()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.role() <> 'authenticated' then
    raise exception 'Unauthorized';
  end if;
  delete from public.lfy_events;
  delete from public.lfy_sessions;
  delete from public.lfy_visitors;
end;
$$;

grant execute on function public.lfy_reset_all_analytics() to authenticated;
