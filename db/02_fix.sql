begin;

-- 1. Customers: only the business that owns the row can touch it.
alter table customers enable row level security;
create policy "manage own customers" on customers
  for all to authenticated
  using (owner_id = (select auth.uid()))
  with check (owner_id = (select auth.uid()));

-- 2. Invoices: own invoices only.
drop policy "logged in users read invoices" on invoices;
create policy "read own invoices" on invoices
  for select to authenticated using (owner_id = (select auth.uid()));

-- 3. Profiles: users may change their display name and nothing else.
revoke update on profiles from anon, authenticated;
grant update (display_name) on profiles to authenticated;

-- 4. Bookings: only in your own name.
drop policy "create bookings" on bookings;
create policy "create own bookings" on bookings
  for insert to authenticated with check (owner_id = (select auth.uid()));

-- 5. Export: runs with the caller's rights, so the customers policy applies.
create or replace function export_customers() returns setof public.customers
  language sql security invoker set search_path = ''
  as $$ select * from public.customers $$;
revoke execute on function export_customers() from public, anon;

commit;
