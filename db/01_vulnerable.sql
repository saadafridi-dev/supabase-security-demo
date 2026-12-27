-- DELIBERATELY INSECURE. "Bookly" is a fictional booking app. All data is made up.
create table profiles (
  id uuid primary key,
  display_name text not null,
  is_admin boolean not null default false
);
create table customers (
  id int primary key,
  owner_id uuid not null references profiles (id),
  name text not null,
  email text not null
);
create table invoices (
  id int primary key,
  owner_id uuid not null references profiles (id),
  amount_cents int not null
);
create table bookings (
  id int generated always as identity primary key,
  owner_id uuid not null references profiles (id),
  slot text not null
);

-- Hole 1: customers never gets row level security.

-- Hole 2: "logged in" is treated as "allowed to see everything".
alter table invoices enable row level security;
create policy "logged in users read invoices" on invoices
  for select to authenticated using (true);

-- Hole 3: the row is checked, but the user may also change is_admin.
alter table profiles enable row level security;
create policy "read own profile" on profiles
  for select to authenticated using (id = auth.uid());
create policy "update own profile" on profiles
  for update to authenticated using (id = auth.uid());

-- Hole 4: a booking can be created in anybody's name.
alter table bookings enable row level security;
create policy "read own bookings" on bookings
  for select to authenticated using (owner_id = auth.uid());
create policy "create bookings" on bookings
  for insert to authenticated with check (true);

-- Hole 5: runs with the owner's rights and anyone may call it.
create function export_customers() returns setof customers
  language sql security definer as $$ select * from customers $$;

insert into profiles (id, display_name) values
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'Alice Salon'),
  ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'Bob Barbers');
insert into customers values
  (1, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'Test Customer One', 'one@example.com'),
  (2, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'Test Customer Two', 'two@example.com');
insert into invoices values
  (1, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 4500),
  (2, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 9900);
