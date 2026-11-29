-- SmartLabel Check: database setup for Supabase
-- Paste all of this into Supabase > SQL Editor and press Run once.
-- It is safe to run again: it only creates what is missing and does not duplicate the starter rules.

-- ---------- users: one profile per login ----------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  display_name text,
  office text default '',
  role text not null default 'staff' check (role in ('staff','admin')),
  created_at timestamptz not null default now()
);

-- A new login automatically gets a staff profile.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, display_name)
  values (new.id, new.email, split_part(new.email, '@', 1))
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();
-- Profiles for logins made before this script ran.
insert into public.profiles (id, email, display_name)
  select id, email, split_part(email, '@', 1) from auth.users
  on conflict (id) do nothing;

-- Admin check lives outside the API schema so it cannot be called directly.
create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated;
create or replace function private.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;
revoke execute on function private.is_admin() from public, anon;
grant execute on function private.is_admin() to authenticated;

-- ---------- rules: the table the counter app checks against ----------
create table if not exists public.rules (
  id text primary key,                       -- rule code shown to staff, e.g. R1
  active boolean not null default true,
  sort int not null default 100,
  level text not null check (level in ('warn','stop')),   -- warn = yellow, stop = red
  fix text not null default 'tick' check (fix in ('tick','data')), -- tick = staff confirms on parcel; data = must change the data
  scope text not null default '',            -- who it applies to, in words, for the rules list
  title text not null,                       -- what staff must do
  reason text not null default '',           -- why; {kw} is replaced by the keywords found
  ok_text text not null default '',          -- shown in green when the checks below all pass
  countries text[] not null default '{}',    -- empty = every country; 'EU' = the 27 EU members
  exclude_countries text[] not null default '{}',
  services text[] not null default '{}',     -- empty = every service: EMS EPACKET EPACKET_DDP AIR CP CPP
  keywords text[] not null default '{}',     -- if set, the rule fires only when an item name contains one
  require_value_gt0 boolean not null default false,
  require_currency text,
  require_origin text,
  max_value numeric,
  max_value_currency text,
  require_category text,                     -- gift merch doc sample other
  forbid_company boolean not null default false,
  source text not null default '',           -- the instruction memo it comes from
  updated_at timestamptz not null default now(),
  updated_by uuid default auth.uid()
);

create table if not exists public.rule_audit (
  id bigint generated always as identity primary key,
  rule_id text not null,
  action text not null,
  changed_by uuid,
  changed_by_email text,
  changed_at timestamptz not null default now(),
  old_row jsonb,
  new_row jsonb
);

create or replace function public.rules_touch() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op <> 'DELETE' then
    new.updated_at := now();
    new.updated_by := auth.uid();
  end if;
  insert into public.rule_audit (rule_id, action, changed_by, changed_by_email, old_row, new_row)
  values (coalesce(new.id, old.id), lower(tg_op), auth.uid(),
          (select email from public.profiles where id = auth.uid()),
          case when tg_op = 'INSERT' then null else to_jsonb(old) end,
          case when tg_op = 'DELETE' then null else to_jsonb(new) end);
  return coalesce(new, old);
end $$;
drop trigger if exists rules_touch_ins_upd on public.rules;
create trigger rules_touch_ins_upd before insert or update on public.rules
  for each row execute function public.rules_touch();
drop trigger if exists rules_touch_del on public.rules;
create trigger rules_touch_del after delete on public.rules
  for each row execute function public.rules_touch();

-- ---------- scans: one row per parcel checked (no customer names, addresses or photos) ----------
create table if not exists public.scans (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  user_id uuid default auth.uid() references auth.users(id) on delete set null,
  office text default '',
  country text,
  service text,
  first_level text check (first_level in ('ok','warn','stop')),  -- result when first scanned
  outcome text check (outcome in ('ok','fix','stop')),           -- accepted at once / fixed then accepted / refused
  rule_ids text[] not null default '{}',
  source text,                                                    -- photo, sample, manual
  constraint scans_country_len check (country is null or char_length(country) <= 3),
  constraint scans_service_ok check (service is null or service in ('EMS','EPACKET','EPACKET_DDP','AIR','CP','CPP')),
  constraint scans_office_len check (char_length(coalesce(office,'')) <= 80),
  constraint scans_rules_len check (cardinality(rule_ids) <= 30),
  constraint scans_source_ok check (source is null or source in ('photo','sample','manual'))
);
create index if not exists scans_created_at on public.scans (created_at desc);
create index if not exists scans_user_id on public.scans (user_id);

-- ---------- who may do what ----------
alter table public.profiles enable row level security;
alter table public.rules enable row level security;
alter table public.rule_audit enable row level security;
alter table public.scans enable row level security;

drop policy if exists "profiles: read own or admin" on public.profiles;
create policy "profiles: read own or admin" on public.profiles for select to authenticated
  using (id = (select auth.uid()) or private.is_admin());
drop policy if exists "profiles: admin edits" on public.profiles;
create policy "profiles: admin edits" on public.profiles for update to authenticated
  using (private.is_admin()) with check (private.is_admin());

-- The counter app works without login: everyone may read the rules.
drop policy if exists "rules: everyone reads" on public.rules;
create policy "rules: everyone reads" on public.rules for select to anon, authenticated using (true);
drop policy if exists "rules: admin adds" on public.rules;
create policy "rules: admin adds" on public.rules for insert to authenticated with check (private.is_admin());
drop policy if exists "rules: admin edits" on public.rules;
create policy "rules: admin edits" on public.rules for update to authenticated using (private.is_admin()) with check (private.is_admin());
drop policy if exists "rules: admin deletes" on public.rules;
create policy "rules: admin deletes" on public.rules for delete to authenticated using (private.is_admin());

drop policy if exists "audit: admin reads" on public.rule_audit;
create policy "audit: admin reads" on public.rule_audit for select to authenticated using (private.is_admin());

-- Anyone may add a scan result; only admins may read the log.
drop policy if exists "scans: anyone adds" on public.scans;
create policy "scans: anyone adds" on public.scans for insert to anon, authenticated
  with check (user_id is null or user_id = (select auth.uid()));
drop policy if exists "scans: read own or admin" on public.scans;
create policy "scans: read own or admin" on public.scans for select to authenticated
  using (user_id = (select auth.uid()) or private.is_admin());

grant select, update on public.profiles to authenticated;
grant select, insert, update, delete on public.rules to authenticated;
grant select on public.rule_audit to authenticated;
grant select, insert on public.scans to authenticated;
revoke all on public.profiles, public.rules, public.rule_audit, public.scans from anon;
grant select on public.rules to anon;
grant insert on public.scans to anon;
revoke execute on function public.handle_new_user() from public, anon, authenticated;
revoke execute on function public.rules_touch() from public, anon, authenticated;

-- ---------- starter rules (sample rules from the prototype; the rule owner should confirm them) ----------
insert into public.rules (id, sort, level, fix, scope, title, reason, ok_text, countries, exclude_countries, services, keywords,
  require_value_gt0, require_currency, require_origin, max_value, max_value_currency, require_category, forbid_company) values
('R1', 10, 'warn','tick','GB DE CH FR IT AU JP · ทุกบริการ','ประทับ Content Checked + Known Customer และลงนาม','ปลายทางนี้เปิดตรวจทุกบริการ','',
  '{GB,DE,CH,FR,IT,AU,JP}','{}','{}','{}', false,null,null,null,null,null,false),
('R2', 20, 'warn','tick','ePacket ไปสหรัฐฯ','ประทับตรา Content Checked','บริการนี้ต้องเปิดตรวจสิ่งของ','',
  '{US}','{}','{EPACKET}','{}', false,null,null,null,null,null,false),
('R2B', 21, 'warn','tick','ePacket DDP · Courier Post · Courier Post Plus (ยกเว้นประเทศใน R1)','ประทับตรา Content Checked','บริการนี้ต้องเปิดตรวจสิ่งของ','',
  '{}','{GB,DE,CH,FR,IT,AU,JP}','{EPACKET_DDP,CP,CPP}','{}', false,null,null,null,null,null,false),
('R3', 30, 'warn','data','สหรัฐอเมริกา','แก้ข้อมูล','ปลายทางคำนวณภาษีจากมูลค่าจริง','มูลค่า สกุลเงิน และ origin ถูกต้อง',
  '{US}','{}','{}','{}', true,'USD','TH',null,null,null,false),
('R4', 40, 'warn','tick','สหรัฐอเมริกา · ของเด็กและของเล่น','ขอข้อมูล CPSC จากลูกค้า','พบ {kw}: รหัสสินค้า วันและสถานที่ผลิต ผลทดสอบ','',
  '{US}','{}','{}','{TOY,DOLL,FIGURE,BABY,DIAPER,KIDS,CHILD,INFANT,PLUSH}', false,null,null,null,null,null,false),
('R4B', 41, 'warn','tick','สหรัฐอเมริกา · อาหารและยา','ขอข้อมูล FDA จากลูกค้า','พบ {kw}: ข้อมูลผู้ผลิตและส่วนประกอบ','',
  '{US}','{}','{}','{FOOD,SNACK,MEDICINE,SUPPLEMENT,VITAMIN,TEA,SAUCE,CANDY,DRIED,HERB}', false,null,null,null,null,null,false),
('R5', 50, 'warn','tick','สมาชิก EU 27 ประเทศ','กรอก PID ใน Dpost Inter','ปลายทางสมาชิก EU บังคับข้อมูล PID','',
  '{EU}','{}','{EMS,EPACKET,EPACKET_DDP,AIR,CP}','{}', false,null,null,null,null,null,false),
('R5B', 51, 'warn','tick','สมาชิก EU 27 ประเทศ · Courier Post Plus','กรอก PID ใน Dpost Inter','Courier Post Plus: เลือกตัวเลือกแรก กรอก "0" ทุกช่อง','',
  '{EU}','{}','{CPP}','{}', false,null,null,null,null,null,false),
('R6', 60, 'stop','data','ePacket ไปสมาชิก EU','ส่ง ePacket ไม่ได้','แนะนำ ePacket DDP หรือ Courier Post Plus','เข้าเงื่อนไข ePacket EU',
  '{EU}','{}','{EPACKET}','{}', false,null,null,45,'EUR','gift',true),
('R7', 70, 'warn','tick','สมาชิก EU 27 ประเทศ (EUDR)','ขอเลข Due Diligence จากลูกค้า','พบ {kw} อยู่ในกฎ EUDR','',
  '{EU}','{}','{}','{RUBBER,PALM,WOOD,WOODEN,COFFEE,COCOA,CHOCOLATE,BEEF,LEATHER,FURNITURE}', false,null,null,null,null,null,false),
('R8', 80, 'stop','data','ทุกปลายทาง · สิ่งของต้องห้าม (ตัวอย่าง)','สิ่งของต้องห้าม: ปฏิเสธการรับฝาก','พบ {kw}','',
  '{}','{}','{}','{CANNABIS,MARIJUANA,KRATOM}', false,null,null,null,null,null,false),
('R8B', 81, 'stop','data','ทุกปลายทาง · สิ่งของต้องกำกัด (ตัวอย่าง)','สิ่งของต้องกำกัด: สอบถามผู้ฝากอีกครั้ง','พบ {kw} ตรวจเงื่อนไขสินค้าอันตราย','',
  '{}','{}','{}','{LITHIUM,BATTERY,POWER BANK,POWERBANK,PERFUME,LIGHTER,AEROSOL}', false,null,null,null,null,null,false)
on conflict (id) do nothing;

-- After you have made your own login (Authentication > Users > Add user), make yourself the admin:
--   update public.profiles set role = 'admin', office = 'ศูนย์ไปรษณีย์หลักสี่' where email = 'YOUR-EMAIL';
