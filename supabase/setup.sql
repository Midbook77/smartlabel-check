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
  services text[] not null default '{}',     -- empty = every service: EMS EPACKET EPACKET_DDP AIR SURF CP CPP
  keywords text[] not null default '{}',     -- if set, the rule fires only when an item name contains one
  require_value_gt0 boolean not null default false,
  require_currency text,
  require_origin text,
  max_value numeric,
  max_value_currency text,
  require_category text,                     -- gift merch doc sample other
  forbid_company boolean not null default false,
  categories text[] not null default '{}',          -- gift merch sample other doc; empty = all
  keyword_mode text not null default 'contains' check (keyword_mode in ('contains','only')), -- only = item name has nothing but these vague words
  label_keywords text[] not null default '{}',      -- words looked for anywhere on the label photo (address, IOSS...)
  require_text text,                                -- text that must appear on the label, e.g. DUTIES&TAXES PAID
  max_weight numeric,                               -- kg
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
  tracking text,                                                  -- S10 tracking number (no names or addresses)
  constraint scans_country_len check (country is null or char_length(country) <= 3),
  constraint scans_service_ok check (service is null or service in ('EMS','EPACKET','EPACKET_ALLIN','EPACKET_DDP','AIR','SURF','CP','CPP','REG','ORD')),
  constraint scans_office_len check (char_length(coalesce(office,'')) <= 80),
  constraint scans_rules_len check (cardinality(rule_ids) <= 30),
  constraint scans_source_ok check (source is null or source in ('photo','sample','manual')),
  constraint scans_tracking_ok check (tracking is null or tracking ~ '^[A-Z0-9]{8,20}$')
);
alter table public.scans add column if not exists tracking text;
create index if not exists scans_tracking on public.scans (tracking);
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

-- ---------- rules (from the instruction memos of the International Business Services department, Nov 2569) ----------
insert into public.rules (id,sort,level,fix,scope,title,reason,ok_text,countries,exclude_countries,services,keywords,keyword_mode,label_keywords,require_text,categories,require_value_gt0,require_currency,require_origin,max_value,max_value_currency,max_weight,require_category,forbid_company,source) values
('R1',10,'warn','tick','GB DE CH FR IT AU JP · สิ่งของทุกบริการ (ยกเว้น Courier Post และเอกสาร)','ประทับตรา KNOWN CUSTOMER หรือ CONTENT CHECKED อย่างใดอย่างหนึ่ง แล้วลงนาม','ลูกค้าในบัญชี Known Customer ของที่ทำการ: ตรวจรายการบน CN22/CN23 กับบัญชี แล้วประทับ KNOWN CUSTOMER · ลูกค้าทั่วไป: เปิดตรวจต่อหน้าผู้ฝาก บันทึกบัตรประชาชน/Passport แล้วประทับ CONTENT CHECKED · ผู้ฝากไม่ยอมให้เปิดตรวจ: ปฏิเสธรับฝาก','','{"GB","DE","CH","FR","IT","AU","JP"}','{}','{"EMS","EPACKET","EPACKET_ALLIN","AIR","CPP","REG","ORD"}','{}','contains','{}',null,'{"gift","merch","sample","other"}',false,null,null,null,null,null,null,false,'บันทึก รร.(ปร.1)/3343'),
('R2',20,'warn','tick','ePacket ไปสหรัฐฯ','ประทับตรา Content Checked','บริการนี้ต้องเปิดตรวจสิ่งของ','','{"US"}','{}','{"EPACKET"}','{}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,''),
('R2B',21,'warn','tick','Courier Post · Courier Post Plus (ยกเว้นประเทศใน R1)','ประทับตรา Content Checked','บริการนี้ต้องเปิดตรวจสิ่งของ','','{}','{"GB","DE","CH","FR","IT","AU","JP"}','{"CP","CPP"}','{}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,''),
('R3',30,'warn','data','สหรัฐอเมริกา','แก้ข้อมูล','ปลายทางคำนวณภาษีจากมูลค่าจริง ต้องกรอกเป็น USD','มูลค่า สกุลเงิน และ origin ถูกต้อง','{"US"}','{}','{}','{}','contains','{}',null,'{}',true,'USD','TH',null,null,null,null,false,'บันทึก บร.(จร.)/3611'),
('R4',40,'warn','tick','สหรัฐอเมริกา · ของเด็กและของเล่น','ขอข้อมูล CPSC จากลูกค้า','พบ {kw}: รหัสสินค้า วันและสถานที่ผลิต ผลทดสอบ','','{"US"}','{}','{}','{"TOY","DOLL","FIGURE","BABY","DIAPER","KIDS","CHILD","INFANT","PLUSH"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,''),
('R4B',41,'warn','tick','สหรัฐอเมริกา · อาหารและยา (ยกเว้น ePacket all-in)','ขอข้อมูล FDA จากลูกค้า','พบ {kw}: ข้อมูลผู้ผลิตและส่วนประกอบ','','{"US"}','{}','{"EMS","EPACKET","AIR","CP","CPP","REG","ORD"}','{"FOOD","SNACK","MEDICINE","SUPPLEMENT","VITAMIN","TEA","SAUCE","CANDY","DRIED","HERB"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,''),
('R5',50,'warn','tick','สมาชิก EU 27 ประเทศ','กรอก PID ใน Dpost Inter','ปลายทางสมาชิก EU บังคับข้อมูล PID ทุกชิ้น','','{"EU"}','{}','{"EMS","EPACKET","EPACKET_DDP","AIR","CP"}','{}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,''),
('R5B',51,'warn','tick','สมาชิก EU 27 ประเทศ · Courier Post Plus','กรอก PID ใน Dpost Inter','Courier Post Plus: เลือกตัวเลือกแรก กรอก "0" ทุกช่อง','','{"EU"}','{}','{"CPP"}','{}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,''),
('R6',60,'stop','data','ePacket · EMS World ไป EU (ส่งแบบบุคคลถึงบุคคล)','ส่ง ePacket / EMS World ไป EU ไม่ได้','ส่งได้เฉพาะของขวัญ (Gift) มูลค่าไม่เกิน 45 EUR ต่อชิ้น ผู้ฝากและผู้รับต้องเป็นบุคคลธรรมดา ไม่ใช่บริษัท ร้านค้า หรือแพลตฟอร์ม · แนะนำ Courier Post, Courier Post Plus (DDU/DDP) หรือ ePacket DDP แทน','เข้าเงื่อนไขส่งของขวัญไป EU (C2C ไม่เกิน 45 EUR)','{"EU"}','{}','{"EMS","EPACKET"}','{}','contains','{}',null,'{"gift","merch","sample","other"}',false,null,null,45,'EUR',null,'gift',true,'บันทึก บร.(จร.)/3513'),
('R6B',61,'stop','data','ePacket · EMS World ไป EU','ห้ามระบุเลข IOSS บนจ่าหน้า','พบ {kw} · ถ้ามีเลข IOSS พัสดุจะถูกจัดเป็นการขายสินค้า (B2C) ไม่ใช่ของขวัญ · ให้ลูกค้าลบเลข IOSS ใน D-Post Inter หรือเปลี่ยนไปใช้ Courier Post, Courier Post Plus (DDU/DDP) หรือ ePacket DDP','','{"EU"}','{}','{"EMS","EPACKET"}','{}','contains','{"IOSS"}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3513'),
('R6C',62,'warn','tick','ePacket · EMS World ไป EU','ถามผู้ฝาก: ส่งเป็นครั้งคราว ของใช้ส่วนตัวของผู้รับ และไม่เก็บเงินปลายทาง','ต้องไม่ใช่การส่งขายเป็นประจำ ไม่ใช่สินค้าจำนวนมาก และไม่มีการเก็บเงินค่าสินค้าจากผู้รับ · ถ้าไม่ใช่ แนะนำ Courier Post, Courier Post Plus (DDU/DDP) หรือ ePacket DDP แทน','','{"EU"}','{}','{"EMS","EPACKET"}','{}','contains','{}',null,'{"gift","merch","sample","other"}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3513'),
('R7',70,'warn','tick','สมาชิก EU 27 ประเทศ (EUDR)','ขอเลข Due Diligence จากลูกค้า','พบ {kw} อยู่ในกฎ EUDR','','{"EU"}','{}','{}','{"RUBBER","PALM","WOOD","WOODEN","COFFEE","COCOA","CHOCOLATE","BEEF","LEATHER","FURNITURE"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,''),
('R8',80,'stop','data','ทุกปลายทาง · กัญชาและยาเสพติด','สิ่งของต้องห้าม: ปฏิเสธการรับฝาก','พบ {kw} · กัญชาและผลิตภัณฑ์จากกัญชาห้ามส่งออกทุกปลายทาง ผู้ฝากมีโทษจำคุกไม่เกิน 5 ปี และปรับไม่เกิน 5 แสนบาท','','{}','{}','{}','{"CANNABIS","MARIJUANA","CANNABIDIOL","TETRAHYDROCANNABINOL","CBD","THC","KRATOM"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก รร.(ปร.1)/3343'),
('R8B',81,'stop','data','ทุกปลายทาง · สิ่งของอันตราย','สิ่งของอันตราย: ให้ผู้ฝากนำออก รับฝากไม่ได้','พบ {kw} · แบตเตอรี่ลิเธียมและของเหลวอันตรายขนส่งทางอากาศไม่ได้','','{}','{}','{}','{"LITHIUM","BATTERY","BATTERIES","POWER BANK","POWERBANK","PERFUME","LIGHTER","AEROSOL"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก รร.(ปร.1)/3343'),
('R9',90,'warn','tick','สหรัฐฯ · EMS World · พัสดุทางอากาศ · ePacket (LX)','ใบรับฝากต้องมีข้อความ "DUTIES&TAXES PAID"','แปลว่าลูกค้าชำระภาษีอากรล่วงหน้าแล้ว ต้องพิมพ์จาก D-Post Inter ที่มุมบนของใบรับฝาก ห้ามเขียนด้วยมือ · ถ้าไม่มี: ปฏิเสธรับฝาก แล้วให้ลูกค้าชำระผ่าน D-Post Inter ก่อน (บัตรเครดิต/QR) · ถ้าหลุดไป พัสดุจะถูกตีกลับ และที่ทำการต้องคืนค่าบริการเต็มจำนวน','พบข้อความ DUTIES&TAXES PAID บนจ่าหน้า','{"US"}','{}','{"EMS","AIR","EPACKET"}','{}','contains','{}','DUTIES&TAXES PAID','{"gift","merch","sample","other"}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3611'),
('R10',100,'warn','data','สหรัฐอเมริกา · คำบรรยายสิ่งของ','ระบุชื่อสิ่งของให้ชัดเจน','ตอนนี้เขียนว่า {kw} ซึ่งไม่บอกว่าข้างในคืออะไร ให้ลูกค้าแก้ใน D-Post Inter เป็นชื่อสิ่งของจริงทีละรายการ เช่น COTTON T-SHIRT, CERAMIC MUG · คำบรรยายไม่ชัดเป็นสาเหตุหนึ่งที่ทำให้ถูกส่งคืน','','{"US"}','{}','{}','{"GIFT","PERSONAL EFFECT","COMPLIMENTARY ITEM","COMMERCIAL SAMPLE","SAMPLE","GOODS","PRODUCT","MERCHANDISE","PACKAGE","PARCEL","OTHER","STUFF","THING"}','only','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3611'),
('R10B',101,'warn','data','ePacket DDP ไป EU · คำบรรยายสิ่งของ','ระบุชื่อสิ่งของให้ชัดเจน','ตอนนี้เขียนว่า {kw} · ถ้าศุลกากรยึดเพราะคำบรรยายไม่ชัด ผู้ฝากต้องจ่ายค่าปรับขั้นต่ำ 3,100 บาท และไม่ได้คืนค่าฝากส่ง ให้แก้เป็นชื่อสิ่งของจริง เช่น COTTON T-SHIRT','','{"EU"}','{}','{"EPACKET_DDP"}','{"GIFT","PERSONAL EFFECT","COMPLIMENTARY ITEM","COMMERCIAL SAMPLE","SAMPLE","GOODS","PRODUCT","MERCHANDISE","PACKAGE","PARCEL","OTHER","STUFF","THING"}','only','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.1)/3362'),
('R11A',110,'warn','tick','สหรัฐฯ · สิ่งของต้องกำกัด: พระพุทธรูป ศิลปวัตถุ โบราณวัตถุ','ขอหนังสืออนุญาตจาก กรมศิลปากร แนบไปกับพัสดุ','พบ {kw} · พระพุทธรูป ศิลปวัตถุ โบราณวัตถุเป็นสิ่งของต้องกำกัด ผู้ฝากต้องแนบหนังสือรับรองจาก กรมศิลปากร (nsw.finearts.go.th) ถ้าไม่มี ปฏิเสธรับฝาก','','{"US"}','{}','{"EMS","AIR","EPACKET"}','{"BUDDHA","AMULET","ANTIQUE","RELIC","STATUE"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3611'),
('R11B',111,'warn','tick','สหรัฐฯ · สิ่งของต้องกำกัด: พืชและส่วนต่างๆ ของพืช','ขอหนังสืออนุญาตจาก กรมวิชาการเกษตร แนบไปกับพัสดุ','พบ {kw} · พืชและส่วนต่างๆ ของพืชเป็นสิ่งของต้องกำกัด ผู้ฝากต้องแนบหนังสือรับรองจาก กรมวิชาการเกษตร (www.doa.go.th) ถ้าไม่มี ปฏิเสธรับฝาก','','{"US"}','{}','{"EMS","AIR","EPACKET"}','{"PLANT","SEED","ORCHID","BULB","SAPLING"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3611'),
('R11C',112,'warn','tick','สหรัฐฯ · สิ่งของต้องกำกัด: อาหาร ยา เครื่องสำอาง อาหารเสริม','ขอหนังสืออนุญาตจาก สำนักงานคณะกรรมการอาหารและยา แนบไปกับพัสดุ','พบ {kw} · อาหาร ยา เครื่องสำอาง อาหารเสริมเป็นสิ่งของต้องกำกัด ผู้ฝากต้องแนบหนังสือรับรองจาก สำนักงานคณะกรรมการอาหารและยา (www.fda.moph.go.th) ถ้าไม่มี ปฏิเสธรับฝาก','','{"US"}','{}','{"EMS","AIR","EPACKET"}','{"FOOD","SNACK","MEDICINE","DRUG","SUPPLEMENT","VITAMIN","COSMETIC","SKINCARE","CREAM","SERUM","LOTION"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3611'),
('R11D',113,'warn','tick','สหรัฐฯ · สิ่งของต้องกำกัด: ชิ้นส่วนยานพาหนะ','ขอหนังสืออนุญาตจาก กระทรวงอุตสาหกรรม แนบไปกับพัสดุ','พบ {kw} · ชิ้นส่วนยานพาหนะเป็นสิ่งของต้องกำกัด ผู้ฝากต้องแนบหนังสือรับรองจาก กระทรวงอุตสาหกรรม (www.industry.go.th) ถ้าไม่มี ปฏิเสธรับฝาก','','{"US"}','{}','{"EMS","AIR","EPACKET"}','{"CAR PART","AUTO PART","MOTORCYCLE PART","SPARE PART","ENGINE","BRAKE","TIRE","TYRE"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3611'),
('R11E',114,'warn','tick','สหรัฐฯ · สิ่งของต้องกำกัด: บุหรี่ ยาสูบ เครื่องดื่มแอลกอฮอล์','ขอหนังสืออนุญาตจาก กรมสรรพสามิต แนบไปกับพัสดุ','พบ {kw} · บุหรี่ ยาสูบ เครื่องดื่มแอลกอฮอล์เป็นสิ่งของต้องกำกัด ผู้ฝากต้องแนบหนังสือรับรองจาก กรมสรรพสามิต (www.excise.go.th) ถ้าไม่มี ปฏิเสธรับฝาก','','{"US"}','{}','{"EMS","AIR","EPACKET"}','{"CIGARETTE","TOBACCO","CIGAR","VAPE","E-CIGARETTE","WINE","WHISKY","WHISKEY","BEER","LIQUOR","ALCOHOL"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3611'),
('R11F',115,'warn','tick','สหรัฐฯ · สิ่งของต้องกำกัด: เครื่องวิทยุสื่อสาร อุปกรณ์โทรคมนาคม','ขอหนังสืออนุญาตจาก สำนักงาน กสทช. แนบไปกับพัสดุ','พบ {kw} · เครื่องวิทยุสื่อสาร อุปกรณ์โทรคมนาคมเป็นสิ่งของต้องกำกัด ผู้ฝากต้องแนบหนังสือรับรองจาก สำนักงาน กสทช. (www.nbtc.go.th) ถ้าไม่มี ปฏิเสธรับฝาก','','{"US"}','{}','{"EMS","AIR","EPACKET"}','{"RADIO","WALKIE TALKIE","TRANSCEIVER","ANTENNA","DRONE"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.)/3611'),
('R12',120,'stop','data','ePacket all-in (LA/LI) ไปสหรัฐฯ','ส่ง ePacket all-in ไม่ได้','ePacket all-in รับมูลค่าไม่เกิน 100 USD และน้ำหนักไม่เกิน 5 กก. · ถ้าเกิน แนะนำ ePacket (LX) ซึ่งรับได้ถึง 800 USD','มูลค่าและน้ำหนักอยู่ในเกณฑ์ ePacket all-in','{"US"}','{}','{"EPACKET_ALLIN"}','{}','contains','{}',null,'{}',false,'USD',null,100,'USD',5,null,false,'ประกาศ ปณท 20 พ.ย. 2569'),
('R12B',121,'stop','data','ePacket all-in · สิ่งของต้องกำกัด','ePacket all-in ส่งสิ่งของต้องกำกัดไม่ได้ แม้มีใบอนุญาต','พบ {kw} · แนะนำ ePacket (LX) หรือ EMS World พร้อมแนบหนังสืออนุญาต','','{"US"}','{}','{"EPACKET_ALLIN"}','{"ALCOHOL","AMULET","ANTENNA","ANTIQUE","AUTO PART","BEER","BRAKE","BUDDHA","BULB","CAR PART","CIGAR","CIGARETTE","COSMETIC","CREAM","DRONE","DRUG","E-CIGARETTE","ENGINE","LIQUOR","LOTION","MEDICINE","MOTORCYCLE PART","ORCHID","PLANT","RADIO","RELIC","SAPLING","SEED","SERUM","SKINCARE","SPARE PART","STATUE","TIRE","TOBACCO","TRANSCEIVER","TYRE","VAPE","WALKIE TALKIE","WHISKEY","WHISKY","WINE"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'ประกาศ ปณท 20 พ.ย. 2569'),
('R12C',122,'stop','data','ePacket all-in · อาหาร','ePacket all-in งดรับอาหารทุกชนิด รวมทั้งอาหารเสริม','พบ {kw} · แนะนำ EMS World หรือ ePacket (LX) และขอข้อมูล FDA จากลูกค้า','','{"US"}','{}','{"EPACKET_ALLIN"}','{"FOOD","SNACK","CANDY","CANDIES","COOKIE","BISCUIT","CHOCOLATE","TEA","COFFEE","SEASONING","SAUCE","RICE","FLOUR","NOODLE","CHILI","CURRY","NUT","DRIED FRUIT","DRIED","JERKY","MEAT","SEAFOOD","FISH","MILK POWDER","POWDERED MILK","BEVERAGE","DRINK","PROTEIN","VITAMIN","SUPPLEMENT","HONEY","PET FOOD","JAM","SPICE","HERB","COOKING OIL","GRAIN"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.1)/1921 (อ้างใน 3611)'),
('R13',130,'stop','data','ePacket (LX) ไปสหรัฐฯ','ส่ง ePacket ไปสหรัฐฯ ไม่ได้','ePacket (LX) รับมูลค่าไม่เกิน 800 USD น้ำหนักไม่เกิน 2 กก. (กว้าง+ยาว+สูง ไม่เกิน 90 ซม. ด้านยาวสุดไม่เกิน 60 ซม.) · ถ้าเกิน แนะนำ EMS World','','{"US"}','{}','{"EPACKET"}','{}','contains','{}',null,'{}',false,null,null,800,'USD',2,null,false,'ประกาศ ปณท 20 พ.ย. 2569'),
('R13B',131,'stop','data','ePacket (LX) ไปสหรัฐฯ · ที่อยู่','ePacket (LX) ส่งไปตู้ P.O. Box หรือฐานทัพ (APO/FPO/DPO) ไม่ได้','พบ {kw} ในที่อยู่ · แนะนำ ePacket all-in ซึ่งส่งไป P.O. Box และฐานทัพได้','','{"US"}','{}','{"EPACKET"}','{}','contains','{"PO BOX","P.O. BOX","P O BOX","APO","FPO","DPO"}',null,'{}',false,null,null,null,null,null,null,false,'ประกาศ ปณท 20 พ.ย. 2569'),
('R14',140,'stop','data','ePacket DDP (LE) ไป EU','ส่ง ePacket DDP ไม่ได้','ePacket DDP รับมูลค่าไม่เกิน 150 EUR ต่อชิ้น กรอกเป็น EUR เท่านั้น น้ำหนักไม่เกิน 5 กก. (ด้านยาวสุดไม่เกิน 60 ซม. กว้าง+ยาว+สูง ไม่เกิน 130 ซม.)','มูลค่า สกุลเงิน และน้ำหนักอยู่ในเกณฑ์ ePacket DDP','{"EU"}','{}','{"EPACKET_DDP"}','{}','contains','{}',null,'{}',false,'EUR',null,150,'EUR',5,null,false,'บันทึก บร.(จร.1)/3362'),
('R15',150,'warn','tick','ePacket DDP ไป EU','เปิดตรวจทุกชิ้นต่อหน้าผู้ฝาก แล้วประทับหรือเขียน "Content Checked"','ePacket DDP ต้องเปิดตรวจทุกชิ้นก่อนรับฝาก ไม่ต้องลงลายมือชื่อ · ผู้ฝากไม่ยอมให้เปิดตรวจ: ปฏิเสธรับฝาก','','{"EU"}','{}','{"EPACKET_DDP"}','{}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.1)/3362'),
('R16',160,'warn','tick','ePacket DDP ไป EU','รับชำระภาษีผ่าน Pay@Post แล้วประทับหรือเขียน "Duties Paid" บนจ่าหน้า','สแกนบาร์โค้ด Pay@Post ที่จ่าหน้าเพื่อรับชำระภาษี (เงินสด/QR) · ถ้าไม่มีข้อความ Duties Paid ศป.สภ. จะตีกลับมาที่ทำการต้นทาง','','{"EU"}','{}','{"EPACKET_DDP"}','{}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.1)/3362'),
('R16B',161,'warn','tick','ePacket DDP ไป EU','ตรวจสถานะข้อมูลฝากส่งล่วงหน้า (TPL Item) ใน D-Post Inter ว่าสำเร็จ','ถ้าขึ้น False หรือ Error Code ให้แก้ข้อมูลแล้วกด Save Change (Rebooking) ก่อนรับฝาก','','{"EU"}','{}','{"EPACKET_DDP"}','{}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.1)/3362'),
('R17',170,'stop','data','ePacket DDP ไป EU · สิ่งของต้องห้าม','สิ่งของต้องห้ามสำหรับ ePacket DDP: รับฝากไม่ได้','พบ {kw} · อยู่ในรายการสิ่งของต้องห้าม ePacket DDP (อาหารทุกชนิด ยา พืช ไม้ แม่เหล็ก แบตเตอรี่ อาวุธ พระเครื่อง ฯลฯ) · ให้ผู้ฝากนำออก หรือเลือกบริการอื่น','','{"EU"}','{}','{"EPACKET_DDP"}','{"MEDICINE","DRUG","CANNABIS","KRATOM","LIVE ANIMAL","ANIMAL","PLANT","SEED","WOOD","WOODEN","TIMBER","PORN","BANKNOTE","CASH","GOLD","CREDIT CARD","COUNTERFEIT","REPLICA","WEAPON","GUN","KNIFE","KNIVES","SWORD","AIRSOFT","BUDDHA","AMULET","STATUE","ANTIQUE","RELIGIOUS","FLAMMABLE","LIGHTER","MATCHES","MAGNET","BATTERY","BATTERIES","LITHIUM","POWER BANK","POWERBANK","FOOD","SNACK","CANDY","CANDIES","COOKIE","BISCUIT","CHOCOLATE","TEA","COFFEE","SEASONING","SAUCE","RICE","FLOUR","NOODLE","CHILI","CURRY","NUT","DRIED FRUIT","DRIED","JERKY","MEAT","SEAFOOD","FISH","MILK POWDER","POWDERED MILK","BEVERAGE","DRINK","PROTEIN","VITAMIN","SUPPLEMENT","HONEY","PET FOOD","JAM","SPICE","HERB","COOKING OIL","GRAIN"}','contains','{}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.1)/3362'),
('R18',180,'stop','data','ePacket DDP · ไซปรัส กรีซ โปรตุเกส','ไม่จัดส่งไปตู้ P.O. Box','พบ {kw} ในที่อยู่ · ให้ลูกค้าใช้ที่อยู่จริงของผู้รับ','','{"CY","GR","PT"}','{}','{"EPACKET_DDP"}','{}','contains','{"PO BOX","P.O. BOX","P O BOX"}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.1)/3362'),
('R18B',181,'stop','data','ePacket DDP · พื้นที่นอกเขตบริการ','ไม่จัดส่งไปหมู่เกาะและดินแดนในเครือของประเทศ EU','พบ {kw} ในที่อยู่ · โปรตุเกสไม่ส่ง Azores และ Madeira (รหัสไปรษณีย์ขึ้นต้นด้วย 9)','','{"EU"}','{}','{"EPACKET_DDP"}','{}','contains','{"AZORES","MADEIRA","CANARY","GUADELOUPE","MARTINIQUE","REUNION","MAYOTTE","SAINT-MARTIN","FRENCH GUIANA","GREENLAND","ARUBA","CURACAO","BONAIRE","NEW CALEDONIA","FRENCH POLYNESIA","FAROE"}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.1)/3362'),
('R18C',182,'warn','tick','ePacket DDP · โปแลนด์','ตรวจเมืองของ Packstation','พบ {kw} · โปแลนด์ส่งเข้า Packstation ได้เฉพาะ Warsaw, Wroclaw, Poznan และ Krakow','','{"PL"}','{}','{"EPACKET_DDP"}','{}','contains','{"PACKSTATION"}',null,'{}',false,null,null,null,null,null,null,false,'บันทึก บร.(จร.1)/3362')
on conflict (id) do update set sort=excluded.sort,level=excluded.level,fix=excluded.fix,scope=excluded.scope,title=excluded.title,reason=excluded.reason,ok_text=excluded.ok_text,countries=excluded.countries,exclude_countries=excluded.exclude_countries,services=excluded.services,keywords=excluded.keywords,keyword_mode=excluded.keyword_mode,label_keywords=excluded.label_keywords,require_text=excluded.require_text,categories=excluded.categories,require_value_gt0=excluded.require_value_gt0,require_currency=excluded.require_currency,require_origin=excluded.require_origin,max_value=excluded.max_value,max_value_currency=excluded.max_value_currency,max_weight=excluded.max_weight,require_category=excluded.require_category,forbid_company=excluded.forbid_company,source=excluded.source;

-- After you have made your own login (Authentication > Users > Add user), make yourself the admin:
--   update public.profiles set role = 'admin', office = 'ศูนย์ไปรษณีย์หลักสี่' where email = 'YOUR-EMAIL';

-- ---------- instruction memos shown to staff ("ตามบันทึกที่ ...") ----------
create table if not exists public.memos (
  id text primary key,
  doc_no text not null,
  doc_date date,
  kind text not null default 'บันทึกข้อความ',
  title text not null,
  issuer text not null default '',
  effective text not null default '',
  summary text[] not null default '{}',
  note text not null default '',
  updated_at timestamptz not null default now()
);
alter table public.rules add column if not exists memo_id text references public.memos(id) on update cascade on delete set null;
alter table public.memos enable row level security;
drop policy if exists "memos: everyone reads" on public.memos;
create policy "memos: everyone reads" on public.memos for select to anon, authenticated using (true);
drop policy if exists "memos: admin writes" on public.memos;
create policy "memos: admin writes" on public.memos for all to authenticated using (private.is_admin()) with check (private.is_admin());
grant select on public.memos to anon, authenticated;
grant insert, update, delete on public.memos to authenticated;
-- Memo contents are entered on admin.html (tab "บันทึกสั่งการ").

-- ---------- viewer: read-only dashboard account (stats, scan list with tracking numbers partly hidden) ----------
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check check (role in ('staff','admin','viewer'));
create or replace function private.can_view() returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role in ('admin','viewer'));
$$;
revoke execute on function private.can_view() from public, anon;
grant execute on function private.can_view() to authenticated;
create or replace function public.scan_list(since timestamptz default null)
returns table (id bigint, created_at timestamptz, office text, tracking text, country text, service text,
               first_level text, outcome text, rule_ids text[], source text)
language sql stable security definer set search_path = public as $$
  select s.id, s.created_at, s.office,
         case when s.tracking is null then null
              when private.is_admin() then s.tracking
              when char_length(s.tracking) > 10 then left(s.tracking,6) || '•••' || right(s.tracking,4)
              else left(s.tracking,2) || '•••' end,
         s.country, s.service, s.first_level, s.outcome, s.rule_ids, s.source
  from public.scans s
  where private.can_view() and (since is null or s.created_at >= since)
  order by s.created_at desc
  limit 10000;
$$;
revoke execute on function public.scan_list(timestamptz) from public, anon;
grant execute on function public.scan_list(timestamptz) to authenticated;

-- v1.8.5: pilot accuracy feedback (scan_feedback, scans.cid, scan_list with verdict)
alter table public.scans add column if not exists cid uuid;
create unique index if not exists scans_cid on public.scans (cid) where cid is not null;
create table if not exists public.scan_feedback (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  cid uuid not null,
  verdict text not null check (verdict in ('ok','bad')),
  reasons text[] not null default '{}',
  note text check (note is null or char_length(note) <= 500),
  office text check (office is null or char_length(office) <= 80)
);
create index if not exists scan_feedback_cid on public.scan_feedback (cid);
alter table public.scan_feedback enable row level security;
create policy "feedback: anyone adds" on public.scan_feedback for insert to anon, authenticated with check (true);
create policy "feedback: admin reads" on public.scan_feedback for select to authenticated using (private.is_admin());
grant insert on public.scan_feedback to anon, authenticated;
grant select on public.scan_feedback to authenticated;
drop function if exists public.scan_list(timestamptz);
create function public.scan_list(since timestamptz default null)
returns table (id bigint, created_at timestamptz, office text, tracking text, country text, service text,
               first_level text, outcome text, rule_ids text[], source text,
               verdict text, reasons text[], note text)
language sql stable security definer set search_path = public as $$
  select s.id, s.created_at, s.office,
         case when s.tracking is null then null
              when private.is_admin() then s.tracking
              when char_length(s.tracking) > 10 then left(s.tracking,6) || '•••' || right(s.tracking,4)
              else left(s.tracking,2) || '•••' end,
         s.country, s.service, s.first_level, s.outcome, s.rule_ids, s.source,
         f.verdict, f.reasons, f.note
  from public.scans s
  left join lateral (select verdict, reasons, note from public.scan_feedback fb
                     where s.cid is not null and fb.cid = s.cid order by fb.created_at desc limit 1) f on true
  where private.can_view() and (since is null or s.created_at >= since)
  order by s.created_at desc
  limit 10000;
$$;
revoke execute on function public.scan_list(timestamptz) from public, anon;
grant execute on function public.scan_list(timestamptz) to authenticated;

-- v1.8.7: rules that start on a date (blue heads-up before, real level from that day)
alter table public.rules add column if not exists starts_on date;
alter table public.rules add column if not exists level_on_start text check (level_on_start is null or level_on_start in ('stop','warn','info'));

-- v1.8.17: label photos for the admin dashboard. Private bucket "labels", admins only, 30 days.
insert into storage.buckets (id,name,public,file_size_limit,allowed_mime_types)
values ('labels','labels',false,524288,array['image/jpeg']) on conflict (id) do nothing;
create table if not exists public.app_settings (key text primary key, value jsonb not null, updated_at timestamptz not null default now());
alter table public.app_settings enable row level security;
create policy "settings: everyone reads" on public.app_settings for select to anon, authenticated using (true);
create policy "settings: admin edits" on public.app_settings for update to authenticated using (private.is_admin()) with check (private.is_admin());
revoke all on public.app_settings from anon, authenticated;
grant select on public.app_settings to anon, authenticated;
grant update on public.app_settings to authenticated;
insert into public.app_settings (key,value) values ('photo_upload','true') on conflict do nothing;
create or replace function private.can_add_photo(n text) returns boolean language plpgsql stable security definer set search_path = '' as $$
begin
  if n !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.jpg$' then return false; end if;
  return coalesce((select value = 'true'::jsonb from public.app_settings where key='photo_upload'), false)
     and exists (select 1 from public.scans where cid = left(n,36)::uuid and source = 'photo' and created_at > now() - interval '2 days');
end $$;
revoke execute on function private.can_add_photo(text) from public;
grant usage on schema private to anon, authenticated;
grant execute on function private.can_add_photo(text) to anon, authenticated;
create policy "labels: add for a fresh scan" on storage.objects for insert to anon, authenticated with check (bucket_id = 'labels' and private.can_add_photo(name));
create policy "labels: admin reads" on storage.objects for select to authenticated using (bucket_id = 'labels' and private.is_admin());
create policy "labels: admin deletes" on storage.objects for delete to authenticated using (bucket_id = 'labels' and private.is_admin());
create or replace function public.scan_photos(since timestamptz default null) returns table (id bigint, cid uuid)
language sql stable security definer set search_path = '' as $$
  select s.id, s.cid from public.scans s join storage.objects o on o.bucket_id = 'labels' and o.name = s.cid::text || '.jpg'
  where private.is_admin() and (since is null or s.created_at >= since) order by s.created_at desc limit 10000;
$$;
revoke execute on function public.scan_photos(timestamptz) from public, anon;
grant execute on function public.scan_photos(timestamptz) to authenticated;
-- Photos older than 30 days are deleted by the Edge Function supabase/functions/purge-labels, called daily by pg_cron:
-- select cron.schedule('purge-labels-daily','17 19 * * *',$$select net.http_post(url:='https://<project>.supabase.co/functions/v1/purge-labels', body:='{}'::jsonb)$$);

-- v1.8.18: rules for some tracking letters only (Courier Post Plus QC, QP ...) and rules with a last day
alter table public.rules add column if not exists prefixes text[] not null default '{}';
alter table public.rules add column if not exists ends_on date;
