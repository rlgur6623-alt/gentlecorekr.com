-- 젠틀코어 워크: Supabase 대시보드 → SQL Editor 에 통째로 붙여 넣고 Run (한 번만)

create table profiles (
  id uuid primary key references auth.users on delete cascade,
  email text,
  name text,
  approved boolean not null default false,
  is_admin boolean not null default false,
  leave_mode text not null default 'year' check (leave_mode in ('year','month')),
  leave_days numeric not null default 15 check (leave_days between 0 and 366),
  goal_hours numeric not null default 40 check (goal_hours between 1 and 100),
  -- 중계 함수가 이 주소를 서버에서 불러오므로 구글 캘린더 주소만 허용한다
  ical_url text check (ical_url like 'https://calendar.google.com/calendar/ical/%'),
  has_ical boolean generated always as (ical_url is not null) stored
);

create table attendance (
  user_id uuid not null default auth.uid() references profiles on delete cascade,
  day date not null,
  t_in timestamptz not null,
  t_out timestamptz,
  breaks jsonb not null default '[]',
  overtime jsonb not null default '[]', -- 퇴근 뒤 다시 일한 구간 [{s,e}]
  primary key (user_id, day)
);

create table leaves (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references profiles on delete cascade,
  day date not null,
  amount numeric not null default 1 check (amount in (0.25, 0.5, 1)),
  note text,
  unique (user_id, day)
);

create function is_approved() returns boolean
language sql security definer stable set search_path = public as
$$ select coalesce((select approved from profiles where id = auth.uid()), false) $$;

-- 가입하면 프로필이 생긴다. 맨 처음 가입한 사람이 관리자이며 자동 승인된다.
create function handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare first boolean;
begin
  select not exists (select 1 from profiles) into first;
  insert into profiles (id, email, name, approved, is_admin)
  values (new.id, new.email, coalesce(nullif(new.raw_user_meta_data->>'name', ''), split_part(new.email, '@', 1)), first, first);
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users
for each row execute function handle_new_user();

create function approve_member(uid uuid, ok boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not coalesce((select is_admin from profiles where id = auth.uid()), false) then
    raise exception '관리자만 승인할 수 있습니다';
  end if;
  update profiles set approved = ok where id = uid and not is_admin;
end $$;
revoke execute on function approve_member(uuid, boolean) from public, anon;
grant execute on function approve_member(uuid, boolean) to authenticated;

alter table profiles enable row level security;
alter table attendance enable row level security;
alter table leaves enable row level security;

-- 프로필: 승인·관리자 칸은 직접 못 바꾸고, 캘린더 비공개 주소는 누구도 읽지 못한다
revoke all on profiles from anon, authenticated;
grant select (id, email, name, approved, is_admin, leave_mode, leave_days, goal_hours, has_ical) on profiles to authenticated;
grant update (name, leave_mode, leave_days, goal_hours, ical_url) on profiles to authenticated;
create policy profiles_read on profiles for select to authenticated using (id = auth.uid() or is_approved());
create policy profiles_edit on profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- 근태·휴가: 승인된 회원끼리 서로 보고, 자기 것만 고친다
revoke all on attendance, leaves from anon;
grant select, insert, update, delete on attendance, leaves to authenticated;
create policy attendance_read on attendance for select to authenticated using (is_approved());
create policy attendance_own on attendance for all to authenticated
  using (is_approved() and user_id = auth.uid()) with check (is_approved() and user_id = auth.uid());
create policy leaves_read on leaves for select to authenticated using (is_approved());
create policy leaves_own on leaves for all to authenticated
  using (is_approved() and user_id = auth.uid()) with check (is_approved() and user_id = auth.uid());
