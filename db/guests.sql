-- 게스트(친구) 계정: 인원 제한 가입 + 관리자(태훈) 설정 + 가족 비밀번호 없애기
-- Supabase SQL Editor에서 한 번 실행하면 돼요. 여러 번 실행해도 괜찮아요.
-- 비밀번호 같은 비밀 정보는 들어 있지 않아요.
-- 관리(👑) 비밀번호 = 이 파일을 처음 실행할 때의 태훈 계정 비밀번호예요.

alter table public.members add column if not exists guest boolean not null default false;

create table if not exists public.guest_settings (
  id int primary key default 1 check (id = 1),
  open boolean not null default false,
  max_guests int not null default 0 check (max_guests between 0 and 500)
);
alter table public.guest_settings add column if not exists admin_pin text;
alter table public.guest_settings add column if not exists pin_fails int not null default 0;
alter table public.guest_settings add column if not exists pin_locked_until timestamptz;
insert into public.guest_settings (id) values (1) on conflict (id) do nothing;
-- 관리 비밀번호: 태훈 계정의 지금 비밀번호를 (가족 비밀번호를 없애기 전에) 옮겨 둬요
update public.guest_settings set admin_pin = (select encrypted_password from auth.users where email = 'taehoon@sword-roulette.game')
  where id = 1 and admin_pin is null;
alter table public.guest_settings enable row level security;
revoke all on public.guest_settings from anon, authenticated;

-- 관리자 = 태훈 계정
create or replace function public.is_guest_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from auth.users u join public.members m on m.user_id = u.id
                 where u.id = (select auth.uid()) and u.email = 'taehoon@sword-roulette.game' and not m.guest);
$$;
revoke all on function public.is_guest_admin() from public, anon;
grant execute on function public.is_guest_admin() to authenticated;

-- 태훈 계정 + 관리 비밀번호 확인 (5번 틀리면 10분 잠금). 'ok' / 'not_admin' / 'locked' / 'wrong_pin'
-- (틀린 횟수가 저장되도록 오류를 내지 않고 결과 글자로 돌려줘요)
drop function if exists public.check_admin(text);
create or replace function public.check_admin(p_pin text) returns text
language plpgsql security definer set search_path = '' as $$
declare s record;
begin
  if not public.is_guest_admin() then return 'not_admin'; end if;
  select * into s from public.guest_settings where id = 1 for update;
  if s.pin_locked_until is not null and s.pin_locked_until > now() then return 'locked'; end if;
  if s.admin_pin is null or p_pin is null or extensions.crypt(p_pin, s.admin_pin) <> s.admin_pin then
    update public.guest_settings set
      pin_locked_until = case when pin_fails + 1 >= 5 then now() + interval '10 minutes' else null end,
      pin_fails = case when pin_fails + 1 >= 5 then 0 else pin_fails + 1 end where id = 1;
    return case when s.pin_fails + 1 >= 5 then 'locked' else 'wrong_pin' end;
  end if;
  update public.guest_settings set pin_fails = 0, pin_locked_until = null where id = 1;
  return 'ok';
end $$;
revoke all on function public.check_admin(text) from public, anon, authenticated;

-- 게스트 로그인용 이메일: 이름 글자를 16진수로 바꾼 것 (화면 코드와 똑같이 만들어요)
create or replace function public.guest_email(p_name text) returns text
language sql immutable set search_path = '' as $$
  select 'g' || encode(convert_to(lower(btrim(p_name)), 'UTF8'), 'hex') || '@sword-roulette.game';
$$;

-- 누구나 볼 수 있는 남은 자리
create or replace function public.guest_status() returns json
language sql stable security definer set search_path = '' as $$
  select json_build_object('open', s.open, 'max', s.max_guests,
    'count', (select count(*) from public.members where guest))
  from public.guest_settings s where s.id = 1;
$$;
revoke all on function public.guest_status() from public;
grant execute on function public.guest_status() to anon, authenticated;

-- 게스트 가입: 열려 있고 자리가 남아 있을 때만
create or replace function public.guest_signup(p_name text, p_pw text) returns text
language plpgsql security definer set search_path = '' as $$
declare s record; nm text := btrim(p_name); em text; uid uuid; n int;
begin
  if nm !~ '^[가-힣A-Za-z0-9_]{2,10}$' then return 'bad_name'; end if;
  if p_pw is null or length(p_pw) < 6 or length(p_pw) > 64 then return 'bad_pw'; end if;
  select * into s from public.guest_settings where id = 1 for update;
  if not s.open then return 'closed'; end if;
  select count(*) into n from public.members where guest;
  if n >= s.max_guests then return 'full'; end if;
  if exists (select 1 from public.members where lower(name) = lower(nm)) then return 'taken'; end if;
  em := public.guest_email(nm);
  if exists (select 1 from auth.users where email = em) then return 'taken'; end if;
  uid := gen_random_uuid();
  insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
    raw_app_meta_data, raw_user_meta_data, created_at, updated_at, confirmation_token, email_change, email_change_token_new, recovery_token)
  values ('00000000-0000-0000-0000-000000000000', uid, 'authenticated', 'authenticated', em,
    extensions.crypt(p_pw, extensions.gen_salt('bf')), now(), '{"provider":"email","providers":["email"]}', '{}', now(), now(), '', '', '', '');
  insert into auth.identities (id, user_id, provider_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
  values (gen_random_uuid(), uid, uid::text, jsonb_build_object('sub', uid::text, 'email', em, 'email_verified', true), 'email', now(), now(), now());
  insert into public.members (user_id, name, guest) values (uid, nm, true);
  return 'ok';
end $$;
revoke all on function public.guest_signup(text, text) from public;
grant execute on function public.guest_signup(text, text) to anon, authenticated;

-- 관리자: 설정과 게스트 목록 보기
drop function if exists public.admin_guests();
drop function if exists public.admin_set_guests(boolean, int);
drop function if exists public.admin_remove_guest(text);
create or replace function public.admin_guests(p_pin text) returns json
language plpgsql security definer set search_path = '' as $$
declare r text := public.check_admin(p_pin);
begin
  if r <> 'ok' then return json_build_object('error', r); end if;
  return (select json_build_object('open', s.open, 'max', s.max_guests,
    'guests', coalesce((select json_agg(json_build_object('name', m.name, 'at', u.created_at, 'last', u.last_sign_in_at) order by u.created_at)
                        from public.members m join auth.users u on u.id = m.user_id where m.guest), '[]'::json))
    from public.guest_settings s where s.id = 1);
end $$;
revoke all on function public.admin_guests(text) from public, anon;
grant execute on function public.admin_guests(text) to authenticated;

-- 관리자: 열기/닫기, 최대 인원 바꾸기
create or replace function public.admin_set_guests(p_pin text, p_open boolean, p_max int) returns text
language plpgsql security definer set search_path = '' as $$
declare r text := public.check_admin(p_pin);
begin
  if r <> 'ok' then return r; end if;
  update public.guest_settings set open = p_open, max_guests = greatest(0, least(500, coalesce(p_max, 0))) where id = 1;
  return 'ok';
end $$;
revoke all on function public.admin_set_guests(text, boolean, int) from public, anon;
grant execute on function public.admin_set_guests(text, boolean, int) to authenticated;

-- 관리자: 게스트 내보내기 (계정과 저장 기록 삭제)
create or replace function public.admin_remove_guest(p_pin text, p_name text) returns text
language plpgsql security definer set search_path = '' as $$
declare uid uuid; r text := public.check_admin(p_pin);
begin
  if r <> 'ok' then return r; end if;
  select user_id into uid from public.members where guest and name = p_name;
  if uid is not null then delete from auth.users where id = uid; end if;
  return 'ok';
end $$;
revoke all on function public.admin_remove_guest(text, text) from public, anon;
grant execute on function public.admin_remove_guest(text, text) to authenticated;

-- 가족 캐릭터 비밀번호 없애기: 모든 가족 계정이 화면 코드에 있는 같은 공용 비밀번호를 써요
update auth.users u set encrypted_password = extensions.crypt('ability-sword-family', extensions.gen_salt('bf'))
  from public.members m where m.user_id = u.id and not m.guest
  and u.email in ('jun@sword-roulette.game','justin@sword-roulette.game','taehoon@sword-roulette.game','jinsan@sword-roulette.game','bigaunt@sword-roulette.game','jjak@sword-roulette.game');

select * from public.guest_status();
