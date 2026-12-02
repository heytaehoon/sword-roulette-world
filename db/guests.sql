-- 게스트(친구) 계정: 인원 제한 가입 + 관리자(태훈) 설정
-- Supabase SQL Editor에서 한 번 실행하면 돼요. 여러 번 실행해도 괜찮아요.
-- 비밀번호 같은 비밀 정보는 들어 있지 않아요.

alter table public.members add column if not exists guest boolean not null default false;

create table if not exists public.guest_settings (
  id int primary key default 1 check (id = 1),
  open boolean not null default true,
  max_guests int not null default 10 check (max_guests between 0 and 500)
);
insert into public.guest_settings (id) values (1) on conflict (id) do nothing;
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
create or replace function public.admin_guests() returns json
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_guest_admin() then raise exception 'not admin'; end if;
  return (select json_build_object('open', s.open, 'max', s.max_guests,
    'guests', coalesce((select json_agg(json_build_object('name', m.name, 'at', u.created_at, 'last', u.last_sign_in_at) order by u.created_at)
                        from public.members m join auth.users u on u.id = m.user_id where m.guest), '[]'::json))
    from public.guest_settings s where s.id = 1);
end $$;
revoke all on function public.admin_guests() from public, anon;
grant execute on function public.admin_guests() to authenticated;

-- 관리자: 열기/닫기, 최대 인원 바꾸기
create or replace function public.admin_set_guests(p_open boolean, p_max int) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_guest_admin() then raise exception 'not admin'; end if;
  update public.guest_settings set open = p_open, max_guests = greatest(0, least(500, p_max)) where id = 1;
end $$;
revoke all on function public.admin_set_guests(boolean, int) from public, anon;
grant execute on function public.admin_set_guests(boolean, int) to authenticated;

-- 관리자: 게스트 내보내기 (계정과 저장 기록 삭제)
create or replace function public.admin_remove_guest(p_name text) returns void
language plpgsql security definer set search_path = '' as $$
declare uid uuid;
begin
  if not public.is_guest_admin() then raise exception 'not admin'; end if;
  select user_id into uid from public.members where guest and name = p_name;
  if uid is not null then delete from auth.users where id = uid; end if;
end $$;
revoke all on function public.admin_remove_guest(text) from public, anon;
grant execute on function public.admin_remove_guest(text) to authenticated;

select * from public.guest_status();
