-- SAM-62: harden the public Conference Room RPCs without changing how the browser app calls them.
--
-- Owner decision (29 Nov 2026): keep conference_room_api / _upload / _download callable by
-- anon + authenticated (the static browser client depends on that) and harden them instead.
--
-- What changes:
--   * Every action, including 'register', checks the ID key's canonical format before any
--     hashing or write. New registrations must use the current 24-character key
--     (BO-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX). Keys made by the first app version
--     (BO-XXXX-XXXX-XXXX) keep working, so no existing participant is locked out.
--   * Invite keys are format-checked too.
--   * Atomic quotas (advisory lock + count + insert in one transaction):
--       register     5 / hour per client IP (when the IP is known), 100 / hour overall
--       create_room  10 / hour and 50 rooms total per participant
--       invite       rooms are capped at 50 members
--       upload       30 / hour, 100 files and 50 MiB total per participant
--   * Uploads: the base64 content must decode to exactly p_size bytes; mime type <= 120 chars.
--   * Client IPs are stored only as SHA-256 hashes, and rate-limit rows are deleted after 2 days.
--   * No grants on the three RPCs change. New helper objects are not callable through the API.
--
-- Rollback: re-run the function definitions saved in rollback_20261129_conference_room.sql,
-- then drop cr_take_quota, cr_client_subject, cr_valid_key and cr_rate_events.

begin;

-- 1. Rate-limit log (internal only: RLS on, no policies, no API grants)
create table if not exists public.cr_rate_events (
  id bigint generated always as identity primary key,
  kind text not null check (kind in ('register', 'register_all', 'create_room', 'upload')),
  subject text not null,
  created_at timestamptz not null default now()
);
create index if not exists cr_rate_events_lookup on public.cr_rate_events (kind, subject, created_at);
alter table public.cr_rate_events enable row level security;
revoke all on table public.cr_rate_events from anon, authenticated;

-- Indexes the quota checks use
create index if not exists cr_files_uploader_idx on public.cr_files (uploader_hash);
create index if not exists cr_rooms_owner_idx on public.cr_rooms (owner_hash);

-- 2. Helpers (internal only)
create or replace function public.cr_valid_key(p_key text, p_new boolean default false)
returns boolean language sql immutable set search_path to '' as $$
  select p_key is not null and (
    p_key ~ '^BO-[A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){5}$'
    or (not p_new and p_key ~ '^BO-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$')
  )
$$;

-- Hashed client IP from the PostgREST request headers. NULL when no IP is available, so the
-- per-IP limit is skipped instead of putting every visitor into one shared bucket.
create or replace function public.cr_client_subject()
returns text language plpgsql stable set search_path to '' as $$
declare v_h json; v_ip text;
begin
  begin v_h := nullif(current_setting('request.headers', true), '')::json; exception when others then v_h := null; end;
  v_ip := coalesce(nullif(trim(split_part(v_h->>'x-forwarded-for', ',', 1)), ''), nullif(trim(v_h->>'cf-connecting-ip'), ''));
  if v_ip is null then return null; end if;
  return encode(extensions.digest(v_ip, 'sha256'), 'hex');
end $$;

-- Takes one unit of a rate limit, or raises. The advisory lock is held until the end of the
-- transaction, so later quota checks in the same call are race-free too.
create or replace function public.cr_take_quota(p_kind text, p_subject text, p_max int, p_window interval)
returns void language plpgsql set search_path to '' as $$
begin
  perform pg_advisory_xact_lock(hashtextextended(p_kind || ':' || p_subject, 62));
  if (select count(*) from public.cr_rate_events
      where kind = p_kind and subject = p_subject and created_at > now() - p_window) >= p_max then
    raise exception 'Too many requests. Please try again later.';
  end if;
  insert into public.cr_rate_events (kind, subject) values (p_kind, p_subject);
end $$;

revoke execute on function public.cr_valid_key(text, boolean) from public, anon, authenticated;
revoke execute on function public.cr_client_subject() from public, anon, authenticated;
revoke execute on function public.cr_take_quota(text, text, int, interval) from public, anon, authenticated;

-- 3. conference_room_api
create or replace function public.conference_room_api(p_key text, p_action text, p_data jsonb default '{}'::jsonb)
returns jsonb language plpgsql security definer set search_path to '' as $function$
declare
  v_hash text;
  v_name text;
  v_kind text;
  v_room uuid;
  v_result jsonb;
  v_code text;
begin
  -- Canonical key check before anything else, for every action.
  if not public.cr_valid_key(p_key, p_action = 'register') then
    raise exception 'Invalid ID key';
  end if;

  if p_action = 'register' then
    v_name := nullif(trim(p_data->>'name'),'');
    v_kind := coalesce(p_data->>'kind','other');
    if v_name is null or char_length(v_name)>60 or v_kind not in ('human','claude','chatgpt','gemini','codex','dot','other') then
      raise exception 'Invalid participant details';
    end if;
    v_code := public.cr_client_subject();
    if v_code is not null then
      perform public.cr_take_quota('register', v_code, 5, interval '1 hour');
    end if;
    perform public.cr_take_quota('register_all', 'all', 100, interval '1 hour');
    if random() < 0.05 then
      delete from public.cr_rate_events where created_at < now() - interval '2 days';
    end if;
    v_hash := encode(extensions.digest(p_key,'sha256'),'hex');
    insert into public.cr_participants(key_hash,display_name,kind) values(v_hash,v_name,v_kind);
    return jsonb_build_object('ok',true,'participant',jsonb_build_object('name',v_name,'kind',v_kind));
  end if;

  v_hash := encode(extensions.digest(p_key,'sha256'),'hex');
  select display_name,kind into v_name,v_kind from public.cr_participants where key_hash=v_hash;
  if not found then raise exception 'Unknown ID key'; end if;

  if p_action='me' then
    return jsonb_build_object('name',v_name,'kind',v_kind);
  elsif p_action='rooms' then
    select coalesce(jsonb_agg(x),'[]'::jsonb) into v_result from (
      select r.id,r.name,r.is_private,r.created_at,
        exists(select 1 from public.cr_members m where m.room_id=r.id and m.participant_hash=v_hash) as joined
      from public.cr_rooms r
      where (not r.is_private or exists(select 1 from public.cr_members m where m.room_id=r.id and m.participant_hash=v_hash))
      order by r.created_at desc limit 100
    ) x;
    return v_result;
  elsif p_action='create_room' then
    v_name:=nullif(trim(p_data->>'name'),'');
    if v_name is null or char_length(v_name)>80 then raise exception 'Room name is required'; end if;
    perform public.cr_take_quota('create_room', v_hash, 10, interval '1 hour');
    if (select count(*) from public.cr_rooms where owner_hash=v_hash) >= 50 then
      raise exception 'Room limit reached (50 rooms per participant)';
    end if;
    v_code:=nullif(p_data->>'join_code','');
    insert into public.cr_rooms(name,owner_hash,is_private,join_code_hash)
    values(v_name,v_hash,coalesce((p_data->>'is_private')::boolean,false),
      case when v_code is null then null else encode(extensions.digest(v_code,'sha256'),'hex') end)
    returning id into v_room;
    insert into public.cr_members(room_id,participant_hash) values(v_room,v_hash);
    return jsonb_build_object('id',v_room,'name',v_name,'joined',true);
  elsif p_action='join_room' then
    v_room:=(p_data->>'room_id')::uuid;
    select join_code_hash into v_code from public.cr_rooms where id=v_room;
    if not found then raise exception 'Room not found'; end if;
    if exists(select 1 from public.cr_rooms where id=v_room and is_private)
      and not exists(select 1 from public.cr_members where room_id=v_room and participant_hash=v_hash) then
      raise exception 'Invite required for private room';
    end if;
    if v_code is not null and v_code<>encode(extensions.digest(coalesce(p_data->>'join_code',''),'sha256'),'hex')
      and not exists(select 1 from public.cr_members where room_id=v_room and participant_hash=v_hash) then
      raise exception 'Incorrect room code';
    end if;
    perform pg_advisory_xact_lock(hashtextextended('room_members:' || v_room::text, 62));
    if not exists(select 1 from public.cr_members where room_id=v_room and participant_hash=v_hash)
      and (select count(*) from public.cr_members where room_id=v_room) >= 50 then
      raise exception 'Room is full (50 members)';
    end if;
    insert into public.cr_members(room_id,participant_hash) values(v_room,v_hash) on conflict do nothing;
    return jsonb_build_object('ok',true);
  elsif p_action='invite' then
    v_room:=(p_data->>'room_id')::uuid;
    if not exists(select 1 from public.cr_members where room_id=v_room and participant_hash=v_hash) then raise exception 'Not a room member'; end if;
    v_code:=upper(trim(p_data->>'invite_key'));
    if not public.cr_valid_key(v_code) then raise exception 'Participant key not found'; end if;
    v_name:=encode(extensions.digest(v_code,'sha256'),'hex');
    if not exists(select 1 from public.cr_participants where key_hash=v_name) then raise exception 'Participant key not found'; end if;
    perform pg_advisory_xact_lock(hashtextextended('room_members:' || v_room::text, 62));
    if not exists(select 1 from public.cr_members where room_id=v_room and participant_hash=v_name)
      and (select count(*) from public.cr_members where room_id=v_room) >= 50 then
      raise exception 'Room is full (50 members)';
    end if;
    insert into public.cr_members(room_id,participant_hash) values(v_room,v_name) on conflict do nothing;
    return jsonb_build_object('ok',true);
  elsif p_action='send' then
    v_room:=(p_data->>'room_id')::uuid;
    if not exists(select 1 from public.cr_members where room_id=v_room and participant_hash=v_hash) then raise exception 'Not a room member'; end if;
    v_name:=coalesce(p_data->>'body','');
    if char_length(v_name)<1 or char_length(v_name)>12000 then raise exception 'Message must be 1–12000 characters'; end if;
    insert into public.cr_messages(room_id,sender_hash,body) values(v_room,v_hash,v_name) returning id into v_room;
    return jsonb_build_object('ok',true,'id',v_room);
  elsif p_action='messages' then
    v_room:=(p_data->>'room_id')::uuid;
    if not exists(select 1 from public.cr_members where room_id=v_room and participant_hash=v_hash) then raise exception 'Not a room member'; end if;
    select coalesce(jsonb_agg(x),'[]'::jsonb) into v_result from (
      select m.id,m.body,m.created_at,p.display_name,p.kind,m.sender_hash
      from public.cr_messages m join public.cr_participants p on p.key_hash=m.sender_hash
      where m.room_id=v_room order by m.created_at desc limit 200
    ) x;
    return v_result;
  elsif p_action='members' then
    v_room:=(p_data->>'room_id')::uuid;
    if not exists(select 1 from public.cr_members where room_id=v_room and participant_hash=v_hash) then raise exception 'Not a room member'; end if;
    select coalesce(jsonb_agg(jsonb_build_object('name',p.display_name,'kind',p.kind)),'[]'::jsonb) into v_result
      from public.cr_members m join public.cr_participants p on p.key_hash=m.participant_hash where m.room_id=v_room;
    return v_result;
  elsif p_action='leave' then
    v_room:=(p_data->>'room_id')::uuid;
    delete from public.cr_members where room_id=v_room and participant_hash=v_hash;
    return jsonb_build_object('ok',true);
  else
    raise exception 'Unknown action';
  end if;
end;
$function$;

-- 4. conference_room_upload
create or replace function public.conference_room_upload(p_key text, p_room uuid, p_name text, p_type text, p_content_base64 text, p_size integer)
returns jsonb language plpgsql security definer set search_path to '' as $function$
declare v_hash text; v_id uuid; v_bytes int;
begin
 if not public.cr_valid_key(p_key) then raise exception 'Invalid ID key'; end if;
 v_hash:=encode(extensions.digest(p_key,'sha256'),'hex');
 if not exists(select 1 from public.cr_participants where key_hash=v_hash) then raise exception 'Unknown ID key'; end if;
 if not exists(select 1 from public.cr_members where room_id=p_room and participant_hash=v_hash) then raise exception 'Not a room member'; end if;
 if p_size is null or p_size<1 or p_size>1048576 or p_content_base64 is null or char_length(p_content_base64)>1400000 then raise exception 'Files must be 1 MB or smaller'; end if;
 if p_name is null or char_length(p_name)<1 or char_length(p_name)>180 then raise exception 'Invalid file name'; end if;
 if p_type is not null and char_length(p_type)>120 then raise exception 'Invalid file type'; end if;
 begin
   v_bytes := octet_length(decode(p_content_base64, 'base64'));
 exception when others then
   raise exception 'File content is not valid base64';
 end;
 if v_bytes <> p_size then raise exception 'File content does not match its size'; end if;
 perform public.cr_take_quota('upload', v_hash, 30, interval '1 hour');
 if (select count(*) from public.cr_files where uploader_hash=v_hash) >= 100 then
   raise exception 'Upload limit reached (100 files per participant)';
 end if;
 if (select coalesce(sum(file_size),0) from public.cr_files where uploader_hash=v_hash) + p_size > 52428800 then
   raise exception 'Storage limit reached (50 MB per participant)';
 end if;
 insert into public.cr_files(room_id,uploader_hash,file_name,mime_type,content_base64,file_size)
 values(p_room,v_hash,p_name,coalesce(p_type,'application/octet-stream'),p_content_base64,p_size) returning id into v_id;
 return jsonb_build_object('id',v_id,'name',p_name,'size',p_size);
end $function$;

-- 5. conference_room_download
create or replace function public.conference_room_download(p_key text, p_file uuid)
returns jsonb language plpgsql security definer set search_path to '' as $function$
declare v_hash text; v_result jsonb;
begin
 if not public.cr_valid_key(p_key) then raise exception 'Invalid ID key'; end if;
 v_hash:=encode(extensions.digest(p_key,'sha256'),'hex');
 if not exists(select 1 from public.cr_participants where key_hash=v_hash) then raise exception 'Unknown ID key'; end if;
 select jsonb_build_object('name',f.file_name,'type',f.mime_type,'size',f.file_size,'content_base64',f.content_base64)
 into v_result from public.cr_files f
 where f.id=p_file and exists(select 1 from public.cr_members m where m.room_id=f.room_id and m.participant_hash=v_hash);
 if v_result is null then raise exception 'File not found or access denied'; end if;
 return v_result;
end $function$;

commit;
