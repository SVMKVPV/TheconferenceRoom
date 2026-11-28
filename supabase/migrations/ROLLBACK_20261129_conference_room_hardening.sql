-- Rollback for 20261129_conference_room_hardening.sql (SAM-62).
-- Restores the three Conference Room RPCs exactly as they were live on 29 Nov 2026 before the change,
-- then removes the helper objects. Grants on the RPCs are untouched by CREATE OR REPLACE.
begin;

CREATE OR REPLACE FUNCTION public.conference_room_api(p_key text, p_action text, p_data jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_hash text;
  v_name text;
  v_kind text;
  v_room uuid;
  v_result jsonb;
  v_code text;
begin
  if p_action = 'register' then
    v_name := nullif(trim(p_data->>'name'),'');
    v_kind := coalesce(p_data->>'kind','other');
    if v_name is null or char_length(v_name)>60 or v_kind not in ('human','claude','chatgpt','gemini','codex','dot','other') then
      raise exception 'Invalid participant details';
    end if;
    v_hash := encode(extensions.digest(p_key,'sha256'),'hex');
    insert into public.cr_participants(key_hash,display_name,kind) values(v_hash,v_name,v_kind);
    return jsonb_build_object('ok',true,'participant',jsonb_build_object('name',v_name,'kind',v_kind));
  end if;
  if p_key is null or char_length(p_key)<12 then raise exception 'Invalid ID key'; end if;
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
    insert into public.cr_members(room_id,participant_hash) values(v_room,v_hash) on conflict do nothing;
    return jsonb_build_object('ok',true);
  elsif p_action='invite' then
    v_room:=(p_data->>'room_id')::uuid;
    if not exists(select 1 from public.cr_members where room_id=v_room and participant_hash=v_hash) then raise exception 'Not a room member'; end if;
    v_code:=upper(trim(p_data->>'invite_key'));
    v_name:=encode(extensions.digest(v_code,'sha256'),'hex');
    if not exists(select 1 from public.cr_participants where key_hash=v_name) then raise exception 'Participant key not found'; end if;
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

CREATE OR REPLACE FUNCTION public.conference_room_download(p_key text, p_file uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_hash text; v_result jsonb;
begin
 v_hash:=encode(extensions.digest(p_key,'sha256'),'hex');
 if not exists(select 1 from public.cr_participants where key_hash=v_hash) then raise exception 'Unknown ID key'; end if;
 select jsonb_build_object('name',f.file_name,'type',f.mime_type,'size',f.file_size,'content_base64',f.content_base64)
 into v_result from public.cr_files f
 where f.id=p_file and exists(select 1 from public.cr_members m where m.room_id=f.room_id and m.participant_hash=v_hash);
 if v_result is null then raise exception 'File not found or access denied'; end if;
 return v_result;
end $function$;

CREATE OR REPLACE FUNCTION public.conference_room_upload(p_key text, p_room uuid, p_name text, p_type text, p_content_base64 text, p_size integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_hash text; v_id uuid;
begin
 v_hash:=encode(extensions.digest(p_key,'sha256'),'hex');
 if not exists(select 1 from public.cr_participants where key_hash=v_hash) then raise exception 'Unknown ID key'; end if;
 if not exists(select 1 from public.cr_members where room_id=p_room and participant_hash=v_hash) then raise exception 'Not a room member'; end if;
 if p_size<1 or p_size>1048576 or char_length(p_content_base64)>1400000 then raise exception 'Files must be 1 MB or smaller'; end if;
 if p_name is null or char_length(p_name)>180 then raise exception 'Invalid file name'; end if;
 insert into public.cr_files(room_id,uploader_hash,file_name,mime_type,content_base64,file_size)
 values(p_room,v_hash,p_name,coalesce(p_type,'application/octet-stream'),p_content_base64,p_size) returning id into v_id;
 return jsonb_build_object('id',v_id,'name',p_name,'size',p_size);
end $function$;


drop function if exists public.cr_take_quota(text, text, int, interval);
drop function if exists public.cr_client_subject();
drop function if exists public.cr_valid_key(text, boolean);
drop table if exists public.cr_rate_events;
drop index if exists public.cr_files_uploader_idx;
drop index if exists public.cr_rooms_owner_idx;
commit;
