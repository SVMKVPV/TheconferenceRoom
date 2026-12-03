-- Screen-share signaling for The Conference Room.
-- Requires 20261129_conference_room_hardening.sql (uses public.cr_valid_key).
--
-- Video never touches the database: it goes browser to browser (WebRTC). This only relays the
-- small connection messages (offer, answer, network candidates) between members of the same room.
--
-- Safeguards (review on PR #1):
--   * Same canonical ID-key check as every other RPC (cr_valid_key), then room membership.
--   * Peer caps enforced on the server, atomically (per-room advisory lock):
--       6 active peers per room, 3 active peers (tabs) per participant. Responses are bounded.
--   * Atomic per-peer rate limits (one upserted counter row per peer, action and minute):
--       signal 300/min, presence 60/min, poll 120/min. The browser uses 40/min for each poll.
--   * Signal bodies are schema-checked: only offer / answer / candidate, exact keys, typed and
--     size-bounded fields, SDP must start with "v=0".
--   * No global cleanup on the request path. Each presence call removes at most 20 stale peers,
--     200 old signals and the caller's own old quota rows, all in its own room and all indexed.
--     cr_rtc_cleanup(limit) does bounded global cleanup and is meant for pg_cron; it is not
--     callable through the API.
--   * Tables have RLS on, no policies and no API grants. Only conference_room_rtc is callable
--     (anon + authenticated, like the other Conference Room RPCs).
--
-- Rollback: supabase/migrations/ROLLBACK_20261130_screen_share_signaling.sql

begin;

create table if not exists public.cr_rtc_peers (
  peer_id text primary key check (peer_id ~ '^[a-f0-9-]{36}$'),
  room_id uuid not null references public.cr_rooms(id) on delete cascade,
  participant_hash text not null references public.cr_participants(key_hash) on delete cascade,
  sharing boolean not null default false,
  seen timestamptz not null default now()
);
create index if not exists cr_rtc_peers_room_seen_idx on public.cr_rtc_peers (room_id, seen);
create index if not exists cr_rtc_peers_owner_seen_idx on public.cr_rtc_peers (participant_hash, seen);
create index if not exists cr_rtc_peers_seen_idx on public.cr_rtc_peers (seen);
alter table public.cr_rtc_peers enable row level security;

create table if not exists public.cr_rtc_signals (
  id bigint generated always as identity primary key,
  room_id uuid not null references public.cr_rooms(id) on delete cascade,
  from_peer text not null,
  to_peer text not null,
  body jsonb not null,
  created timestamptz not null default now()
);
create index if not exists cr_rtc_signals_to_idx on public.cr_rtc_signals (to_peer, id);
create index if not exists cr_rtc_signals_from_idx on public.cr_rtc_signals (from_peer);
create index if not exists cr_rtc_signals_room_created_idx on public.cr_rtc_signals (room_id, created);
create index if not exists cr_rtc_signals_created_idx on public.cr_rtc_signals (created);
alter table public.cr_rtc_signals enable row level security;

create table if not exists public.cr_rtc_quota (
  peer_id text not null,
  action text not null check (action in ('signal', 'presence', 'poll')),
  bucket timestamptz not null,
  n int not null default 1,
  primary key (peer_id, action, bucket)
);
create index if not exists cr_rtc_quota_bucket_idx on public.cr_rtc_quota (bucket);
alter table public.cr_rtc_quota enable row level security;

revoke all on table public.cr_rtc_peers, public.cr_rtc_signals, public.cr_rtc_quota from anon, authenticated;

-- One unit of a per-peer, per-minute quota. The upsert takes a row lock, so concurrent calls
-- are counted exactly. Raises when the limit is passed.
create or replace function public.cr_rtc_take(p_peer text, p_action text, p_max int)
returns void language plpgsql set search_path to '' as $$
declare v_n int;
begin
  insert into public.cr_rtc_quota as q (peer_id, action, bucket, n)
  values (p_peer, p_action, date_trunc('minute', now()), 1)
  on conflict (peer_id, action, bucket) do update set n = q.n + 1
  returning q.n into v_n;
  if v_n > p_max then
    raise exception 'Too many requests. Please slow down.';
  end if;
end $$;

-- Strict shape check for a signaling message.
create or replace function public.cr_rtc_valid_signal(p_body jsonb)
returns boolean language plpgsql immutable set search_path to '' as $$
declare v_c jsonb; v_keys text[];
begin
  if p_body is null or jsonb_typeof(p_body) <> 'object' or octet_length(p_body::text) > 24000 then
    return false;
  end if;
  select coalesce(array_agg(k order by k), '{}') into v_keys from jsonb_object_keys(p_body) k;

  if p_body->>'type' in ('offer', 'answer') then
    return v_keys = array['sdp', 'type']
      and jsonb_typeof(p_body->'sdp') = 'string'
      and char_length(p_body->>'sdp') between 10 and 20000
      and left(p_body->>'sdp', 3) = 'v=0';
  elsif p_body->>'type' = 'candidate' then
    if v_keys <> array['candidate', 'type'] then return false; end if;
    v_c := p_body->'candidate';
    if jsonb_typeof(v_c) <> 'object' then return false; end if;
    if exists (select 1 from jsonb_object_keys(v_c) k
               where k not in ('candidate', 'sdpMid', 'sdpMLineIndex', 'usernameFragment')) then
      return false;
    end if;
    return jsonb_typeof(v_c->'candidate') = 'string'
      and char_length(v_c->>'candidate') <= 1000
      and (v_c->>'candidate' = '' or left(v_c->>'candidate', 10) = 'candidate:')
      and (v_c->'sdpMid' is null or jsonb_typeof(v_c->'sdpMid') = 'null'
           or (jsonb_typeof(v_c->'sdpMid') = 'string' and char_length(v_c->>'sdpMid') <= 64))
      and (v_c->'sdpMLineIndex' is null or jsonb_typeof(v_c->'sdpMLineIndex') = 'null'
           or (jsonb_typeof(v_c->'sdpMLineIndex') = 'number'
               and (v_c->>'sdpMLineIndex') ~ '^[0-9]{1,2}$' and (v_c->>'sdpMLineIndex')::int <= 63))
      and (v_c->'usernameFragment' is null or jsonb_typeof(v_c->'usernameFragment') = 'null'
           or (jsonb_typeof(v_c->'usernameFragment') = 'string' and char_length(v_c->>'usernameFragment') <= 256));
  end if;
  return false;
end $$;

-- Bounded global cleanup, for pg_cron (for example every 5 minutes). Not callable through the API.
create or replace function public.cr_rtc_cleanup(p_limit int default 5000)
returns jsonb language plpgsql set search_path to '' as $$
declare v_peers int; v_signals int; v_quota int;
begin
  delete from public.cr_rtc_peers where peer_id in (
    select peer_id from public.cr_rtc_peers where seen < now() - interval '60 seconds' order by seen limit p_limit);
  get diagnostics v_peers = row_count;
  delete from public.cr_rtc_signals where id in (
    select id from public.cr_rtc_signals where created < now() - interval '2 minutes' order by created limit p_limit);
  get diagnostics v_signals = row_count;
  delete from public.cr_rtc_quota where ctid in (
    select ctid from public.cr_rtc_quota where bucket < now() - interval '5 minutes' order by bucket limit p_limit);
  get diagnostics v_quota = row_count;
  return jsonb_build_object('peers', v_peers, 'signals', v_signals, 'quota', v_quota);
end $$;

revoke execute on function public.cr_rtc_take(text, text, int) from public, anon, authenticated;
revoke execute on function public.cr_rtc_valid_signal(jsonb) from public, anon, authenticated;
revoke execute on function public.cr_rtc_cleanup(int) from public, anon, authenticated;

create or replace function public.conference_room_rtc(p_key text, p_action text, p_data jsonb default '{}'::jsonb)
returns jsonb language plpgsql security definer set search_path to '' as $function$
declare
  c_room_cap constant int := 6;      -- active peers per room
  c_owner_cap constant int := 3;     -- active peers (tabs) per participant
  c_active constant interval := interval '15 seconds';
  v_hash text;
  v_room uuid;
  v_peer text;
  v_to text;
  v_existing record;
  v_result jsonb;
begin
  if not public.cr_valid_key(p_key) then raise exception 'Invalid ID key'; end if;
  if p_data is null or jsonb_typeof(p_data) <> 'object' then raise exception 'Invalid request'; end if;
  v_hash := encode(extensions.digest(p_key, 'sha256'), 'hex');
  if not exists (select 1 from public.cr_participants where key_hash = v_hash) then raise exception 'Unknown ID key'; end if;

  if coalesce(p_data->>'room_id', '') !~ '^[0-9a-fA-F-]{36}$' then raise exception 'Not a room member'; end if;
  v_room := (p_data->>'room_id')::uuid;
  if not exists (select 1 from public.cr_members where room_id = v_room and participant_hash = v_hash) then
    raise exception 'Not a room member';
  end if;
  v_peer := p_data->>'peer';
  if v_peer is null or v_peer !~ '^[a-f0-9-]{36}$' then raise exception 'Invalid peer'; end if;
  select peer_id, room_id, participant_hash, seen into v_existing from public.cr_rtc_peers where peer_id = v_peer;
  if found and v_existing.participant_hash <> v_hash then raise exception 'Invalid peer'; end if;

  if p_action = 'presence' then
    perform public.cr_rtc_take(v_peer, 'presence', 60);
    -- serialise joins per room and per participant so the caps hold under concurrency
    perform pg_advisory_xact_lock(hashtextextended('cr_rtc_room:' || v_room::text, 62));
    perform pg_advisory_xact_lock(hashtextextended('cr_rtc_owner:' || v_hash, 62));
    if v_existing.peer_id is null or v_existing.room_id <> v_room or v_existing.seen <= now() - c_active then
      if (select count(*) from public.cr_rtc_peers
          where room_id = v_room and seen > now() - c_active and peer_id <> v_peer) >= c_room_cap then
        raise exception 'Screen sharing is full in this room (% people).', c_room_cap;
      end if;
      if (select count(*) from public.cr_rtc_peers
          where participant_hash = v_hash and seen > now() - c_active and peer_id <> v_peer) >= c_owner_cap then
        raise exception 'Too many open tabs for this participant.';
      end if;
    end if;
    insert into public.cr_rtc_peers (peer_id, room_id, participant_hash, sharing, seen)
    values (v_peer, v_room, v_hash, coalesce((p_data->>'sharing')::boolean, false), now())
    on conflict (peer_id) do update set room_id = excluded.room_id, sharing = excluded.sharing, seen = now();

    -- bounded, indexed, room-scoped housekeeping
    delete from public.cr_rtc_peers where peer_id in (
      select peer_id from public.cr_rtc_peers where room_id = v_room and seen < now() - interval '60 seconds' limit 20);
    delete from public.cr_rtc_signals where id in (
      select id from public.cr_rtc_signals where room_id = v_room and created < now() - interval '2 minutes'
      order by created limit 200);
    delete from public.cr_rtc_quota where peer_id = v_peer and bucket < now() - interval '5 minutes';

    select coalesce(jsonb_agg(jsonb_build_object('peer', x.peer_id, 'name', p.display_name, 'kind', p.kind, 'sharing', x.sharing)), '[]'::jsonb)
      into v_result
      from (select * from public.cr_rtc_peers
            where room_id = v_room and peer_id <> v_peer and seen > now() - c_active
            order by seen desc limit c_room_cap) x
      join public.cr_participants p on p.key_hash = x.participant_hash;
    return v_result;

  elsif p_action = 'signal' then
    if v_existing.peer_id is null or v_existing.room_id <> v_room then raise exception 'Join the room first'; end if;
    v_to := p_data->>'to';
    if v_to is null or v_to !~ '^[a-f0-9-]{36}$' or v_to = v_peer then raise exception 'Invalid peer'; end if;
    if not exists (select 1 from public.cr_rtc_peers where peer_id = v_to and room_id = v_room and seen > now() - interval '30 seconds') then
      raise exception 'That person has left';
    end if;
    if not public.cr_rtc_valid_signal(p_data->'body') then raise exception 'Invalid signal'; end if;
    perform public.cr_rtc_take(v_peer, 'signal', 300);
    insert into public.cr_rtc_signals (room_id, from_peer, to_peer, body) values (v_room, v_peer, v_to, p_data->'body');
    return jsonb_build_object('ok', true);

  elsif p_action = 'poll' then
    if v_existing.peer_id is null or v_existing.room_id <> v_room then return '[]'::jsonb; end if;
    perform public.cr_rtc_take(v_peer, 'poll', 120);
    select coalesce(jsonb_agg(jsonb_build_object('id', s.id, 'from', s.from_peer, 'body', s.body) order by s.id), '[]'::jsonb)
      into v_result
      from (select id, from_peer, body from public.cr_rtc_signals
            where to_peer = v_peer and room_id = v_room
              and id > case when coalesce(p_data->>'after', '0') ~ '^[0-9]{1,18}$' then (p_data->>'after')::bigint else 0 end
            order by id limit 100) s;
    return v_result;

  elsif p_action = 'leave' then
    delete from public.cr_rtc_peers where peer_id = v_peer and participant_hash = v_hash;
    delete from public.cr_rtc_signals where id in (
      select id from public.cr_rtc_signals where to_peer = v_peer
      union all
      select id from public.cr_rtc_signals where from_peer = v_peer);
    return jsonb_build_object('ok', true);
  end if;
  raise exception 'Unknown action';
end;
$function$;

revoke all on function public.conference_room_rtc(text, text, jsonb) from public;
grant execute on function public.conference_room_rtc(text, text, jsonb) to anon, authenticated, service_role;

commit;
