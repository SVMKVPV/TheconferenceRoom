"""Tests for conference_room_rtc (screen-share signaling, PR #1).

usage:  CR_DSN="host=/tmp port=5462 user=postgres dbname=cr62" python3 test_screen_share_rtc.py
Run against a database that has live_replica_20261129.sql + 20261129_conference_room_hardening.sql
+ 20261130_screen_share_signaling.sql applied. The last section applies the rollback and checks it.
Every RPC call runs as the `anon` role, like the browser's publishable key.
"""
import json, os, pathlib, secrets, sys, uuid
from concurrent.futures import ThreadPoolExecutor
import psycopg

DSN = os.environ.get("CR_DSN", "host=/tmp port=5462 user=postgres dbname=cr62")
HERE = pathlib.Path(__file__).resolve().parent
CH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
results = []


def new_key():
    s = "".join(CH[b % 32] for b in secrets.token_bytes(24))
    return "BO-" + "-".join(s[i * 4:i * 4 + 4] for i in range(6))


def call(fn, *args):
    with psycopg.connect(DSN, autocommit=False) as c:
        cur = c.cursor()
        cur.execute("set local role anon")
        try:
            cur.execute(f"select public.{fn}({','.join(['%s'] * len(args))})", list(args))
            v = cur.fetchone()[0]
            c.commit()
            return True, v
        except psycopg.Error as e:
            c.rollback()
            return False, (e.diag.message_primary or str(e))


def api(key, action, data=None):
    return call("conference_room_api", key, action, json.dumps(data or {}))


def rtc(key, action, room, peer, **extra):
    return call("conference_room_rtc", key, action, json.dumps({"room_id": room, "peer": peer, **extra}))


def sql(q, *a):
    with psycopg.connect(DSN, autocommit=True) as c:
        cur = c.cursor(); cur.execute(q, a) if a else cur.execute(q)
        return cur.fetchall() if cur.description else None


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))


def participant(name):
    k = new_key()
    sql("insert into public.cr_participants(key_hash,display_name,kind) values(encode(extensions.digest(%s,'sha256'),'hex'),%s,'human')", k, name)
    return k


def peer():
    return str(uuid.uuid4())


OFFER = {"type": "offer", "sdp": "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"}
CAND = {"type": "candidate", "candidate": {"candidate": "candidate:1 1 udp 2122260223 192.0.2.1 54400 typ host",
                                           "sdpMid": "0", "sdpMLineIndex": 0, "usernameFragment": "abcd"}}

# ------------------------------------------------------------------ setup
owner = participant("Owner")
ok, room = api(owner, "create_room", {"name": "Screens", "is_private": False}); check("setup: create room A", ok, room)
ok, room_b = api(owner, "create_room", {"name": "Other", "is_private": False}); check("setup: create room B", ok, room_b)
A, B = room["id"], room_b["id"]
people = [participant(f"P{i}") for i in range(10)]
for k in people:
    api(k, "join_room", {"room_id": A})
outsider = participant("Outsider")

# ------------------------------------------------------------------ basics
p_owner = peer()
ok, v = rtc(owner, "presence", A, p_owner); check("presence works for a member", ok and v == [], v)
p1 = peer()
ok, v = rtc(people[0], "presence", A, p1, sharing=True); check("second member sees the first", ok and len(v) == 1 and v[0]["peer"] == p_owner, v)
ok, v = rtc(owner, "presence", A, p_owner); check("sharing flag and name are returned", ok and v[0]["sharing"] is True and v[0]["name"] == "P0", v)
ok, v = rtc(outsider, "presence", A, peer()); check("non-member rejected", not ok and v == "Not a room member", v)
ok, v = rtc("BO-XXXX", "presence", A, peer()); check("malformed key rejected (cr_valid_key)", not ok and v == "Invalid ID key", v)
ok, v = rtc(new_key(), "presence", A, peer()); check("unknown key rejected", not ok and v == "Unknown ID key", v)
ok, v = rtc(owner, "presence", A, "not-a-uuid"); check("malformed peer id rejected", not ok and v == "Invalid peer", v)
ok, v = rtc(owner, "presence", "nonsense", p_owner); check("malformed room id rejected", not ok, v)
ok, v = rtc(people[1], "presence", A, p_owner); check("cannot take over another participant's peer id", not ok and v == "Invalid peer", v)
ok, v = call("conference_room_rtc", owner, "presence", "null"); check("null data rejected", not ok, v)
ok, v = rtc(owner, "dance", A, p_owner); check("unknown action rejected", not ok and v == "Unknown action", v)

# ------------------------------------------------------------------ signals: happy path + schema
ok, v = rtc(owner, "signal", A, p_owner, to=p1, body=OFFER); check("valid offer accepted", ok, v)
ok, v = rtc(owner, "signal", A, p_owner, to=p1, body=CAND); check("valid candidate accepted", ok, v)
ok, v = rtc(owner, "signal", A, p_owner, to=p1, body={"type": "candidate", "candidate": {"candidate": "", "sdpMid": None, "sdpMLineIndex": None}})
check("end-of-candidates (empty candidate) accepted", ok, v)
ok, v = rtc(people[0], "poll", A, p1, after=0); check("recipient receives signals in order", ok and [s["body"]["type"] for s in v] == ["offer", "candidate", "candidate"], v)
last = v[-1]["id"] if ok and v else 0
ok, v = rtc(people[0], "poll", A, p1, after=last); check("poll with cursor returns only newer", ok and v == [], v)
ok, v = rtc(people[0], "poll", A, p1, after="1; drop table x"); check("non-numeric cursor is treated as 0, not an error", ok, v)
ok, v = rtc(people[1], "poll", A, p1); check("another participant cannot poll someone else's peer", not ok and v == "Invalid peer", v)

bad_bodies = {
    "unknown type": {"type": "bye"},
    "missing type": {"sdp": "v=0 x"},
    "extra key on offer": {**OFFER, "x": 1},
    "sdp not a string": {"type": "offer", "sdp": 5},
    "sdp without v=0": {"type": "answer", "sdp": "hello world sdp"},
    "sdp too long": {"type": "offer", "sdp": "v=0" + "a" * 20001},
    "candidate not object": {"type": "candidate", "candidate": "candidate:1"},
    "candidate extra key": {"type": "candidate", "candidate": {**CAND["candidate"], "evil": 1}},
    "candidate wrong prefix": {"type": "candidate", "candidate": {"candidate": "javascript:alert(1)"}},
    "candidate too long": {"type": "candidate", "candidate": {"candidate": "candidate:" + "1" * 1000}},
    "sdpMLineIndex not int": {"type": "candidate", "candidate": {**CAND["candidate"], "sdpMLineIndex": 1.5}},
    "sdpMLineIndex huge": {"type": "candidate", "candidate": {**CAND["candidate"], "sdpMLineIndex": 999}},
    "sdpMid too long": {"type": "candidate", "candidate": {**CAND["candidate"], "sdpMid": "x" * 65}},
    "body is array": [1, 2],
    "body is string": "v=0",
    "body missing": None,
}
before = sql("select count(*) from public.cr_rtc_signals")[0][0]
for label, body in bad_bodies.items():
    extra = {"to": p1} if body is None else {"to": p1, "body": body}
    ok, v = rtc(owner, "signal", A, p_owner, **extra)
    check(f"rejects malformed signal: {label}", not ok and v == "Invalid signal", v)
check("rejected signals stored nothing", sql("select count(*) from public.cr_rtc_signals")[0][0] == before)
ok, v = rtc(owner, "signal", A, p_owner, to=p_owner, body=OFFER); check("cannot signal yourself", not ok, v)
ok, v = rtc(owner, "signal", A, p_owner, to="x", body=OFFER); check("malformed recipient rejected", not ok, v)
ok, v = rtc(owner, "signal", A, p_owner, to=peer(), body=OFFER); check("unknown recipient rejected", not ok and v == "That person has left", v)

# ------------------------------------------------------------------ room isolation
api(people[2], "join_room", {"room_id": B})
pb = peer()
ok, v = rtc(people[2], "presence", B, pb); check("member present in room B", ok, v)
ok, v = rtc(owner, "signal", A, p_owner, to=pb, body=OFFER); check("cannot signal a peer in another room", not ok and v == "That person has left", v)
api(owner, "join_room", {"room_id": B})
ok, v = rtc(owner, "signal", B, p_owner, to=pb, body=OFFER); check("cannot signal from a room your peer is not in", not ok and v == "Join the room first", v)
ok, v = rtc(people[0], "poll", B, p1); check("non-member of room B cannot poll it", not ok and v == "Not a room member", v)
api(people[0], "join_room", {"room_id": B})
ok, v = rtc(people[0], "poll", B, p1); check("member polling a room their peer is not in gets nothing", ok and v == [], v)
ok, v = rtc(people[2], "presence", B, pb); check("room B presence never lists room A peers", ok and all(x["peer"] != p1 for x in v), v)

# ------------------------------------------------------------------ peer caps (concurrent)
sql("delete from public.cr_rtc_peers where room_id = %s", A)
peers_c = [(k, peer()) for k in people]
with ThreadPoolExecutor(10) as ex:
    outs = list(ex.map(lambda kp: rtc(kp[0], "presence", A, kp[1]), peers_c))
active = sql("select count(*) from public.cr_rtc_peers where room_id=%s and seen > now()-interval '15 seconds'", A)[0][0]
check("10 concurrent joins: exactly 6 admitted", sum(o[0] for o in outs) == 6 and active == 6, [o for o in outs])
check("refused joins get a clear message", all("full" in o[1] for o in outs if not o[0]), [o[1] for o in outs if not o[0]])
admitted = [kp for kp, o in zip(peers_c, outs) if o[0]]
ok, v = rtc(admitted[0][0], "presence", A, admitted[0][1]); check("an admitted peer can keep refreshing at the cap", ok and len(v) <= 5, v)
check("presence response is bounded to the room cap", ok and len(v) <= 6, v)

tabs_owner = participant("Tabs")
api(tabs_owner, "join_room", {"room_id": B})
sql("delete from public.cr_rtc_peers where room_id = %s", B)
tab_peers = [peer() for _ in range(5)]
with ThreadPoolExecutor(5) as ex:
    outs = list(ex.map(lambda p: rtc(tabs_owner, "presence", B, p), tab_peers))
check("5 concurrent tabs for one participant: exactly 3 admitted", sum(o[0] for o in outs) == 3, outs)

# ------------------------------------------------------------------ signal quota (concurrent)
sql("delete from public.cr_rtc_peers where room_id = %s", A)
sql("delete from public.cr_rtc_quota")
s_key, s_peer = people[3], peer()
r_key, r_peer = people[4], peer()
rtc(s_key, "presence", A, s_peer); rtc(r_key, "presence", A, r_peer)
sql("update public.cr_rtc_quota set bucket = date_trunc('minute', now())")
with ThreadPoolExecutor(40) as ex:
    outs = list(ex.map(lambda _: rtc(s_key, "signal", A, s_peer, to=r_peer, body=CAND), range(340)))
n_ok = sum(o[0] for o in outs)
same_minute = sql("select count(distinct bucket) from public.cr_rtc_quota where peer_id=%s and action='signal'", s_peer)[0][0] == 1
check("340 concurrent signals: at most 300 accepted per minute", n_ok <= 300 and (n_ok == 300 or not same_minute), n_ok)
check("excess signals get 'Too many requests'", all("Too many" in o[1] for o in outs if not o[0]), {o[1] for o in outs if not o[0]})
stored = sql("select count(*) from public.cr_rtc_signals where from_peer=%s", s_peer)[0][0]
check("stored signals equal accepted signals", stored == n_ok, (stored, n_ok))
sql("insert into public.cr_rtc_quota(peer_id,action,bucket,n) values(%s,'presence',date_trunc('minute',now()),60) on conflict (peer_id,action,bucket) do update set n=60", s_peer)
ok, v = rtc(s_key, "presence", A, s_peer); check("presence is rate limited too", not ok and "Too many" in v, v)
sql("insert into public.cr_rtc_quota(peer_id,action,bucket,n) values(%s,'poll',date_trunc('minute',now()),120) on conflict (peer_id,action,bucket) do update set n=120", r_peer)
ok, v = rtc(r_key, "poll", A, r_peer); check("poll is rate limited too", not ok and "Too many" in v, v)
sql("update public.cr_rtc_quota set bucket = now() - interval '2 minutes'")
ok, v = rtc(s_key, "presence", A, s_peer); check("limits reset in the next minute", ok, v)

# ------------------------------------------------------------------ cleanup (bounded, room-scoped)
c_peer = peer()
rtc(people[5], "presence", A, c_peer)
sql("""insert into public.cr_rtc_peers(peer_id, room_id, participant_hash, seen)
       select gen_random_uuid()::text, %s, encode(extensions.digest(%s,'sha256'),'hex'), now() - interval '10 minutes'
       from generate_series(1, 50)""", A, people[6])
sql("""insert into public.cr_rtc_peers(peer_id, room_id, participant_hash, seen)
       select gen_random_uuid()::text, %s, encode(extensions.digest(%s,'sha256'),'hex'), now() - interval '10 minutes'
       from generate_series(1, 30)""", B, people[2])
sql("""insert into public.cr_rtc_signals(room_id, from_peer, to_peer, body, created)
       select %s, 'x', 'y', '{}'::jsonb, now() - interval '10 minutes' from generate_series(1, 500)""", A)
sql("""insert into public.cr_rtc_signals(room_id, from_peer, to_peer, body, created)
       select %s, 'x', 'y', '{}'::jsonb, now() - interval '10 minutes' from generate_series(1, 50)""", B)
stale = lambda r: sql("select count(*) from public.cr_rtc_peers where room_id=%s and seen < now()-interval '60 seconds'", r)[0][0]
old = lambda r: sql("select count(*) from public.cr_rtc_signals where room_id=%s and created < now()-interval '2 minutes'", r)[0][0]
rtc(people[5], "presence", A, c_peer)
check("one presence call removes at most 20 stale peers", stale(A) == 30, stale(A))
check("one presence call removes at most 200 old signals", old(A) == 300, old(A))
check("presence cleanup never touches other rooms", stale(B) == 30 and old(B) == 50, (stale(B), old(B)))
ok, v = call("cr_rtc_cleanup", 1000); check("cleanup helper is not callable through the API", not ok, v)
out = sql("select public.cr_rtc_cleanup(1000)")[0][0]
check("bounded global cleanup removes the rest", stale(A) == 0 and stale(B) == 0 and old(A) == 0 and old(B) == 0, out)
for t in ("cr_rtc_peers", "cr_rtc_signals", "cr_rtc_quota"):
    with psycopg.connect(DSN) as c:
        cur = c.cursor(); cur.execute("set role anon")
        try:
            cur.execute(f"select count(*) from public.{t}"); check(f"anon cannot read {t} directly", False)
        except psycopg.Error:
            check(f"anon cannot read {t} directly", True)

# ------------------------------------------------------------------ leave
l_peer = peer()
rtc(people[7], "presence", A, l_peer)
rtc(people[5], "signal", A, c_peer, to=l_peer, body=OFFER)
ok, v = rtc(people[7], "leave", A, l_peer); check("leave works", ok, v)
check("leave removes the peer and its signals", sql("select count(*) from public.cr_rtc_peers where peer_id=%s", l_peer)[0][0] == 0
      and sql("select count(*) from public.cr_rtc_signals where to_peer=%s or from_peer=%s", l_peer, l_peer)[0][0] == 0)
api(people[8], "join_room", {"room_id": A})
m_peer = peer()
rtc(people[8], "presence", A, m_peer)
api(people[8], "leave", {"room_id": A})
ok, v = rtc(people[8], "presence", A, m_peer); check("leaving the room ends screen-share access", not ok and v == "Not a room member", v)

# ------------------------------------------------------------------ rollback
sql((HERE.parent / "migrations" / "ROLLBACK_20261130_screen_share_signaling.sql").read_text())
left = sql("select count(*) from pg_class where relname like 'cr_rtc%%' and relkind='r'")[0][0]
fns = sql("select count(*) from pg_proc where proname like 'cr_rtc%%' or proname='conference_room_rtc'")[0][0]
check("rollback removes every screen-share table and function", left == 0 and fns == 0, (left, fns))
ok, v = api(owner, "messages", {"room_id": A}); check("chat still works after rollback", ok, v)
sql((HERE.parent / "migrations" / "20261130_screen_share_signaling.sql").read_text())
ok, v = rtc(owner, "presence", A, peer()); check("migration re-applies cleanly after rollback", ok, v)

print(f"\n{sum(r for _, r in results)}/{len(results)} screen-share checks passed")
sys.exit(0 if all(r for _, r in results) else 1)
