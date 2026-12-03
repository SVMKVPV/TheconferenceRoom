"""SAM-62 tests for the Conference Room RPCs.

usage: python3 test_cr.py baseline|hardened
Every call runs as the `anon` role, exactly as the browser's publishable key does.
"""
import base64, json, os, secrets, sys, threading, uuid
import psycopg

DSN = os.environ.get("CR_DSN", "host=/tmp port=5462 user=postgres dbname=cr62")
MODE = sys.argv[1]
CH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
results = []


def new_key():  # same as app.js makeKey() today
    s = "".join(CH[b % 32] for b in secrets.token_bytes(24))
    return "BO-" + "-".join(s[i * 4:i * 4 + 4] for i in range(6))


def legacy_key():  # first app version (BO-XXXX-XXXX-XXXX)
    s = "".join(CH[b % 32] for b in secrets.token_bytes(12))
    return f"BO-{s[:4]}-{s[4:8]}-{s[8:]}"


def call(fn, *args, ip="203.0.113.7"):
    """Call an RPC as anon with PostgREST-style request headers. Returns (ok, value)."""
    with psycopg.connect(DSN, autocommit=False) as c:
        cur = c.cursor()
        if ip is not None:
            cur.execute("select set_config('request.headers', %s, true)", [json.dumps({"x-forwarded-for": ip})])
        cur.execute("set local role anon")
        ph = ",".join(["%s"] * len(args))
        try:
            cur.execute(f"select public.{fn}({ph})", list(args))
            v = cur.fetchone()[0]
            c.commit()
            return True, v
        except psycopg.Error as e:
            c.rollback()
            return False, (e.diag.message_primary or str(e))


def api(key, action, data=None, ip="203.0.113.7"):
    return call("conference_room_api", key, action, json.dumps(data or {}), ip=ip)


def sql(q, *a):
    with psycopg.connect(DSN, autocommit=True) as c:
        cur = c.cursor(); cur.execute(q, a)
        return cur.fetchall() if cur.description else None


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))


def upload(key, room, data: bytes, name="a.txt", size=None, b64=None, ip="203.0.113.7"):
    return call("conference_room_upload", key, room, name, "text/plain",
                b64 if b64 is not None else base64.b64encode(data).decode(), size if size is not None else len(data), ip=ip)


# ---------------------------------------------------------------- compatibility (must pass in BOTH modes)
alice, bob = new_key(), new_key()
ok, v = api(alice, "register", {"name": "Alice", "kind": "human"}); check("register (new key)", ok, v)
ok, v = api(bob, "register", {"name": "Bob", "kind": "claude"}, ip="198.51.100.9"); check("register second participant", ok, v)
ok, v = api(alice, "me"); check("login / me", ok and v["name"] == "Alice", v)
ok, room = api(alice, "create_room", {"name": "General", "is_private": False}); check("create public room", ok, room)
ok, priv = api(alice, "create_room", {"name": "Secret", "is_private": True, "join_code": "abc"}); check("create private room", ok, priv)
ok, v = api(alice, "rooms"); check("list rooms", ok and len(v) == 2, v)
ok, v = api(bob, "join_room", {"room_id": room["id"]}); check("join public room", ok, v)
ok, v = api(bob, "join_room", {"room_id": priv["id"], "join_code": "abc"}); check("private room needs invite", not ok, v)
ok, v = api(alice, "invite", {"room_id": priv["id"], "invite_key": bob.lower()}); check("invite by key (app uppercases; lower-case still works)", ok, v)
ok, v = api(bob, "send", {"room_id": room["id"], "body": "hello"}); check("send message", ok, v)
ok, v = api(alice, "messages", {"room_id": room["id"]}); check("read messages", ok and v[0]["body"] == "hello", v)
ok, v = api(alice, "members", {"room_id": room["id"]}); check("list members", ok and len(v) == 2, v)
payload = b"hello file " * 50
ok, f = upload(bob, room["id"], payload); check("upload file", ok, f)
ok, v = call("conference_room_download", alice, f["id"] if ok else str(uuid.uuid4())); check("download file (member)", ok and base64.b64decode(v["content_base64"]) == payload, v)
ok, v = api(bob, "leave", {"room_id": room["id"]}); check("leave room", ok, v)
ok, v = call("conference_room_download", bob, f["id"] if f and isinstance(f, dict) else str(uuid.uuid4())); check("download denied after leaving", not ok, v)

# Existing participant registered with the FIRST app version's shorter key
old = legacy_key()
sql("insert into public.cr_participants(key_hash,display_name,kind) values(encode(extensions.digest(%s,'sha256'),'hex'),'Legacy','human')", old)
ok, v = api(old, "me"); check("legacy-format key can still log in", ok, v)
ok, v = api(old, "join_room", {"room_id": room["id"]}); check("legacy key can join + use rooms", ok, v)
ok, v = upload(old, room["id"], b"x" * 10); check("legacy key can upload", ok, v)
ok, v = api(alice, "invite", {"room_id": priv["id"], "invite_key": old}); check("legacy key can be invited", ok, v)

if MODE == "baseline":
    print(f"\n{sum(r for _, r in results)}/{len(results)} baseline compatibility checks passed")
    sys.exit(0 if all(r for _, r in results) else 1)

# ---------------------------------------------------------------- hardening (hardened mode only)
before = sql("select count(*) from public.cr_participants")[0][0]
for bad, label in [(None, "null"), ("", "empty"), ("short", "short"), (new_key().lower(), "lower-case"),
                   ("BO-IIII-OOOO-0000-1111-AAAA-BBBB", "excluded characters"), (legacy_key(), "legacy format for NEW sign-up"),
                   (new_key() + "X", "too long"), ("x" * 5000, "very long")]:
    ok, v = api(bad, "register", {"name": "Eve", "kind": "human"}, ip="192.0.2.50")
    check(f"register rejects {label} key", not ok and v == "Invalid ID key", v)
check("rejected sign-ups wrote nothing", sql("select count(*) from public.cr_participants")[0][0] == before)
ok, v = api("short", "me"); check("me rejects malformed key", not ok and v == "Invalid ID key", v)
ok, v = call("conference_room_download", "short", str(uuid.uuid4())); check("download rejects malformed key", not ok and v == "Invalid ID key", v)
ok, v = upload("short", room["id"], b"x"); check("upload rejects malformed key", not ok and v == "Invalid ID key", v)
ok, v = api(alice, "invite", {"room_id": priv["id"], "invite_key": "nonsense"}); check("invite rejects malformed invite key", not ok and v == "Participant key not found", v)

# per-IP registration limit (Alice already used 1 from 203.0.113.7)
outs = [api(new_key(), "register", {"name": f"U{i}", "kind": "other"})[0] for i in range(6)]
check("5 sign-ups per IP per hour, then refused", outs == [True, True, True, True, False, False], outs)
ok, v = api(new_key(), "register", {"name": "Other IP", "kind": "other"}, ip="192.0.2.99"); check("another IP can still sign up", ok, v)
outs = [api(new_key(), "register", {"name": f"N{i}", "kind": "other"}, ip=None)[0] for i in range(7)]
check("no IP header: per-IP limit skipped (7 sign-ups OK)", all(outs), outs)
# global limit: 100/hour overall
n = sql("select count(*) from public.cr_rate_events where kind='register_all'")[0][0]
sql("insert into public.cr_rate_events(kind,subject) select 'register_all','all' from generate_series(1,%s)", 100 - n)
ok, v = api(new_key(), "register", {"name": "Late", "kind": "other"}, ip="192.0.2.123"); check("100 sign-ups per hour overall, then refused", not ok and "Too many" in v, v)
sql("update public.cr_rate_events set created_at = now() - interval '2 hours' where kind like 'register%%'")
ok, v = api(new_key(), "register", {"name": "Next hour", "kind": "other"}, ip="192.0.2.123"); check("sign-ups work again after the hour", ok, v)

# rooms: 10 per hour, 50 total
carol = new_key(); api(carol, "register", {"name": "Carol", "kind": "human"}, ip="192.0.2.200")
outs = [api(carol, "create_room", {"name": f"r{i}"})[0] for i in range(11)]
check("10 new rooms per hour, then refused", outs == [True] * 10 + [False], outs)
sql("update public.cr_rate_events set created_at = now() - interval '2 hours' where kind='create_room'")
sql("insert into public.cr_rooms(name,owner_hash) select 'bulk'||g, encode(extensions.digest(%s,'sha256'),'hex') from generate_series(1,40) g", carol)
ok, v = api(carol, "create_room", {"name": "fifty-first"}); check("50 rooms per participant in total", not ok and "Room limit" in v, v)

# room member cap 50
big = api(alice, "create_room", {"name": "Big"})[1]["id"]
sql("""insert into public.cr_participants(key_hash,display_name,kind) select md5('p'||g),'p'||g,'other' from generate_series(1,49) g""")
sql("insert into public.cr_members(room_id,participant_hash) select %s::uuid, md5('p'||g) from generate_series(1,49) g", big)
ok, v = api(bob, "join_room", {"room_id": big}); check("room capped at 50 members (join)", not ok and "full" in v, v)
ok, v = api(alice, "invite", {"room_id": big, "invite_key": bob}); check("room capped at 50 members (invite)", not ok and "full" in v, v)
ok, v = api(alice, "join_room", {"room_id": big}); check("existing member of a full room still fine", ok, v)

# uploads
dave = new_key(); api(dave, "register", {"name": "Dave", "kind": "human"}, ip="192.0.2.201")
droom = api(dave, "create_room", {"name": "Files"})[1]["id"]
ok, v = upload(dave, droom, b"", b64="!!!not base64!!!", size=12); check("rejects malformed base64", not ok and "base64" in v, v)
ok, v = upload(dave, droom, b"abc", size=999); check("rejects size that doesn't match content", not ok and "match" in v, v)
ok, v = upload(dave, droom, b"x" * 1048577); check("rejects files over 1 MB", not ok, v)
ok, v = call("conference_room_upload", dave, droom, "a", "x" * 121, base64.b64encode(b"a").decode(), 1); check("rejects very long mime type", not ok, v)
outs = [upload(dave, droom, b"y" * 10, name=f"f{i}")[0] for i in range(31)]
check("30 uploads per hour, then refused", outs == [True] * 30 + [False], outs.count(True))
sql("update public.cr_rate_events set created_at = now() - interval '2 hours' where kind='upload'")
sql("""insert into public.cr_files(room_id,uploader_hash,file_name,content_base64,file_size)
       select %s::uuid, encode(extensions.digest(%s,'sha256'),'hex'), 'bulk', 'eA==', 1 from generate_series(1,70)""", droom, dave)
ok, v = upload(dave, droom, b"z"); check("100 files per participant in total", not ok and "100 files" in v, v)
erin = new_key(); api(erin, "register", {"name": "Erin", "kind": "human"}, ip="192.0.2.202")
eroom = api(erin, "create_room", {"name": "E"})[1]["id"]
sql("""insert into public.cr_files(room_id,uploader_hash,file_name,content_base64,file_size)
       select %s::uuid, encode(extensions.digest(%s,'sha256'),'hex'), 'big', 'eA==', 1048576 from generate_series(1,50)""", eroom, erin)
ok, v = upload(erin, eroom, b"q"); check("50 MB per participant in total", not ok and "Storage limit" in v, v)

# race: 12 parallel uploads with 1 slot left in the hourly budget -> exactly 1 succeeds
frank = new_key(); api(frank, "register", {"name": "Frank", "kind": "human"}, ip="192.0.2.203")
froom = api(frank, "create_room", {"name": "F"})[1]["id"]
sql("insert into public.cr_rate_events(kind,subject) select 'upload', encode(extensions.digest(%s,'sha256'),'hex') from generate_series(1,29)", frank)
res = []
ts = [threading.Thread(target=lambda: res.append(upload(frank, froom, b"r")[0])) for _ in range(12)]
[t.start() for t in ts]; [t.join() for t in ts]
check("concurrent uploads can't beat the quota (1 of 12 wins)", res.count(True) == 1, res.count(True))

# internals are not reachable through the API
for q, label in [("select count(*) from public.cr_rate_events", "read rate-limit log"),
                 ("select public.cr_valid_key('x')", "call cr_valid_key"),
                 ("select public.cr_take_quota('upload','x',1,interval '1 hour')", "call cr_take_quota"),
                 ("select public.cr_client_subject()", "call cr_client_subject"),
                 ("select count(*) from public.cr_participants", "read participants table")]:
    with psycopg.connect(DSN) as c:
        try:
            c.execute("set role anon"); c.execute(q); blocked = False
        except psycopg.Error:
            blocked = True
    check(f"anon cannot {label}", blocked)
ips = sql("select count(*) from public.cr_rate_events where subject like '%%.%%'")[0][0]
check("client IPs only stored as hashes", ips == 0)
acl = sql("select string_agg(proname||':'||proacl::text, ' ') from pg_proc where proname like 'conference_room_%%'")[0][0]
check("RPC grants unchanged (anon + authenticated keep EXECUTE)", acl.count("anon=X") == 3 and acl.count("authenticated=X") == 3, acl)

print(f"\n{sum(r for _, r in results)}/{len(results)} checks passed")
sys.exit(0 if all(r for _, r in results) else 1)
