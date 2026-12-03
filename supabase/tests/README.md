# Conference Room RPC tests (SAM-62)

`test_conference_room_rpcs.py` calls the RPCs as the `anon` role, exactly like the browser.

```
# local Postgres on port 5462, database cr62
psql -d cr62 -f live_replica_20261129.sql            # tables + functions as live on 29 Nov
python3 test_conference_room_rpcs.py baseline        # 20 app-compatibility checks
psql -d cr62 -f ../migrations/20261129_conference_room_hardening.sql
python3 test_conference_room_rpcs.py hardened        # same 20 + 38 abuse/limit checks
```

Results on 29 Nov 2026: baseline 20/20, hardened 58/58, rollback restores baseline 20/20.

# Screen-share signaling tests (PR #1)

`test_screen_share_rtc.py` covers `conference_room_rtc`: key and membership checks, signal schema
(offer / answer / candidate only, malformed SDP and candidates rejected), room isolation, the
server-side peer caps under concurrency (6 per room, 3 tabs per participant), the atomic per-peer
quotas under concurrency (signal 300, presence 60, poll 120 per minute), bounded room-scoped
cleanup, the pg_cron cleanup helper, leave, and rollback + re-apply.

```
psql -d crs -f live_replica_20261129.sql
psql -d crs -f ../migrations/20261129_conference_room_hardening.sql
psql -d crs -f ../migrations/20261130_screen_share_signaling.sql
CR_DSN="host=/tmp port=5462 user=postgres dbname=crs" python3 test_screen_share_rtc.py
```

Both suites run in CI (`.github/workflows/db-tests.yml`). `CR_DSN` overrides the connection
string for either suite.

Results on 30 Nov 2026 (local Postgres 16): hardening 58/58, screen share 71/71 (three runs).
