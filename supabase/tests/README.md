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
