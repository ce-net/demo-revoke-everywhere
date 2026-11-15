# Timing: revoke once, refused everywhere

20 runs, six cells on 127.0.0.1 (one process, real UDP packets), freshness bound 30 s, propagation bound 2000 ms. `refuses after` is the moment each cell starts refusing the revoked key: when it received the signed revocation, or, for the partitioned cell, when its newest signed head turned 30 s old. `last accept` is the latest call with the revoked key the cell accepted after the revoke (the caller sends one signed call to every cell every 20 ms).

| cell | refuses after, p50 ms | refuses after, max ms | first refusal seen, max ms | last accept, max ms |
|---|---:|---:|---:|---:|
| hello.greet | 1.4 | 20.2 | 76.4 | 19.7 |
| text.upper | 1.2 | 11.2 | 76.8 | 4.0 |
| text.words | 1.3 | 30.1 | 78.5 | 16.0 |
| math.sum | 1.5 | 15.9 | 77.1 | 5.0 |
| hash.sha256 | 1.8 | 22.5 | 77.5 | 2.4 |
| clock.now (partitioned) | 29727.9 | 29895.9 | 29921.8 | 29893.0 |

Partitioned cell, once its bound ran out: refused the other, never-revoked key too in 20 of 20 runs (fails closed, refuses everything).
After reconnecting it synced in p50 10.2 ms, max 29.4 ms, then refused the revoked key as revoked and accepted the other key again in 20 of 20 runs.

Rule checked on every run: no cell accepts the revoked key after max(propagation bound, freshness bound) = 30000 ms; a connected cell refuses within 2000 ms; the partitioned cell refuses within 30000 ms. Violations: 0.
