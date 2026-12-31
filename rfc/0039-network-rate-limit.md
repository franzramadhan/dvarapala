# 0039: Per-network request limit

| Status | Date | PR | Release |
|---|---|---|---|
| accepted | 2026-12-30 | | |

> An optional second token bucket per client network (an IPv6 /48 by default) on top of the per-client one. A sender that holds many IPv6 /64s can then no longer multiply the per-client limit by the number of /64s it rotates through, or churn the client table.

## Problem

The rate limiter keys every client by its address, and IPv6 clients by their /64 (`crates/engine/src/key.rs`). A key that is not in the table gets a full bucket (`crates/engine/src/table.rs`, `Table::entry`). The request budget of one sender therefore grows with the number of /64s it can send from. With the defaults (`rate_limit.rate = 20`, `rate_limit.burst = 40`):

| Sender holds | Keys | Requests at once | Requests per second, sustained |
|---|---|---|---|
| one /64 | 1 | 40 | 20 |
| a /56 | 256 | 10240 | 5120 |
| a /48 | 65536 | about 2.6 million | about 1.3 million |

Every one of those requests is within its key's limit, so the limiter never throttles it.

The table holds `rate_limit.max_clients` entries (100000), with the least recently seen client evicted. A sender with more keys than that (a /47 or shorter) evicts every other client. Each legitimate client's bucket starts full again, and a client that was throttled is forgotten. `dvarapala_limiter_evictions_total` shows the churn, but nothing limits it.

What exists today does not cover this:

- `detection.prefix_v6` groups heavy hitters by a shorter prefix, but drops them only while the detector is in `Attack` and in `enforce` mode (`crates/engine/src/guard.rs`). A rotation whose total rate stays inside the site's normal swing never reaches `Attack`.
- `l4.prefix_v6` groups connections, not requests.
- Route keys (RFC 0013) are the client, a header or JA4. None groups clients by network.

## Proposal

- A new table `[rate_limit.network]`, off by default (`rate = 0`).
- When it is on, a request that the client's bucket allows also takes a token from its network's bucket. The network is the client address cut to `prefix_v6` (default 48) or `prefix_v4` (default 32).
- With `prefix_v4 = 32`, the IPv4 network is the client itself, so IPv4 requests skip the network bucket and keep only the per-client one.
- Both buckets must allow. A request the network bucket refuses gets `429` with `Retry-After` from that bucket, or the gRPC `RESOURCE_EXHAUSTED` answer, like a route bucket. A request the client bucket already refused takes no network token.
- The order is: client bucket, network bucket, route bucket (RFC 0013). A request refused by the network bucket takes no route token.
- A request with a valid challenge pass (RFC 0012) skips the network bucket. A real client inside a throttled network gets through by solving the challenge, and its pass stays bound to its own /64 key.
- A network that overlaps `trusted_proxies` is never limited, as for heavy hitters (RFC 0011).
- The table holds at most `max_networks` networks, least recently seen evicted. It has its own lock, separate from the client table and detector lock, so it adds no contention there.
- The limit is local to each replica. With `[store]`, a cluster allows up to replicas times the network rate. Syncing network counts through the store is out of scope.
- `rate` and `burst` apply on reload, including from `0` (the table starts empty) and back to `0`. `prefix_v4`, `prefix_v6` and `max_networks` need a restart.
- Out of scope: the C ABI and the SDKs (a parity RFC follows, as RFC 0028 did), the store sync, and pushing networks to the XDP block list.

### Domain

| Crate / module | Responsibility |
|---|---|
| `crates/engine/src/network.rs` | `NetworkLimits`: the bounded per-network table over `Table<Cidr>`, the grouping by prefix, its own lock, retune of rate and burst |
| `crates/l7/src/network.rs` | the network step of the layer: pass and trusted proxy exemptions, the verdict, metrics and the rate-limited log (`rate_limit.rs` is at the 500 line limit and only calls it) |
| `crates/l7/src/control.rs` | `rate` and `burst` on reload |
| `crates/dvarapala/src/config/` | the `[rate_limit.network]` keys, their checks and the reload classification |

### Configuration

| Key | Default | |
|---|---|---|
| `rate_limit.network.rate` | `0` (off) | Tokens refilled per second per network; `0` turns the network bucket off |
| `rate_limit.network.burst` | `400` | Bucket size per network; at least 1 |
| `rate_limit.network.prefix_v4` | `32` | IPv4 grouping, 1 to 32; `32` leaves IPv4 clients to the client bucket alone |
| `rate_limit.network.prefix_v6` | `48` | IPv6 grouping, 1 to 64 (client keys keep only the /64) |
| `rate_limit.network.max_networks` | `100000` | Table capacity before the least recently seen network is evicted; at least 1 |

### Logs and metrics

| | |
|---|---|
| `dvarapala_requests_total{verdict="throttle",scope="network"}` | requests refused by a network bucket |
| `dvarapala_limiter_networks` | networks in the table |
| `dvarapala_limiter_network_evictions_total` | networks evicted; a steady rise means `max_networks` is too small |
| `msg="network throttled"` | at most one line a second, with the network and the number of requests refused since the last line |

## Test cases

Written and agreed before the implementation. The first implementation
commit adds these as failing tests.

| # | Given | When | Then | Kind |
|---|---|---|---|---|
| 1 | `[rate_limit.network]` absent | 1000 clients in 1000 /64s of 2001:db8::/48 send their burst | every request allowed as today, no network table entry, no network metric | unit (`l7`) |
| 2 | network `rate = 10`, `burst = 20`, `prefix_v6 = 48`; client `rate = 20`, `burst = 40` | 30 clients in 30 /64s of 2001:db8:1::/48 send one request each at the same instant | 20 allowed, 10 get `429` with `Retry-After`, `dvarapala_requests_total{verdict="throttle",scope="network"}` is 10 | unit (`l7`) |
| 3 | same, 2001:db8:1::/48 exhausted | a request from 2001:db8:2::1 | allowed: its own network bucket | unit (`l7`) |
| 4 | `prefix_v4 = 32` | requests from 192.0.2.1 and 192.0.2.2 | the network bucket is not consulted, `dvarapala_limiter_networks` is 0 | unit (`l7`) |
| 5 | `prefix_v4 = 24`, `burst = 5` | one request each from 192.0.2.1 to 192.0.2.10 at once | 5 allowed, 5 throttled by the network | unit (`l7`) |
| 6 | a client over its own bucket | it sends more requests | refused by the client bucket, no network token taken | unit (`l7`) |
| 7 | a network bucket exhausted | a request with a valid challenge pass from inside it | allowed | unit (`l7`) |
| 8 | `trusted_proxies = ["2001:db8:1::/56"]`, network bucket exhausted | a request from 2001:db8:1::/48 | never throttled by the network bucket | unit (`l7`) |
| 9 | a route with its own limit | a request the network bucket refuses | no token taken from the route bucket, route throttle count unchanged | unit (`l7`) |
| 10 | `max_networks = 2` | requests from three /48s | the least recently seen evicted, `dvarapala_limiter_networks` is 2, `dvarapala_limiter_network_evictions_total` is 1 | unit (`engine`) |
| 11 | `max_networks = 1000` | 1000000 distinct /48s | the table stays at 1000 entries, its capacity bounded | unit (`engine`) |
| 12 | networks with partly used buckets | a reload changes `rate` and `burst` | networks keep their buckets and the new rate applies; a changed `prefix_v6` is listed as needing a restart | integration (`dvarapala/tests`) |
| 13 | `rate` reloaded from `10` to `0` | more requests from a throttled network | allowed, as with the bucket off | integration (`dvarapala/tests`) |
| 14 | `burst = 0`, `prefix_v6 = 65`, `prefix_v4 = 0`, `max_networks = 0` | start | a config error naming the key | unit (`config`) |
| 15 | 100 throttled requests within one second | logs | one `network throttled` line | unit (`l7`) |
| 16 | the new keys and metrics | `CONFIG.md` and `examples/dvarapala.toml` | every key and metric listed | unit (docs check) |
| 17 | 10000 clients in 198.18.0.0/15 and 2001:db8::/32, network bucket on | the `rate_limit` bench, 1 and 8 threads | a `network` case in `crates/l7/benches/rate_limit.rs`, within the cost of one extra table lookup of the `default` case | bench |

## Alternatives

| Option | Why not |
|---|---|
| Shorten the client key itself (`rate_limit.prefix_v6 = 48`) | every /64 in a /48 would share one client bucket, one challenge pass and one cluster count; an office, a campus or a carrier /48 would get the budget of one client |
| Rely on detection with `detection.prefix_v6 = 48` | it acts only in `Attack` and in `enforce` mode; a rotation below the site's normal swing never reaches `Attack` |
| A `network` route key (RFC 0013) | it repeats the limit on every route and leaves unrouted traffic out; the gap is in the global limit |
| Sync network counts through the store now | it changes the store schema and the per-round payload; the local bucket first, sync when a cluster needs it |
| A larger `max_clients` | memory grows linearly with it and a sender still gets one full bucket per /64 |

## Security and resource limits

- The attacker controls the source address within the networks it holds, and how many networks it sends from.
- One entry per network, at most `max_networks` (default 100000), with the least recently seen evicted. The entry costs what an `l4` table entry costs (about 106 bytes, `CONFIG.md`), about 11 MB at the default.
- One table lookup under the network lock per request the client bucket allowed, never for a rejected request. The lock is not the client table lock. The bench in case 17 gates the cost.
- To get a full network bucket again by eviction, a sender needs `max_networks` other networks: 100000 /48s, about a /31, against one more /64 today.
- A large shared network (a carrier, a campus) can reach the network rate with legitimate traffic. The bucket is off by default, its size is set by the operator, and a valid challenge pass skips it.
- A poisoned lock is recovered as for the client table; the bucket never fails open silently.

## Rollout

- **Rollout:** v0.25.0. Off by default (`rate = 0`), nothing to do on upgrade. `CONFIG.md` and `examples/dvarapala.toml` are updated in the implementation.
- **Off switch:** `rate_limit.network.rate = 0`, applied by a reload.
