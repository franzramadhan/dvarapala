# 0040: Normalized route paths

| Status | Date | PR | Release |
|---|---|---|---|
| accepted | 2026-12-30 | | |

> Routes can match a normalized request path, and requests whose path has ambiguous encodings are refused, so a route `path` condition decides on the path the upstream actually serves.

## Problem

RFC 0013 compares `routes[].path` with the raw request path, byte for byte (`crates/engine/src/routes/matcher.rs`), and the reverse proxy forwards that raw path unchanged. Upstream servers do not serve the raw string. Most of them decode percent escapes of unreserved characters, and many merge repeated slashes and resolve `.` and `..` segments before they route. A route that denies, limits, skips the WAF for, or exempts from the challenge `/admin` does not match `/%61dmin`, `//admin` or `/x/../admin`. All three reach `/admin` on such an upstream with only the global policy applied.

RFC 0013 rejected decoded paths because "matching a different string than it serves lets `%2F` and `..` slip past a rule". Raw matching has the same flaw the other way round: the gateway matches a string the upstream does not serve. The safe answer is to match the normalized form and refuse the encodings whose meaning differs between servers.

The attacker needs no credentials and one request per try. The gateway already holds every input needed: the path is parsed before any route.

## Proposal

- A new top level key `path_match`, `"raw"` (default, today's behavior) or `"normalized"`.
- With `"normalized"`, the path is normalized once per request, before routes:
  1. Percent escapes of unreserved characters (`A-Z a-z 0-9 - . _ ~`) are decoded; other escapes are kept, with upper case hex.
  2. Runs of `/` become one `/`.
  3. `.` and `..` segments are removed (RFC 3986 section 5.2.4).
- A path that cannot be normalized without ambiguity is refused: an escaped `/`, `\` or `%` (`%2F`, `%5C`, `%25`), `%00`, any other escape below `%20`, a malformed escape, a literal `\`, or `..` above the root. The request takes a token from the global bucket as any other (so a flood is throttled and detection sees it), then gets `400` (gRPC: status 3) and never reaches a route bucket, the WAF or the upstream.
- Routes compare `path` against the normalized form. Host, method, client and RFC 0031 conditions are unchanged.
- The upstream still receives the raw path. Once the ambiguous encodings are refused, the raw and normalized forms differ only in ways upstreams resolve the same way, and the application sees what the client sent.
- The C ABI (`dv_check_request`) takes the same key. A refused path is `DV_DROP` with a null route; the SDK middlewares answer it with `400`.
- The WAF keeps sending the raw path: the agent does its own decoding.

### Domain

| Crate / module | Responsibility |
|---|---|
| `crates/engine/src/routes/path.rs` | `normalize(raw) -> Result<Cow<str>, Refused>`: pure, no allocation when the path is already normal |
| `crates/engine/src/routes/matcher.rs` | unchanged; callers pass the normalized path |
| `crates/l7/src/routes/policy.rs` | `Routes::find` matches the normalized path when the policy says so |
| `crates/l7/src/rate_limit.rs` | normalizes before routes; a refused path takes the global token, then `400` |
| `crates/l7/src/control.rs` | `Policy` carries the mode, swapped on reload |
| `crates/dvarapala/src/config/routes.rs` | the `path_match` key |
| `crates/ffi/src/request.rs`, `crates/ffi/src/config.rs` | the same key and behavior in `dv_check_request` |

### Configuration

| Key | Default | |
|---|---|---|
| `path_match` | `"raw"` | `"normalized"` matches routes on the normalized path and refuses ambiguous paths with `400`; `"raw"` keeps the RFC 0013 behavior. Reloaded in place |

### Logs and metrics

| | |
|---|---|
| `dvarapala_path_refused_total{reason}` | refused paths: `encoded_slash`, `encoded_backslash`, `double_encoding`, `control`, `bad_escape`, `backslash`, `above_root` |
| `msg="path refused"` | warn, at most one line per second, with `reason` and the count since the last line; never the path itself |

## Test cases

| # | Given | When | Then | Kind |
|---|---|---|---|---|
| 1 | `normalize` | `/a/b`, `/%61dmin`, `//admin`, `/x/./y`, `/x/../admin`, `/a%7e`, `/caf%c3%a9` | `/a/b` borrowed, `/admin`, `/admin`, `/x/y`, `/admin`, `/a~`, `/caf%C3%A9` | unit (`engine::routes::path`) |
| 2 | `normalize` | `/a%2Fb`, `/a%5cb`, `/a%252e`, `/a%00`, `/a%0a`, `/a%zz`, `/a%2`, `/a\b`, `/../x` | refused with `encoded_slash`, `encoded_backslash`, `double_encoding`, `control`, `control`, `bad_escape`, `bad_escape`, `backslash`, `above_root` | unit (`engine::routes::path`) |
| 3 | `path_match = "normalized"`, route `/admin` with `deny = true` | `GET /%61dmin`, `GET //admin`, `GET /x/../admin` | each `403`, inner not called, `dvarapala_route_requests_total{route,verdict="deny"}` 3 | integration (`l7/tests`) |
| 4 | `path_match = "normalized"`, global `rate = 100` | `GET /a%2Fb` | `400`, inner not called, one global token taken, `dvarapala_path_refused_total{reason="encoded_slash"}` 1 | integration (`l7/tests`) |
| 5 | `path_match = "normalized"`, global `rate = 1` | two `GET /a%2Fb` | the second throttled (`429`), not `400` | integration (`l7/tests`) |
| 6 | `path_match = "normalized"`, route `/admin` with `rate = 1` | `GET /admin` then `GET //admin` | the second `429` from the route bucket | integration (`l7/tests`) |
| 7 | `path_match = "normalized"`, gRPC request with path `/a%2Fb` | the layer | gRPC status 3, no upstream call | integration (`l7/tests`) |
| 8 | `path_match = "normalized"` | `GET /x/../a?q=%2F` through the reverse proxy | upstream receives `/x/../a?q=%2F` unchanged; the query is never checked | integration (`proxy/tests`) |
| 9 | default config | `GET /%61dmin` with a deny route on `/admin` | not denied, as in RFC 0013 case 3 | integration (`l7/tests`) |
| 10 | running with `raw`, file changed to `normalized` | `POST /reload`, then `GET //admin` | denied after the reload, no restart key listed | integration (`dvarapala/tests`) |
| 11 | `path_match = "other"` | start | error naming `path_match` | unit (`config`) |
| 12 | C ABI with `path_match = normalized`, deny route `/admin` | `dv_check_request` with `/%61dmin`, then `/a%2Fb` | `DV_DROP` with the route name, then `DV_DROP` with a null route | integration (`ffi/tests`) |
| 13 | SDK middlewares (Go, Python, JS) | a request to `/a%2Fb` with `path_match = normalized` | `400`, handler not called | integration (each SDK) |
| 14 | arbitrary bytes as a path | `normalize` | no panic; output never longer than the input; output has no `//`, no `.` or `..` segment, no escape of an unreserved character | fuzz (`path_normalize`, row in `fuzz/select.sh` to `engine`) |
| 15 | a 64 byte path already normal; a 64 byte path with 8 escapes and a `..` | `normalize` | under 100 ns and under 300 ns | bench (`engine/benches/path.rs`) |

## Alternatives

| Option | Why not |
|---|---|
| Keep raw matching (RFC 0013) | the route and the upstream decide on different strings; equivalent encodings get around every path condition |
| Forward the normalized path upstream | changes the bytes the application sees (signed URLs, frameworks that read the raw path); refusing the ambiguous encodings already makes both forms resolve alike |
| Decode every escape, `%2F` included | `/a%2Fb` is one segment to some servers and two to others; no single answer is right, so it is refused |
| Case-insensitive paths | paths are case-sensitive in HTTP; an upstream that folds case (some Windows servers) gets a route per case, listed in the docs |
| Strip `;` path parameters (`/admin;x=1`) | only some Java servers drop them; stripping for everyone changes meaning elsewhere. The docs say to add an exact and a prefix route for such upstreams; a later RFC can add a `java` profile |
| `"normalized"` as the default now | changes which requests are refused for existing deployments; it ships opt-in, `observe` style, and a later release can flip the default |

## Security and resource limits

- The attacker controls the whole path. `normalize` is one pass to decode and one to remove dot segments, linear in the path length, which hyper already bounds by its header limits. It allocates only when the path changes, at most once and at most the input length. No recursion.
- Decoding is single pass: `%252e` is refused, never decoded twice.
- A refused path takes a global token before the `400`, so refusals cannot be used to send traffic past the rate limit, and detection counts them.
- The log line never carries the path, so a refusal cannot inject into logs, and it is throttled to one line per second.
- Fail closed: in `normalized` mode a path the normalizer cannot handle is refused, never matched raw.

## Rollout

- **Rollout:** v0.25.0, default `"raw"`, so nothing changes on upgrade. Operators with path routes set `path_match = "normalized"` and watch `dvarapala_path_refused_total` for legitimate clients that send `%2F`.
- **Off switch:** `path_match = "raw"` and a reload.
