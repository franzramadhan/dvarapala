// figment::Jail closures return figment::Error by value; not ours to box
#![allow(clippy::result_large_err)]

use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Instant;

use dvarapala_l7::RateLimitConfig;

use super::*;

const BASE: &str = "upstream = \"http://127.0.0.1:8081\"\nlisten = \"127.0.0.1:8080\"\n";

fn reloader(path: &str) -> Reloader {
    reloader_with(path, None, Instant::now)
}

fn reloader_with(
    path: &str,
    detection: Option<dvarapala_l7::Detection>,
    now: fn() -> Instant,
) -> Reloader {
    let start = config::load(Some(Path::new(path))).unwrap();
    let layer = RateLimitLayer::new(RateLimitConfig {
        limit: Limit::new(10, 10).unwrap(),
        max_clients: NonZeroUsize::new(16).unwrap(),
        trusted: TrustedProxies::new(Vec::new()),
        detection,
        scoring: None,
        now,
        cluster: None,
        block: None,
        challenge: None,
        fingerprints: Default::default(),
        routes: Vec::new(),
        max_blocks: 4,
        priority: None,
    })
    .unwrap();
    Reloader::new(
        Some(path.into()),
        Some(layer),
        Default::default(),
        false,
        start,
        None,
    )
}

// RFC 0014 case 7
#[test]
fn rate_applied_listen_needs_a_restart() {
    crate::config::jail(|j| {
        j.create_file("d.toml", &format!("{BASE}[rate_limit]\nrate = 10\n"))?;
        let r = reloader("d.toml");
        j.create_file(
            "d.toml",
            "upstream = \"http://127.0.0.1:8081\"\nlisten = \"127.0.0.1:9000\"\n[rate_limit]\nrate = 1\nburst = 1\n",
        )?;
        let out = r.reload();
        assert_eq!(out.result, Ok(vec!["listen"]));
        assert_eq!(r.last(), Some(out));
        Ok(())
    });
}

// RFC 0014 case 8
#[test]
fn invalid_route_refused_whole() {
    crate::config::jail(|j| {
        j.create_file("d.toml", BASE)?;
        let r = reloader("d.toml");
        j.create_file(
            "d.toml",
            &format!("{BASE}[rate_limit]\nrate = 1\n[[routes]]\nname = \"x\"\npath = \"\"\n"),
        )?;
        let e = r.reload().result.unwrap_err();
        assert!(e.contains("routes \"x\""), "{e}");
        // the routes in force did not move
        assert!(lock(&r.routes).is_empty());
        j.create_file("d.toml", "not toml [")?;
        assert!(r.reload().result.is_err());
        Ok(())
    });
}

#[test]
fn ja4_needs_a_restart_bad_keys_refuse_the_file() {
    crate::config::jail(|j| {
        j.create_file("d.toml", BASE)?;
        let r = reloader("d.toml");
        j.create_file(
            "d.toml",
            &format!("{BASE}[fingerprint]\ndeny = [\"t13d*\"]\n"),
        )?;
        assert_eq!(
            r.reload().result,
            Ok(vec!["fingerprint (JA4 at the TLS listener)"])
        );
        j.create_file("d.toml", &format!("{BASE}trusted_proxies = [\"nope\"]\n"))?;
        let e = r.reload().result.unwrap_err();
        assert!(e.contains("trusted_proxies"), "{e}");
        j.create_file(
            "d.toml",
            &format!("{BASE}[pool]\nupstreams = [\"http://192.0.2.1\"]\n"),
        )?;
        let e = r.reload().result.unwrap_err();
        assert!(e.contains("pool.upstreams"), "{e}");
        Ok(())
    });
}

#[test]
fn detection_mode_and_factor_reload_in_place() {
    // in a jail, so no `DVARAPALA__*` another test sets leaks in
    let mut defaults = None;
    crate::config::jail(|_| {
        defaults = Some(config::load(None).map_err(|e| e.to_string())?);
        Ok(())
    });
    let start = Config {
        upstream: Some("http://127.0.0.1:8081".into()),
        ..defaults.unwrap()
    };
    let mut new = start.clone();
    new.detection.mode = config::Mode::Enforce;
    new.detection.attack_rate_factor = 0.5;
    new.rate_limit.rate = 1;
    assert!(restart(&start, &new).is_empty());
    new.detection.window = std::time::Duration::from_secs(9);
    new.store.backend = config::Backend::Redis;
    assert_eq!(restart(&start, &new), ["detection", "store"]);
}

// RFC 0032: the bounds reload in place, the mode needs a restart
#[test]
fn concurrency_bounds_reload_mode_restarts() {
    crate::config::jail(|j| {
        let fixed =
            |limit: u32| format!("{BASE}[concurrency]\nmode = \"fixed\"\nlimit = {limit}\n");
        j.create_file("d.toml", &fixed(10))?;
        let r = reloader("d.toml");
        let c = Arc::new(
            dvarapala_proxy::Concurrency::new(r.start.concurrency.config()?.unwrap()).unwrap(),
        );
        let _ = r.concurrency.set(c.clone());
        j.create_file("d.toml", &fixed(30))?;
        assert_eq!(r.reload().result, Ok(vec![]));
        assert_eq!(c.limit(), 30);
        j.create_file(
            "d.toml",
            &format!("{BASE}[concurrency]\nmode = \"gradient\"\n"),
        )?;
        assert_eq!(r.reload().result, Ok(vec!["concurrency.mode"]));
        assert_eq!(c.limit(), 30);
        j.create_file("d.toml", &format!("{BASE}[concurrency]\nreserve = 0.9\n"))?;
        let e = r.reload().result.unwrap_err();
        assert!(e.contains("reserve"), "{e}");
        assert!(in_place("concurrency.limit", &r.start));
        assert!(!in_place("concurrency.mode", &r.start));
        Ok(())
    });
}

/// Answers 200 to anything.
#[derive(Clone)]
struct Ok200;

impl tower_service::Service<http::Request<()>> for Ok200 {
    type Response = http::Response<http_body_util::Full<bytes::Bytes>>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Request<()>) -> Self::Future {
        std::future::ready(Ok(http::Response::default()))
    }
}

/// The status the layer answers a request from `peer` with.
fn status(layer: &RateLimitLayer, peer: &str) -> u16 {
    use tower_layer::Layer;
    use tower_service::Service;
    let mut req = http::Request::new(());
    let addr = format!("{peer}:4000").parse().unwrap();
    req.extensions_mut().insert(dvarapala_l7::PeerAddr(addr));
    let fut = layer.layer(Ok200).call(req);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(fut).unwrap().status().as_u16()
}

// RFC 0031 case 9: what config_watch runs when a feed file changes
#[test]
fn a_changed_path_feed_applies_on_reload() {
    crate::config::jail(|j| {
        j.create_file("drop.txt", "192.0.2.0/24\n")?;
        let feed = "[[intel.feed]]\nname = \"drop\"\npath = \"drop.txt\"\naction = \"deny\"\nmode = \"enforce\"\n";
        j.create_file("d.toml", &format!("{BASE}{feed}"))?;
        let r = reloader("d.toml");
        r.start_intel()?;
        let layer = r.layer.clone().unwrap();
        assert_eq!(status(&layer, "192.0.2.7"), 403);
        assert_eq!(status(&layer, "198.51.100.7"), 200);
        j.create_file("drop.txt", "198.51.100.0/24\n")?;
        assert_eq!(r.reload().result, Ok(vec![]));
        assert_eq!(status(&layer, "192.0.2.7"), 200);
        assert_eq!(status(&layer, "198.51.100.7"), 403);
        // a broken file refuses the reload, the list in force stays
        j.create_file("drop.txt", "nonsense\n")?;
        let e = r.reload().result.unwrap_err();
        assert!(e.contains("intel.feed \"drop\""), "{e}");
        assert_eq!(status(&layer, "198.51.100.7"), 403);
        assert_eq!(r.intel_files(), [PathBuf::from("drop.txt")]);
        assert!(in_place("intel.feed", &r.start));
        Ok(())
    });
}

// issue 385: a route names its feed, so a reorder must not move it
#[test]
fn a_reordered_feed_list_keeps_route_feeds_on_their_names() {
    crate::config::jail(|j| {
        j.create_file("tor.txt", "192.0.2.0/24\n")?;
        j.create_file("partners.txt", "198.51.100.0/24\n")?;
        let feed = |n: &str| {
            format!(
                "[[intel.feed]]\nname = \"{n}\"\npath = \"{n}.txt\"\naction = \"tag\"\nmode = \"enforce\"\n"
            )
        };
        let route = "[[routes]]\nname = \"login\"\npath = \"/\"\nfeeds = [\"tor\"]\ndeny = true\n";
        j.create_file("d.toml", &format!("{BASE}{}{route}", feed("tor")))?;
        let r = reloader("d.toml");
        r.start_intel()?;
        let layer = r.layer.clone().unwrap();
        j.create_file(
            "d.toml",
            &format!("{BASE}{}{}{route}", feed("partners"), feed("tor")),
        )?;
        assert_eq!(r.reload().result, Ok(vec![]));
        assert_eq!(status(&layer, "192.0.2.7"), 403);
        assert_eq!(status(&layer, "198.51.100.7"), 200);
        Ok(())
    });
}

thread_local! {
    // one clock per test thread, so tests cannot move each other's time
    static SECS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn clock() -> Instant {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *BASE.get_or_init(Instant::now) + std::time::Duration::from_secs(SECS.with(|s| s.get()))
}

/// Starts at 10/10 with detection, reloads `rate`/`burst` from the config
/// file, floods (a key sends 51 requests in one 1 s window, 3000 others
/// spread 15 each) and returns the heavy hitters of the closed window.
/// Every source sits in its own /24.
fn heavy_after_reload(rate: u32, burst: u32) -> Vec<(dvarapala_engine::Cidr, u32)> {
    let mut top = Vec::new();
    crate::config::jail(|j| {
        j.create_file(
            "d.toml",
            &format!("{BASE}[rate_limit]\nrate = 10\nburst = 10\n"),
        )?;
        let r = reloader_with(
            "d.toml",
            Some(dvarapala_l7::Detection {
                detect: dvarapala_engine::DetectConfig {
                    warmup_windows: 1,
                    trigger_windows: 1,
                    ..Default::default()
                },
                enforce: true,
                attack_rate_factor: 0.1,
            }),
            clock,
        );
        j.create_file(
            "d.toml",
            &format!("{BASE}[rate_limit]\nrate = {rate}\nburst = {burst}\n"),
        )?;
        assert!(r.reload().result.is_ok());
        let layer = r.layer.as_ref().unwrap();
        let ip = |i: u32| std::net::Ipv4Addr::from(0x0a00_0001 + (i << 8)).to_string();
        let step = |n| SECS.with(|s| s.set(n));
        for i in 0..50 {
            status(layer, &ip(i));
        }
        step(1);
        for i in 0..3000 {
            status(layer, &ip(1000 + i % 200));
        }
        for _ in 0..50 {
            status(layer, &ip(1));
        }
        step(2);
        status(layer, &ip(2000));
        top = layer.top();
        Ok(())
    });
    top
}

// issue 408: a reload that raises rate_limit.rate moves the heavy hitter
// threshold with it (allowance 20 at 10/10, 300 at 100/200, 1 s window)
#[test]
fn reloaded_rate_moves_the_heavy_hitter_threshold() {
    // 51 requests is under the new allowance of 300
    let top = heavy_after_reload(100, 200);
    assert!(top.is_empty(), "{top:?}");
}

// the same flood is listed when the reload keeps the allowance at 20, so the
// test above fails when detection is lost on reload
#[test]
fn reloaded_rate_below_the_flood_still_lists_the_heavy_hitter() {
    let top = heavy_after_reload(10, 10);
    assert_eq!(top.len(), 1, "{top:?}");
    assert!(top[0].1 > 20, "{top:?}");
}
