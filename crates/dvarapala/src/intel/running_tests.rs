// figment::Jail closures return figment::Error by value; not ours to box
#![allow(clippy::result_large_err)]

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Instant;

use dvarapala_engine::{Limit, TrustedProxies};
use dvarapala_l7::RateLimitConfig;

use super::super::feeds::Failed;
use super::*;

const BASE: &str = "upstream = \"http://127.0.0.1:8081\"\nlisten = \"127.0.0.1:8080\"\n";
const FEED: &str = "[[intel.feed]]\nname = \"f\"\nurl = \"https://127.0.0.1:1/feed\"\n";

fn layer() -> RateLimitLayer {
    RateLimitLayer::new(RateLimitConfig {
        limit: Limit::new(10, 10).unwrap(),
        max_clients: NonZeroUsize::new(16).unwrap(),
        trusted: TrustedProxies::new(Vec::new()),
        detection: None,
        scoring: None,
        now: Instant::now,
        cluster: None,
        block: None,
        challenge: None,
        fingerprints: Default::default(),
        routes: Vec::new(),
        max_blocks: 4,
        priority: None,
    })
    .unwrap()
}

fn reload(run: &Running, layer: &RateLimitLayer) -> Result<(), String> {
    let cfg = config::load(Some(Path::new("d.toml"))).map_err(|e| e.to_string())?;
    let p = run.prepare(&cfg)?;
    run.commit(p, layer);
    Ok(())
}

// issue 384: a key change must not empty a url feed's list
#[test]
fn a_url_feed_keeps_its_list_when_its_keys_change() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = rt.enter();
    let ip: IpAddr = "192.0.2.7".parse().unwrap();
    for change in [
        "action = \"deny\"\nmode = \"enforce\"\n",
        "action = \"tag\"\nmode = \"observe\"\n",
        "action = \"deny\"\nmode = \"observe\"\nrefresh = \"5m\"\n",
    ] {
        crate::config::jail(|j| {
            let toml = |keys: &str| format!("{BASE}{FEED}{keys}");
            j.create_file("d.toml", &toml("action = \"deny\"\nmode = \"observe\"\n"))?;
            let (run, layer) = (Running::default(), layer());
            reload(&run, &layer)?;
            let list = lock(&run.feeds)["f"].list.clone();
            apply("f", &list, Ok(b"192.0.2.0/24\n".to_vec()), 100)?;
            j.create_file("d.toml", &toml(change))?;
            reload(&run, &layer)?;
            assert!(lock(&run.feeds)["f"].list.contains(ip), "{change}");
            Ok(())
        });
    }
}

// a kept list over a lowered max_entries stays in force until a refetch
// succeeds, then the new cap applies
#[test]
fn a_kept_list_over_a_lowered_max_entries_stays_until_a_refetch() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = rt.enter();
    let ip: IpAddr = "192.0.2.7".parse().unwrap();
    for cap in [1, 5] {
        crate::config::jail(|j| {
            let toml = |cap: usize| format!("{BASE}{FEED}action = \"deny\"\nmax_entries = {cap}\n");
            j.create_file("d.toml", &toml(2))?;
            let (run, layer) = (Running::default(), layer());
            reload(&run, &layer)?;
            let list = lock(&run.feeds)["f"].list.clone();
            apply(
                "f",
                &list,
                Ok(b"192.0.2.0/24\n198.51.100.0/24\n".to_vec()),
                2,
            )?;
            j.create_file("d.toml", &toml(cap))?;
            reload(&run, &layer)?;
            let list = lock(&run.feeds)["f"].list.clone();
            assert!(list.contains(ip), "kept after reload, cap {cap}");
            // a failed refetch keeps it; a successful one enforces the new cap
            assert!(apply("f", &list, Err(Failed::TooLarge), cap).is_err());
            assert!(list.contains(ip), "kept after a failed refetch, cap {cap}");
            let body = b"203.0.113.0/24\n".to_vec();
            apply("f", &list, Ok(body), cap)?;
            assert!(!list.contains(ip), "replaced by the refetch, cap {cap}");
            Ok(())
        });
    }
}
