use std::future::Future;
use std::io;
use std::time::Duration;
use tokio::time::Instant;

/// Pause after a failed `accept`. On `EMFILE` or `ENFILE` the connection
/// stays in the backlog, so without it the retry fails again at once.
const BACKOFF: Duration = Duration::from_millis(50);

/// Calls `accept` until it succeeds. A failure is logged at most once a
/// second and followed by a fixed pause, so a listener out of descriptors
/// does not spin a core.
pub async fn accept_retry<T, F, Fut>(mut accept: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut logged: Option<Instant> = None;
    loop {
        match accept().await {
            Ok(v) => return v,
            Err(e) => {
                if logged.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                    tracing::warn!(error = %e, "accept failed");
                    logged = Some(Instant::now());
                }
                tokio::time::sleep(BACKOFF).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn failing_accept_is_retried_at_a_bounded_rate() {
        let calls = AtomicUsize::new(0);
        let retry = accept_retry(|| async {
            // the cap only ends a spinning loop so the test can fail, not hang
            if calls.fetch_add(1, Ordering::Relaxed) >= 1000 {
                std::future::pending::<()>().await;
            }
            Err::<(), _>(io::Error::from_raw_os_error(24))
        });
        tokio::select! {
            () = retry => unreachable!(),
            () = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
        let n = calls.load(Ordering::Relaxed);
        assert!(n <= 6, "{n} accept calls in 200 ms");
    }

    #[tokio::test]
    async fn success_returns_the_value() {
        let mut fails = 1;
        let v = accept_retry(|| {
            let r = if fails > 0 {
                fails -= 1;
                Err(io::Error::other("x"))
            } else {
                Ok(7)
            };
            async move { r }
        })
        .await;
        assert_eq!(v, 7);
    }
}
