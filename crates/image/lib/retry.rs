//! Bounded retries for transient failures.
//!
//! A single throttled or temporary failure can abort an otherwise healthy
//! operation; registries and their mirrors, for example, respond with
//! `429 Too Many Requests` and transient `5xx` responses. Each retry uses
//! capped exponential backoff with equal jitter so concurrent callers do not
//! retry in lockstep.
//!
//! What counts as transient, and how a failure is described in logs, comes
//! from the [`Retryable`] implementation for the error type. This module
//! therefore carries no knowledge of a particular protocol or error type.

use std::future::Future;
use std::time::Duration;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Total attempts, including the first request.
const DEFAULT_MAX_ATTEMPTS: u32 = 6;

/// First backoff delay; later attempts double it up to [`DEFAULT_MAX_DELAY`].
const DEFAULT_BASE_DELAY: Duration = Duration::from_millis(500);

/// Upper bound for a single backoff delay.
const DEFAULT_MAX_DELAY: Duration = Duration::from_secs(10);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// An error that can be retried when it describes a transient failure.
pub(crate) trait Retryable {
    /// Whether retrying the same operation can reasonably succeed.
    fn is_transient(&self) -> bool;

    /// Log-safe description of the failure.
    ///
    /// Implementations must not include request URLs, response bodies, or other
    /// untrusted data: a redirect can carry a bearer-equivalent token in its
    /// query string, and a registry-defined code can contain arbitrary text.
    fn reason(&self) -> String;
}

/// Retry limits and backoff bounds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RetryPolicy {
    /// Total attempts, including the first request.
    pub(crate) max_attempts: u32,
    /// Delay for the first retry; doubles on each later retry.
    pub(crate) base_delay: Duration,
    /// Cap for a single backoff delay.
    pub(crate) max_delay: Duration,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RetryPolicy {
    /// Create a policy with explicit limits.
    #[cfg(test)]
    pub(crate) const fn new(max_attempts: u32, base_delay: Duration, max_delay: Duration) -> Self {
        Self {
            max_attempts,
            base_delay,
            max_delay,
        }
    }

    /// Run an operation, retrying transient failures with backoff.
    ///
    /// Returns the first success, or the last error once the failure is no
    /// longer transient or the attempt limit is reached.
    pub(crate) async fn run<T, E, F, Fut>(&self, operation: &str, mut attempt_fn: F) -> Result<T, E>
    where
        E: Retryable,
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let max_attempts = self.max_attempts.max(1);
        let mut attempt = 1;

        loop {
            let error = match attempt_fn().await {
                Ok(value) => return Ok(value),
                Err(error) => error,
            };

            if attempt >= max_attempts || !error.is_transient() {
                if attempt > 1 {
                    tracing::warn!(
                        operation,
                        attempts = attempt,
                        reason = %error.reason(),
                        "request failed after retries"
                    );
                }
                return Err(error);
            }

            let delay = self.backoff_delay(attempt);
            tracing::warn!(
                operation,
                attempt,
                max_attempts,
                reason = %error.reason(),
                delay_ms = delay.as_millis() as u64,
                "transient request failure; retrying"
            );
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            attempt += 1;
        }
    }

    /// Equal-jitter backoff for the retry that follows `attempt`.
    fn backoff_delay(&self, attempt: u32) -> Duration {
        let ceiling = self.backoff_ceiling(attempt);
        let ceiling_ms = ceiling.as_millis() as u64;
        if ceiling_ms == 0 {
            return Duration::ZERO;
        }

        let floor_ms = ceiling_ms / 2;
        let span_ms = ceiling_ms - floor_ms + 1;
        Duration::from_millis(floor_ms + rand::random::<u64>() % span_ms)
    }

    /// Exponential ceiling before jitter, capped at [`Self::max_delay`].
    fn backoff_ceiling(&self, attempt: u32) -> Duration {
        let exponent = attempt.saturating_sub(1).min(16);
        let factor = 1u32 << exponent;
        self.base_delay.saturating_mul(factor).min(self.max_delay)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            base_delay: DEFAULT_BASE_DELAY,
            max_delay: DEFAULT_MAX_DELAY,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Run an operation with the default retry policy.
pub(crate) async fn retry_transient<T, E, F, Fut>(operation: &str, attempt_fn: F) -> Result<T, E>
where
    E: Retryable,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    RetryPolicy::default().run(operation, attempt_fn).await
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[derive(Debug, PartialEq)]
    struct TestFailure {
        transient: bool,
        reason: &'static str,
    }

    impl Retryable for TestFailure {
        fn is_transient(&self) -> bool {
            self.transient
        }

        fn reason(&self) -> String {
            self.reason.to_string()
        }
    }

    fn transient() -> TestFailure {
        TestFailure {
            transient: true,
            reason: "test transient",
        }
    }

    fn permanent() -> TestFailure {
        TestFailure {
            transient: false,
            reason: "test permanent",
        }
    }

    fn no_delay_policy(max_attempts: u32) -> RetryPolicy {
        RetryPolicy::new(max_attempts, Duration::ZERO, Duration::ZERO)
    }

    #[tokio::test]
    async fn retries_transient_failures_until_success() {
        let calls = Cell::new(0);
        let counter = &calls;

        let result = no_delay_policy(4)
            .run("test request", || {
                counter.set(counter.get() + 1);
                async move {
                    match counter.get() {
                        1 | 2 => Err(transient()),
                        _ => Ok("done"),
                    }
                }
            })
            .await;

        assert_eq!(result.unwrap(), "done");
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test]
    async fn stops_after_the_attempt_limit() {
        let calls = Cell::new(0);

        let result = no_delay_policy(3)
            .run("test request", || {
                calls.set(calls.get() + 1);
                async move { Err::<(), _>(transient()) }
            })
            .await;

        assert_eq!(result.unwrap_err(), transient());
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test]
    async fn does_not_retry_permanent_failures() {
        let calls = Cell::new(0);

        let result = no_delay_policy(4)
            .run("test request", || {
                calls.set(calls.get() + 1);
                async move { Err::<(), _>(permanent()) }
            })
            .await;

        assert_eq!(result.unwrap_err(), permanent());
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn backoff_delays_grow_and_respect_bounds() {
        let policy = RetryPolicy::default();

        for attempt in 1..=8 {
            let ceiling = policy.backoff_ceiling(attempt);
            let delay = policy.backoff_delay(attempt);

            assert!(delay >= ceiling / 2, "attempt {attempt}: {delay:?}");
            assert!(delay <= ceiling, "attempt {attempt}: {delay:?}");
            assert!(ceiling <= policy.max_delay);
        }

        assert!(policy.backoff_ceiling(8) > policy.backoff_ceiling(1));
    }

    #[test]
    fn zero_base_delay_avoids_sleeping() {
        let policy = no_delay_policy(3);

        assert_eq!(policy.backoff_delay(1), Duration::ZERO);
        assert_eq!(policy.backoff_delay(4), Duration::ZERO);
    }

    #[test]
    fn zero_delay_retry_does_not_require_a_timer() {
        // A runtime without `enable_time` panics if a timer is created.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let calls = Cell::new(0);
        let counter = &calls;

        let result = runtime.block_on(no_delay_policy(3).run("test request", || {
            counter.set(counter.get() + 1);
            async move {
                if counter.get() == 1 {
                    Err(transient())
                } else {
                    Ok("done")
                }
            }
        }));

        assert_eq!(result.unwrap(), "done");
        assert_eq!(calls.get(), 2);
    }
}
