//! Portable clock-injected token-bucket rate limiter.
//!
//! Enforces [`NetworkRateLimiterConfig`] consistently on runtimes without a virtio-net
//! rate limiter (mobile `FrameChannel` and browser `wasm32`).

use microsandbox_types::{
    NetworkRateLimitDirection, NetworkRateLimiterConfig, RateLimiterConfig, TokenBucketConfig,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Stateful token-bucket rate limiter covering egress and ingress traffic.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    egress: Option<DirectionBuckets>,
    ingress: Option<DirectionBuckets>,
}

#[derive(Debug, Clone)]
struct DirectionBuckets {
    bandwidth: Option<TokenBucket>,
    ops: Option<TokenBucket>,
}

/// Fixed-point token bucket matching [`TokenBucketConfig`] semantics.
///
/// The bucket starts full (`size` tokens plus `one_time_burst`) and refills continuously at
/// `size` tokens per `refill_time_ms`. `one_time_burst` is spent first and never refills.
#[derive(Debug, Clone)]
struct TokenBucket {
    size: u64,
    refill_time_ms: u64,
    tokens: u64,
    remainder: u128,
    one_time_burst: u64,
    last_refill_ms: Option<u64>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RateLimiter {
    /// Construct a limiter from a validated [`NetworkRateLimiterConfig`].
    pub fn new(config: &NetworkRateLimiterConfig) -> Self {
        Self {
            egress: config.egress.as_ref().map(DirectionBuckets::new),
            ingress: config.ingress.as_ref().map(DirectionBuckets::new),
        }
    }

    /// Attempt to consume `bytes` (bandwidth) and `ops` (operations) tokens for `direction` at
    /// monotonic timestamp `now_ms`.
    ///
    /// Returns `true` if the transfer is allowed (and tokens were deducted), or `false` if any
    /// configured bucket for `direction` would be exceeded (leaving all buckets unchanged).
    pub fn try_consume(
        &mut self,
        direction: NetworkRateLimitDirection,
        bytes: u64,
        ops: u64,
        now_ms: u64,
    ) -> bool {
        let bucket = match direction {
            NetworkRateLimitDirection::Egress => &mut self.egress,
            NetworkRateLimitDirection::Ingress => &mut self.ingress,
        };

        let Some(buckets) = bucket.as_mut() else {
            return true;
        };

        buckets.try_consume(bytes, ops, now_ms)
    }
}

impl DirectionBuckets {
    fn new(config: &RateLimiterConfig) -> Self {
        Self {
            bandwidth: config.bandwidth.as_ref().map(TokenBucket::new),
            ops: config.ops.as_ref().map(TokenBucket::new),
        }
    }

    fn try_consume(&mut self, bytes: u64, ops: u64, now_ms: u64) -> bool {
        if let Some(bw) = &mut self.bandwidth {
            bw.refill(now_ms);
            if !bw.can_consume(bytes) {
                return false;
            }
        }

        if let Some(op) = &mut self.ops {
            op.refill(now_ms);
            if !op.can_consume(ops) {
                return false;
            }
        }

        if let Some(bw) = &mut self.bandwidth {
            bw.consume_unchecked(bytes);
        }

        if let Some(op) = &mut self.ops {
            op.consume_unchecked(ops);
        }

        true
    }
}

impl TokenBucket {
    fn new(config: &TokenBucketConfig) -> Self {
        Self {
            size: config.size.max(1),
            refill_time_ms: config.refill_time_ms.max(1),
            tokens: config.size.max(1),
            remainder: 0,
            one_time_burst: config.one_time_burst,
            last_refill_ms: None,
        }
    }

    fn refill(&mut self, now_ms: u64) {
        let Some(prev_ms) = self.last_refill_ms else {
            self.last_refill_ms = Some(now_ms);
            return;
        };

        if now_ms <= prev_ms {
            return;
        }

        let elapsed_ms = u128::from(now_ms - prev_ms);
        self.last_refill_ms = Some(now_ms);

        let denom = u128::from(self.refill_time_ms);
        let scaled = elapsed_ms
            .saturating_mul(u128::from(self.size))
            .saturating_add(self.remainder);
        let added = (scaled / denom).min(u128::from(self.size)) as u64;
        self.remainder = scaled % denom;

        self.tokens = self.tokens.saturating_add(added).min(self.size);
        if self.tokens == self.size {
            self.remainder = 0;
        }
    }

    fn can_consume(&self, amount: u64) -> bool {
        self.tokens.saturating_add(self.one_time_burst) >= amount
    }

    fn consume_unchecked(&mut self, amount: u64) {
        let from_burst = amount.min(self.one_time_burst);
        self.one_time_burst -= from_burst;
        let remaining = amount - from_burst;
        self.tokens = self.tokens.saturating_sub(remaining);
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_bandwidth_burst_and_continuous_refill() {
        let config = NetworkRateLimiterConfig {
            egress: Some(RateLimiterConfig {
                bandwidth: Some(TokenBucketConfig {
                    size: 1_000,
                    refill_time_ms: 1_000,
                    one_time_burst: 500,
                }),
                ops: None,
            }),
            ingress: None,
        };

        let mut limiter = RateLimiter::new(&config);

        // Initial 500 burst + 1000 bucket = 1500 available at t=0.
        assert!(limiter.try_consume(NetworkRateLimitDirection::Egress, 1_200, 1, 0));
        // Only 300 regular tokens left; 400 must fail.
        assert!(!limiter.try_consume(NetworkRateLimitDirection::Egress, 400, 1, 0));
        // Ingress is unlimited.
        assert!(limiter.try_consume(NetworkRateLimitDirection::Ingress, 100_000, 100, 0));

        // After 500ms, 500 tokens refill (300 + 500 = 800).
        assert!(limiter.try_consume(NetworkRateLimitDirection::Egress, 800, 1, 500));
        assert!(!limiter.try_consume(NetworkRateLimitDirection::Egress, 1, 1, 500));
    }

    #[test]
    fn failed_ops_check_does_not_deduct_bandwidth_tokens() {
        let config = NetworkRateLimiterConfig {
            egress: Some(RateLimiterConfig {
                bandwidth: Some(TokenBucketConfig {
                    size: 1_000,
                    refill_time_ms: 1_000,
                    one_time_burst: 0,
                }),
                ops: Some(TokenBucketConfig {
                    size: 1,
                    refill_time_ms: 1_000,
                    one_time_burst: 0,
                }),
            }),
            ingress: None,
        };

        let mut limiter = RateLimiter::new(&config);

        // First op consumes 100 bytes and 1 op.
        assert!(limiter.try_consume(NetworkRateLimitDirection::Egress, 100, 1, 0));
        // Second op fails on ops bucket; must NOT consume 500 bandwidth bytes.
        assert!(!limiter.try_consume(NetworkRateLimitDirection::Egress, 500, 1, 0));

        // After 1s, ops refills to 1 and bandwidth is back at full 1000.
        assert!(limiter.try_consume(NetworkRateLimitDirection::Egress, 1_000, 1, 1_000));
    }
}
