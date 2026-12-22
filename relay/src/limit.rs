use std::time::Instant;

use natty::wire::MAX_PAYLOAD;

/// Bytes-per-second budget with a one-second burst, never smaller than one
/// maximal frame. A rate of zero means uncapped.
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(bytes_per_sec: impl Into<f64>) -> Self {
        let rate = bytes_per_sec.into();
        let burst = rate.max(MAX_PAYLOAD as f64);
        Self {
            rate,
            burst,
            tokens: burst,
            last: Instant::now(),
        }
    }

    pub fn take(&mut self, bytes: usize) -> bool {
        self.take_at(bytes, Instant::now())
    }

    fn take_at(&mut self, bytes: usize, now: Instant) -> bool {
        if self.rate == 0.0 {
            return true;
        }
        let refill = now.duration_since(self.last).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + refill).min(self.burst);
        self.last = now;
        if self.tokens < MAX_PAYLOAD as f64 {
            return false;
        }
        self.tokens -= bytes as f64;
        true
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn drops_beyond_burst() {
        let mut bucket = TokenBucket::new(1000);
        assert!(bucket.take(MAX_PAYLOAD));
        assert!(!bucket.take(MAX_PAYLOAD));
    }

    #[test]
    fn small_frames_do_not_keep_out_a_handshake_frame() {
        let mut bucket = TokenBucket::new(1000);
        let start = bucket.last;
        bucket.take_at(MAX_PAYLOAD, start);
        let passed = (1..=10_000u64).find(|&ms| {
            let now = start + Duration::from_millis(ms);
            if ms % 7 == 0 {
                bucket.take_at(10, now);
            }
            ms % 10 == 0 && bucket.take_at(1232, now)
        });
        assert!(passed.is_some(), "no handshake frame passed in 10 s");
    }

    #[test]
    fn zero_rate_is_uncapped() {
        let mut bucket = TokenBucket::new(0);
        assert!((0..100).all(|_| bucket.take(MAX_PAYLOAD)));
    }
}
