/// Compact HyperLogLog (p = 10 -> 1024 registers = 1 KB) for fast, mergeable unique IP estimation.
/// Achieves ~3.2% standard error across arbitrary time/filter slice unions with minimal storage.
pub const HLL_P: u32 = 10;
pub const HLL_M: usize = 1 << HLL_P; // 1024

#[derive(Clone)]
pub struct HyperLogLog {
    pub regs: [u8; HLL_M],
}

impl Default for HyperLogLog {
    fn default() -> Self {
        Self::new()
    }
}

impl HyperLogLog {
    #[inline]
    pub fn new() -> Self {
        Self { regs: [0u8; HLL_M] }
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut hll = Self::new();
        if bytes.len() == HLL_M {
            hll.regs.copy_from_slice(bytes);
        }
        hll
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.regs
    }

    #[inline]
    pub fn add_str(&mut self, value: &str) {
        let hash = hash64(value.as_bytes());
        self.add_hash(hash);
    }

    #[inline]
    pub fn add_hash(&mut self, hash: u64) {
        let idx = (hash >> (64 - HLL_P)) as usize;
        let w = (hash << HLL_P) | (1u64 << (HLL_P - 1));
        let rho = (w.leading_zeros() as u8) + 1;
        if rho > self.regs[idx] {
            self.regs[idx] = rho;
        }
    }

    #[inline]
    pub fn merge(&mut self, other: &HyperLogLog) {
        for i in 0..HLL_M {
            if other.regs[i] > self.regs[i] {
                self.regs[i] = other.regs[i];
            }
        }
    }

    #[inline]
    pub fn merge_bytes(&mut self, other: &[u8]) {
        if other.len() != HLL_M {
            return;
        }
        for i in 0..HLL_M {
            if other[i] > self.regs[i] {
                self.regs[i] = other[i];
            }
        }
    }

    pub fn count(&self) -> u64 {
        let m = HLL_M as f64;
        // Alpha_m for m = 1024
        let alpha_m = 0.7213 / (1.0 + 1.079 / m);
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in &self.regs {
            if r == 0 {
                zeros += 1;
            }
            sum += 2.0f64.powi(-(r as i32));
        }
        let raw_est = alpha_m * m * m / sum;
        if raw_est <= 2.5 * m {
            if zeros > 0 {
                return (m * (m / (zeros as f64)).ln()).round() as u64;
            }
        }
        raw_est.round() as u64
    }
}

/// Fast, well-distributed 64-bit hash (FNV-1a + SplitMix64 finalizer).
#[inline]
fn hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^= h >> 31;
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hll_accuracy() {
        let mut hll = HyperLogLog::new();
        for i in 0..10_000u32 {
            hll.add_str(&format!("192.168.{}.{}", (i >> 8) & 255, i & 255));
        }
        let est = hll.count();
        assert!(est > 9000 && est < 11000, "estimated={}", est);
    }
}
