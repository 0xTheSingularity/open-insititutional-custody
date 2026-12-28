use oic_domain_types::*;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;

/// The hash recorded for every scanned height, from the first to the last.
///
/// A source that reads only the blocks touching a wallet names every other
/// height by the block before it, so millions of heights share few hashes.
/// This keeps the height where each run of equal hashes starts, and the last
/// height. It is stored as a map of heights to hashes, and a map written with
/// every height still loads.
///
/// Verify: `cargo test -p oic-service-reconciler --lib hashes`
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockHashes {
    starts: BTreeMap<u64, Bytes>,
    tip: u64,
}

impl BlockHashes {
    /// A record that starts at `height`, such as a scan anchor.
    pub fn starting_at(height: u64, hash: Bytes) -> Self {
        BlockHashes { starts: BTreeMap::from([(height, hash)]), tip: height }
    }

    /// Whether nothing is recorded.
    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    /// The hash recorded for `height`.
    pub fn get(&self, height: &u64) -> Option<&Bytes> {
        if *height > self.tip {
            return None;
        }
        self.starts.range(..=height).next_back().map(|(_, hash)| hash)
    }

    /// The last height and its hash.
    pub fn last_key_value(&self) -> Option<(&u64, &Bytes)> {
        self.starts.last_key_value().map(|(_, hash)| (&self.tip, hash))
    }

    /// Each run of equal hashes: its first height, its last, and the hash.
    pub fn runs(&self) -> impl Iterator<Item = (u64, u64, &Bytes)> {
        let ends = self.starts.keys().skip(1).map(|next| next - 1).chain([self.tip]);
        self.starts.iter().zip(ends).map(|((first, hash), last)| (*first, last, hash))
    }

    /// Record `hash` at `height`: the next height, or one already recorded.
    /// Any other height would leave a gap, which is `Internal`.
    pub fn insert(&mut self, height: u64, hash: Bytes) -> OicResult<()> {
        let Some(first) = self.starts.keys().next().copied() else {
            *self = Self::starting_at(height, hash);
            return Ok(());
        };
        if height < first || height > self.tip + 1 {
            return Err(OicError::internal("a scanned block would leave a gap in the recorded history"));
        }
        // The height after this one keeps the hash it had.
        if height < self.tip && !self.starts.contains_key(&(height + 1)) {
            let after = self.get(&height).cloned().ok_or_else(|| OicError::internal("recorded history has no hash"))?;
            self.starts.insert(height + 1, after);
        }
        self.tip = self.tip.max(height);
        self.starts.insert(height, hash);
        for start in [height, height + 1] {
            if start > first && self.starts.get(&start).is_some_and(|h| self.starts.range(..start).next_back().map(|(_, before)| before) == Some(h)) {
                self.starts.remove(&start);
            }
        }
        Ok(())
    }

    /// Forget `height` and everything after it.
    pub fn truncate(&mut self, height: u64) {
        self.starts.split_off(&height);
        self.tip = if self.starts.is_empty() { 0 } else { self.tip.min(height.saturating_sub(1)) };
    }
}

impl Serialize for BlockHashes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut all: BTreeMap<u64, &Bytes> = self.starts.iter().map(|(h, hash)| (*h, hash)).collect();
        all.extend(self.last_key_value().map(|(h, hash)| (*h, hash)));
        all.serialize(s)
    }
}

impl<'de> Deserialize<'de> for BlockHashes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut starts = BTreeMap::<u64, Bytes>::deserialize(d)?;
        let tip = starts.keys().next_back().copied().unwrap_or(0);
        let mut before: Option<Bytes> = None;
        starts.retain(|_, hash| before.replace(hash.clone()).as_ref() != Some(hash));
        Ok(BlockHashes { starts, tip })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against a map that keeps every height: scans, rescans that replace
    /// hashes, forks, and a save and load after each step.
    #[test]
    fn hashes_match_a_map_of_every_height() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for _ in 0..300 {
            let first = random(5);
            let mut plain = BTreeMap::from([(first, Bytes(vec![0]))]);
            let mut runs = BlockHashes::starting_at(first, Bytes(vec![0]));
            for _ in 0..60 {
                let tip = *plain.keys().next_back().unwrap();
                if random(12) == 0 && tip > first {
                    let cut = first + 1 + random(tip - first);
                    plain.retain(|h, _| *h < cut);
                    runs.truncate(cut);
                } else {
                    let height = if random(3) == 0 { first + random(tip - first + 1) } else { tip + 1 };
                    let hash = Bytes(vec![random(3) as u8]);
                    plain.insert(height, hash.clone());
                    runs.insert(height, hash).unwrap();
                }
                runs = serde_json::from_str(&serde_json::to_string(&runs).unwrap()).unwrap();
                assert_eq!(runs, serde_json::from_str(&serde_json::to_string(&plain).unwrap()).unwrap(), "a map of every height loads as the same record");
                assert_eq!(runs.last_key_value(), plain.last_key_value());
                for h in 0..=tip + 2 {
                    assert_eq!(runs.get(&h), plain.get(&h), "height {h}");
                }
                let spread: BTreeMap<u64, Bytes> = runs.runs().flat_map(|(a, b, hash)| (a..=b).map(|h| (h, hash.clone()))).collect();
                assert_eq!(spread, plain);
            }
        }
    }

    #[test]
    fn hashes_refuse_a_gap_and_stay_small() {
        let mut runs = BlockHashes::starting_at(10, Bytes(vec![1]));
        assert!(runs.insert(12, Bytes(vec![1])).is_err());
        assert!(runs.insert(9, Bytes(vec![1])).is_err());
        for h in 11..100_000 {
            runs.insert(h, Bytes(vec![1])).unwrap();
        }
        assert_eq!(serde_json::to_string(&runs).unwrap(), r#"{"10":"0x01","99999":"0x01"}"#);
    }
}
