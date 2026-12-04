use std::collections::VecDeque;
use std::num::NonZeroUsize;

use lers_proto::ReplayNonce;

/// Default capacity.
const DEFAULT_CAPACITY: NonZeroUsize = NonZeroUsize::new(16).unwrap();

/// Bounded pool of `Replay-Nonce` values.
///
/// The CA hands out a fresh nonce in every response. The pool keeps only the newest `capacity`
/// nonces: a push beyond the capacity drops the oldest ones at the head with
/// `VecDeque::retain_back`, and a pop takes the newest one at the tail first, since it is the
/// least likely to have expired.
#[derive(Clone, Debug)]
pub struct NoncePool {
    nonces: VecDeque<ReplayNonce>,
    capacity: NonZeroUsize,
}

impl NoncePool {
    /// Creates a pool with the given capacity.
    #[must_use]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            nonces: VecDeque::with_capacity(capacity.get().saturating_add(1)),
            capacity,
        }
    }

    /// Pushes the newest nonce; over capacity, drops the oldest head and keeps the newest tail.
    pub fn push(&mut self, nonce: ReplayNonce) {
        self.nonces.push_back(nonce);
        self.nonces.retain_back(self.capacity.get());
    }

    /// Pops the newest nonce.
    pub fn pop(&mut self) -> Option<ReplayNonce> {
        self.nonces.pop_back()
    }

    /// Returns the number of nonces currently held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nonces.len()
    }

    /// Returns `true` if the pool holds no nonces.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nonces.is_empty()
    }

    /// Returns the capacity.
    #[must_use]
    pub fn capacity(&self) -> NonZeroUsize {
        self.capacity
    }

    /// Iterates from the oldest nonce to the newest.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &ReplayNonce> + use<'_> {
        self.nonces.iter()
    }
}

impl Default for NoncePool {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}
