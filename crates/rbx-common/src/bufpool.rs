//! A small, lock-protected buffer pool to cut per-connection allocations.
//!
//! The pool keeps a bounded number of reusable byte vectors. Buffers are handed out
//! with a set length and returned automatically on drop.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use parking_lot::Mutex;

pub struct BufferPool {
    free: Mutex<Vec<Vec<u8>>>,
    buf_size: usize,
    max_free: usize,
}

impl BufferPool {
    pub fn new(buf_size: usize, max_free: usize) -> Arc<Self> {
        Arc::new(Self {
            free: Mutex::new(Vec::with_capacity(max_free.min(1024))),
            buf_size: buf_size.max(64),
            max_free,
        })
    }

    /// Acquires a buffer of at least `len` bytes, zeroed.
    pub fn acquire(self: &Arc<Self>, len: usize) -> PooledBuf {
        let data = {
            let mut free = self.free.lock();
            free.pop()
        };
        let mut data = data.unwrap_or_else(|| Vec::with_capacity(self.buf_size.max(len)));
        data.clear();
        data.resize(len, 0);
        PooledBuf {
            data,
            pool: Arc::clone(self),
        }
    }

    pub fn free_count(&self) -> usize {
        self.free.lock().len()
    }

    pub fn buffer_size(&self) -> usize {
        self.buf_size
    }
}

pub struct PooledBuf {
    data: Vec<u8>,
    pool: Arc<BufferPool>,
}

impl Deref for PooledBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.data
    }
}

impl DerefMut for PooledBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl PooledBuf {
    pub fn as_vec_mut(&mut self) -> &mut Vec<u8> {
        &mut self.data
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        if self.pool.free.lock().len() < self.pool.max_free
            && self.data.capacity() <= self.pool.buf_size * 4
        {
            self.data.clear();
            self.pool.free.lock().push(std::mem::take(&mut self.data));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuse_buffer() {
        let pool = BufferPool::new(1024, 4);
        {
            let mut buf = pool.acquire(100);
            buf[0] = 7;
            assert_eq!(buf.len(), 100);
        }
        assert_eq!(pool.free_count(), 1);
        let buf = pool.acquire(100);
        assert_eq!(buf.len(), 100);
        assert_eq!(buf[0], 0, "buffers must be zeroed before reuse");
    }
}
