// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! A body that passes every frame on at once and keeps a copy.
//!
//! The copy stays in memory up to a spill size. A longer body is streamed
//! to a [`Spool`](ferovault_store::Spool) in the store by a writer thread,
//! through a bounded channel, so memory stays flat whatever the body size.
//! Each frame still goes to the client as soon as it arrives; only if the
//! disk falls behind the network does the next frame wait for it.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use ferovault_store::{Spooled, Store};
use http_body_util::combinators::BoxBody;
use hudsucker::Body;
use hudsucker::hyper::body::{Body as HttpBody, Frame, SizeHint};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::PollSender;

/// Bytes of the start of a spooled body kept in memory, for checks such
/// as challenge detection.
pub const HEAD: usize = 256 << 10;
/// Chunks queued for the writer thread.
const QUEUE: usize = 16;

/// A kept body.
#[derive(Debug)]
pub struct Kept {
    /// The whole body, or for a spooled one its first [`HEAD`] bytes.
    pub head: Vec<u8>,
    /// The spooled body, when it was too long for memory.
    pub spooled: Option<Spooled>,
}

impl Kept {
    /// A body held in memory.
    pub fn memory(b: Vec<u8>) -> Self {
        Self {
            head: b,
            spooled: None,
        }
    }

    /// True if the body is empty.
    pub fn is_empty(&self) -> bool {
        self.spooled
            .as_ref()
            .map_or(self.head.is_empty(), |s| s.is_empty())
    }

    /// The body length.
    pub fn len(&self) -> u64 {
        self.spooled
            .as_ref()
            .map_or(self.head.len() as u64, |s| s.len())
    }
}

/// What the copy ended as.
#[derive(Debug)]
pub enum Copied {
    /// The whole body.
    Complete(Kept),
    /// The body was longer than the limit; it was passed on in full but
    /// not kept.
    TooLarge,
    /// The stream failed or was dropped before its end, or the spool
    /// could not be written.
    Incomplete,
}

const INCOMPLETE: u8 = 0;
const COMPLETE: u8 = 1;
const TOO_LARGE: u8 = 2;

/// Where a long body goes.
pub struct Spill {
    /// The store to spool to.
    pub store: Store,
    /// Bodies longer than this are spooled.
    pub at: usize,
}

struct Writer {
    tx: Option<PollSender<Bytes>>,
    /// Set before `tx` is dropped; read by the writer when the channel ends.
    outcome: Arc<AtomicU8>,
}

/// Wraps a body. Each data frame is returned to the caller as soon as the
/// inner body yields it.
pub struct Tee {
    inner: Body,
    limit: u64,
    len: u64,
    /// The in-memory copy, until it spills or is given up.
    mem: Option<Vec<u8>>,
    spill: Option<Spill>,
    writer: Option<Writer>,
    /// A copy not yet handed to the writer.
    pending: Option<Bytes>,
    /// The inner body has ended; only the pending copy is left to send.
    ended: bool,
    done: Option<oneshot::Sender<Copied>>,
}

impl Tee {
    /// Wrap `inner`, keeping at most `limit` bytes. With `spill`, a body
    /// longer than `spill.at` is streamed to the store instead of memory.
    /// The receiver gets the copy when the body ends, fails or is dropped.
    pub fn wrap(
        inner: Body,
        limit: u64,
        spill: Option<Spill>,
    ) -> (Body, oneshot::Receiver<Copied>) {
        let (tx, rx) = oneshot::channel();
        let tee = Tee {
            inner,
            limit,
            len: 0,
            mem: Some(Vec::new()),
            spill,
            writer: None,
            pending: None,
            ended: false,
            done: Some(tx),
        };
        (Body::from(BoxBody::new(tee)), rx)
    }

    fn finish(&mut self, how: Copied) {
        if let Some(tx) = self.done.take() {
            let _ = tx.send(how);
        }
    }

    /// Stop the writer with `outcome`. Its result goes to `done`.
    fn close_writer(&mut self, outcome: u8) {
        if let Some(w) = self.writer.take() {
            w.outcome.store(outcome, Ordering::SeqCst);
            drop(w.tx);
        }
    }

    fn copy(&mut self, data: &Bytes) {
        self.len += data.len() as u64;
        if self.len > self.limit {
            self.mem = None;
            self.pending = None;
            if self.writer.is_some() {
                self.close_writer(TOO_LARGE);
            } else {
                // Reported when the body ends.
                self.spill = None;
            }
            return;
        }
        if self.writer.is_some() {
            debug_assert!(self.pending.is_none());
            self.pending = Some(data.clone());
            return;
        }
        let Some(mem) = self.mem.as_mut() else {
            return;
        };
        match &self.spill {
            Some(s) if mem.len() + data.len() > s.at => {
                let mut first = std::mem::take(mem);
                first.extend_from_slice(data);
                self.mem = None;
                self.start_writer(Bytes::from(first));
            }
            _ => mem.extend_from_slice(data),
        }
    }

    /// Move the copy to a writer thread, starting with `first`.
    fn start_writer(&mut self, first: Bytes) {
        let Some(spill) = self.spill.take() else {
            return;
        };
        let Some(done) = self.done.take() else {
            return;
        };
        let mut head = first[..first.len().min(HEAD)].to_vec();
        let (tx, mut rx) = mpsc::channel::<Bytes>(QUEUE);
        let outcome = Arc::new(AtomicU8::new(INCOMPLETE));
        let seen = outcome.clone();
        let store = spill.store;
        tokio::task::spawn_blocking(move || {
            let mut spool = store.spool();
            let mut ok = spool.write(&first).is_ok();
            drop(first);
            while let Some(b) = rx.blocking_recv() {
                if head.len() < HEAD {
                    let n = (HEAD - head.len()).min(b.len());
                    head.extend_from_slice(&b[..n]);
                }
                if ok && let Err(e) = spool.write(&b) {
                    tracing::error!(error = %e, "spooling a body failed");
                    ok = false;
                }
            }
            let outcome = seen.load(Ordering::SeqCst);
            let how = if outcome == COMPLETE && ok {
                match spool.finish() {
                    Ok(s) => Copied::Complete(Kept {
                        head,
                        spooled: Some(s),
                    }),
                    Err(e) => {
                        tracing::error!(error = %e, "spooling a body failed");
                        Copied::Incomplete
                    }
                }
            } else {
                // Remove the spool file before reporting.
                drop(spool);
                if outcome == TOO_LARGE {
                    Copied::TooLarge
                } else {
                    Copied::Incomplete
                }
            };
            let _ = done.send(how);
        });
        self.writer = Some(Writer {
            tx: Some(PollSender::new(tx)),
            outcome,
        });
    }

    /// Hand the pending copy to the writer. Pending only while the queue
    /// is full.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(b) = self.pending.take() else {
            return Poll::Ready(());
        };
        let Some(tx) = self.writer.as_mut().and_then(|w| w.tx.as_mut()) else {
            return Poll::Ready(());
        };
        match tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                if tx.send_item(b).is_err() {
                    self.close_writer(INCOMPLETE);
                }
                Poll::Ready(())
            }
            // The writer is gone (it failed); stop copying.
            Poll::Ready(Err(_)) => {
                self.close_writer(INCOMPLETE);
                Poll::Ready(())
            }
            Poll::Pending => {
                self.pending = Some(b);
                Poll::Pending
            }
        }
    }

    fn end(&mut self) {
        if self.writer.is_some() {
            self.close_writer(COMPLETE);
            return;
        }
        let how = match self.mem.take() {
            Some(b) if self.len <= self.limit => Copied::Complete(Kept::memory(b)),
            _ if self.len > self.limit => Copied::TooLarge,
            // The writer failed after spilling.
            _ => Copied::Incomplete,
        };
        self.finish(how);
    }
}

impl HttpBody for Tee {
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hudsucker::Error>>> {
        let this = &mut *self;
        if this.poll_flush(cx).is_pending() {
            return Poll::Pending;
        }
        if this.ended {
            this.end();
            return Poll::Ready(None);
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.copy(data);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.pending = None;
                this.close_writer(INCOMPLETE);
                this.finish(Copied::Incomplete);
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.ended = true;
                if this.poll_flush(cx).is_pending() {
                    return Poll::Pending;
                }
                this.end();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        // Not before the last copy is handed over.
        self.pending.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        // A body that reports its end without a final poll (an empty body,
        // or `is_end_stream` already true) still counts as complete.
        let at_end = self.ended || self.inner.is_end_stream();
        // The client may close right after the last byte, while the last
        // copy still waits for room in the queue: send it from a task.
        if at_end
            && let Some(b) = self.pending.take()
            && let Some(w) = self.writer.take()
        {
            let sender = w.tx.as_ref().and_then(|t| t.get_ref()).cloned();
            let rt = tokio::runtime::Handle::try_current().ok();
            match (sender, rt) {
                (Some(sender), Some(rt)) => {
                    // Complete once this last chunk is in: the channel ends
                    // only when the task drops its sender.
                    w.outcome.store(COMPLETE, Ordering::SeqCst);
                    drop(w.tx);
                    rt.spawn(async move {
                        if sender.send(b).await.is_err() {
                            tracing::error!("spool writer gone before the last chunk");
                        }
                    });
                }
                _ => {
                    // No way to deliver it: the copy is incomplete.
                    w.outcome.store(INCOMPLETE, Ordering::SeqCst);
                    drop(w.tx);
                }
            }
        }
        if at_end && self.pending.is_none() {
            self.end();
        }
        self.close_writer(INCOMPLETE);
        self.finish(Copied::Incomplete);
    }
}

/// Read a whole body; used only in tests.
#[cfg(test)]
pub async fn collect(b: Body) -> Vec<u8> {
    use http_body_util::BodyExt;
    b.collect().await.unwrap().to_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hudsucker::futures::stream;

    fn chunks(parts: Vec<Vec<u8>>) -> Body {
        Body::from_stream(stream::iter(
            parts
                .into_iter()
                .map(|p| Ok::<_, std::io::Error>(Bytes::from(p))),
        ))
    }

    fn mem(c: Copied) -> Vec<u8> {
        match c {
            Copied::Complete(k) => {
                assert!(k.spooled.is_none());
                k.head
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn copies_and_passes_on() {
        let (b, rx) = Tee::wrap(chunks(vec![b"ab".to_vec(), b"cd".to_vec()]), 10, None);
        assert_eq!(collect(b).await, b"abcd");
        assert_eq!(mem(rx.await.unwrap()), b"abcd");
    }

    #[tokio::test]
    async fn too_large_is_passed_on_but_not_kept() {
        let (b, rx) = Tee::wrap(Body::from(vec![7u8; 100]), 10, None);
        assert_eq!(collect(b).await.len(), 100);
        assert!(matches!(rx.await.unwrap(), Copied::TooLarge));
    }

    #[tokio::test]
    async fn dropped_early_is_incomplete() {
        let (mut b, rx) = Tee::wrap(chunks(vec![b"ab".to_vec(), b"cd".to_vec()]), 10, None);
        let _ = std::future::poll_fn(|cx| Pin::new(&mut b).poll_frame(cx)).await;
        drop(b);
        assert!(matches!(rx.await.unwrap(), Copied::Incomplete));
    }

    #[tokio::test]
    async fn empty_body_is_complete() {
        let (b, rx) = Tee::wrap(Body::empty(), 10, None);
        drop(b);
        assert_eq!(mem(rx.await.unwrap()), b"");
    }

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        (d, s)
    }

    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x2545_F491u32;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn long_bodies_are_spooled_to_the_store() {
        let (_d, s) = store();
        let body = noise(300_000);
        let parts: Vec<Vec<u8>> = body.chunks(7_000).map(<[u8]>::to_vec).collect();
        let spill = Spill {
            store: s.clone(),
            at: 50_000,
        };
        let (b, rx) = Tee::wrap(chunks(parts), 1 << 20, Some(spill));
        assert_eq!(collect(b).await, body);
        let Copied::Complete(k) = rx.await.unwrap() else {
            panic!("not complete");
        };
        let sp = k.spooled.expect("spooled");
        assert!(sp.on_disk());
        assert_eq!(sp.len(), 300_000);
        assert_eq!(k.head, body[..HEAD.min(body.len())]);
        let mut batch = s.batch();
        let h = batch.put_spooled(sp).unwrap();
        assert_eq!(h, ferovault_store::Hash::of(&body));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn spooled_but_too_large_or_dropped_keeps_nothing() {
        let (d, s) = store();
        let parts: Vec<Vec<u8>> = noise(300_000).chunks(7_000).map(<[u8]>::to_vec).collect();
        let spill = || {
            Some(Spill {
                store: s.clone(),
                at: 50_000,
            })
        };
        let (b, rx) = Tee::wrap(chunks(parts.clone()), 100_000, spill());
        assert_eq!(collect(b).await.len(), 300_000);
        assert!(matches!(rx.await.unwrap(), Copied::TooLarge));
        let (mut b, rx) = Tee::wrap(chunks(parts), 1 << 20, spill());
        for _ in 0..20 {
            let _ = std::future::poll_fn(|cx| Pin::new(&mut b).poll_frame(cx)).await;
        }
        drop(b);
        assert!(matches!(rx.await.unwrap(), Copied::Incomplete));
        let spool_dir = d.path().join("blobs").join("spool");
        let left = std::fs::read_dir(&spool_dir)
            .map(|r| r.count())
            .unwrap_or(0);
        assert_eq!(left, 0, "spool files left");
    }

    #[tokio::test]
    async fn short_bodies_stay_in_memory_with_spill_set() {
        let (_d, s) = store();
        let spill = Spill {
            store: s,
            at: 50_000,
        };
        let (b, rx) = Tee::wrap(Body::from(vec![1u8; 1000]), 1 << 20, Some(spill));
        assert_eq!(collect(b).await.len(), 1000);
        assert_eq!(mem(rx.await.unwrap()), vec![1u8; 1000]);
    }
}
