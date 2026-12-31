// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! A body that passes every frame on at once and keeps a copy.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hudsucker::Body;
use hudsucker::hyper::body::{Body as HttpBody, Frame, SizeHint};
use tokio::sync::oneshot;

/// What the copy ended as.
#[derive(Debug, PartialEq, Eq)]
pub enum Copied {
    /// The whole body.
    Complete(Vec<u8>),
    /// The body was longer than the limit; it was passed on in full but
    /// not kept.
    TooLarge,
    /// The stream failed or was dropped before its end.
    Incomplete,
}

/// Wraps a body. Each data frame is returned to the caller as soon as the
/// inner body yields it, so nothing waits for the copy.
pub struct Tee {
    inner: Body,
    buf: Option<Vec<u8>>,
    limit: usize,
    done: Option<oneshot::Sender<Copied>>,
}

impl Tee {
    /// Wrap `inner`, keeping at most `limit` bytes. The receiver gets the
    /// copy when the body ends, fails or is dropped.
    pub fn wrap(inner: Body, limit: usize) -> (Body, oneshot::Receiver<Copied>) {
        let (tx, rx) = oneshot::channel();
        let tee = Tee {
            inner,
            buf: Some(Vec::new()),
            limit,
            done: Some(tx),
        };
        (Body::from(BoxBody::new(tee)), rx)
    }

    fn finish(&mut self, how: Copied) {
        if let Some(tx) = self.done.take() {
            let _ = tx.send(how);
        }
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
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Some(buf) = this.buf.as_mut()
                {
                    if buf.len() + data.len() > this.limit {
                        this.buf = None;
                    } else {
                        buf.extend_from_slice(data);
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.finish(Copied::Incomplete);
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                let how = match this.buf.take() {
                    Some(b) => Copied::Complete(b),
                    None => Copied::TooLarge,
                };
                this.finish(how);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        // A body that reports its end without a final poll (an empty body,
        // or `is_end_stream` already true) still counts as complete.
        if self.done.is_some() && self.inner.is_end_stream() {
            let how = match self.buf.take() {
                Some(b) => Copied::Complete(b),
                None => Copied::TooLarge,
            };
            self.finish(how);
        }
        self.finish(Copied::Incomplete);
    }
}

/// Read a whole body (for request bodies that must be checked before they
/// are stored); used only in tests.
#[cfg(test)]
pub async fn collect(b: Body) -> Vec<u8> {
    use http_body_util::BodyExt;
    b.collect().await.unwrap().to_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hudsucker::futures::stream;

    #[tokio::test]
    async fn copies_and_passes_on() {
        let inner = Body::from_stream(stream::iter(vec![
            Ok::<_, std::io::Error>(Bytes::from_static(b"ab")),
            Ok(Bytes::from_static(b"cd")),
        ]));
        let (b, rx) = Tee::wrap(inner, 10);
        assert_eq!(collect(b).await, b"abcd");
        assert_eq!(rx.await.unwrap(), Copied::Complete(b"abcd".to_vec()));
    }

    #[tokio::test]
    async fn too_large_is_passed_on_but_not_kept() {
        let (b, rx) = Tee::wrap(Body::from(vec![7u8; 100]), 10);
        assert_eq!(collect(b).await.len(), 100);
        assert_eq!(rx.await.unwrap(), Copied::TooLarge);
    }

    #[tokio::test]
    async fn dropped_early_is_incomplete() {
        let inner = Body::from_stream(stream::iter(vec![
            Ok::<_, std::io::Error>(Bytes::from_static(b"ab")),
            Ok(Bytes::from_static(b"cd")),
        ]));
        let (mut b, rx) = Tee::wrap(inner, 10);
        let _ = std::future::poll_fn(|cx| Pin::new(&mut b).poll_frame(cx)).await;
        drop(b);
        assert_eq!(rx.await.unwrap(), Copied::Incomplete);
    }

    #[tokio::test]
    async fn empty_body_is_complete() {
        let (b, rx) = Tee::wrap(Body::empty(), 10);
        drop(b);
        assert_eq!(rx.await.unwrap(), Copied::Complete(Vec::new()));
    }
}
