//! A direct-tcpip channel read as a byte stream that grants the server's
//! window as the reader consumes, not as data arrives. A reader that stops
//! then stops only its own channel: the session loop never waits on it, and
//! at most one window is buffered for it.
//!
//! Accounting, per channel: buffered + unspent window + consumed but not yet
//! granted = the initial window. A grant is exactly what was consumed.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use super::Msg;
use crate::ChannelId;
use crate::channels::ChannelWriteHalf;
use crate::channels::io::ChannelTx;

#[derive(Debug, Default)]
pub struct Flow {
    st: Mutex<St>,
}

#[derive(Debug, Default)]
struct St {
    window: u32,
    buf: VecDeque<Bytes>,
    /// Small packets, joined: the window counts bytes, not packets, and one
    /// entry each would cost several times their size.
    tail: BytesMut,
    consumed: u32,
    eof: bool,
    closed: bool,
    /// The stream sent its EOF: what it queued before is still to go out.
    shut: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

/// Packets below this are joined into chunks of up to `CHUNK`.
const SMALL: usize = 1024;
const CHUNK: usize = 16 * 1024;

impl St {
    fn is_empty(&self) -> bool {
        self.buf.is_empty() && self.tail.is_empty()
    }

    fn append(&mut self, data: Bytes) {
        if data.len() < SMALL {
            self.tail.extend_from_slice(&data);
            if self.tail.len() < CHUNK {
                return;
            }
        }
        if !self.tail.is_empty() {
            let joined = self.tail.split().freeze();
            self.buf.push_back(joined);
        }
        if data.len() >= SMALL {
            self.buf.push_back(data);
        }
    }

    /// Grant in quarters of the window: the server stalls only once all of
    /// it is buffered or consumed, and then a quarter is consumed.
    fn due(&self) -> bool {
        self.consumed > 0 && self.consumed >= self.window / 4
    }
}

impl Flow {
    fn st(&self) -> MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn set_window(&self, window: u32) {
        self.st().window = window;
    }

    pub(crate) fn push(&self, data: Bytes) {
        let mut st = self.st();
        st.append(data);
        if let Some(w) = st.reader.take() {
            w.wake();
        }
    }

    /// Data nobody will read: credited as if consumed.
    pub(crate) fn discard(&self, n: u32) {
        let mut st = self.st();
        st.consumed = st.consumed.saturating_add(n);
    }

    pub(crate) fn set_eof(&self) {
        let mut st = self.st();
        st.eof = true;
        if let Some(w) = st.reader.take() {
            w.wake();
        }
    }

    /// What to grant now, if a grant is due.
    pub(crate) fn take_due(&self) -> u32 {
        let mut st = self.st();
        if st.due() {
            std::mem::take(&mut st.consumed)
        } else {
            0
        }
    }

    pub(crate) fn shut(&self) -> bool {
        self.st().shut
    }

    fn close(&self) {
        let mut st = self.st();
        st.closed = true;
        let (r, w) = (st.reader.take(), st.writer.take());
        drop(st);
        r.into_iter().chain(w).for_each(Waker::wake);
    }
}

/// The session's handle on a [`Flow`]. Dropping it, when the channel goes or
/// the session ends by any path, closes the stream.
#[derive(Debug)]
pub struct FlowGuard(pub(crate) Arc<Flow>);

impl FlowGuard {
    /// Nobody holds the stream, or the open that would return it.
    pub(crate) fn orphaned(&self) -> bool {
        Arc::strong_count(&self.0) == 1
    }
}

impl std::ops::Deref for FlowGuard {
    type Target = Flow;
    fn deref(&self) -> &Flow {
        &self.0
    }
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Wakes the session loop when dropped, after the fields before it.
pub(crate) struct Poke(pub(crate) Arc<Notify>);

impl Drop for Poke {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

/// A direct-tcpip channel from
/// [`Handle::channel_open_direct_tcpip_stream`](super::Handle::channel_open_direct_tcpip_stream).
///
/// Reads return what the server sent, then EOF once it sent EOF or closed,
/// or the session ended. Writes fail once the channel or session is gone.
/// Dropping the stream closes the channel and drops what it still had to
/// send.
pub struct FlowStream {
    flow: Arc<Flow>,
    tx: ChannelTx<Msg>,
    id: ChannelId,
    // Last: wakes the loop once `flow` is released.
    poke: Poke,
}

impl FlowStream {
    pub(crate) fn new(flow: Arc<Flow>, w: ChannelWriteHalf<Msg>, poke: Poke) -> Self {
        let tx = ChannelTx::new(
            w.sender.clone(),
            w.id,
            w.window_size.value.clone(),
            w.window_size.subscribe(),
            w.max_packet_size,
            None,
        );
        Self {
            flow,
            tx,
            id: w.id,
            poke,
        }
    }

    pub fn id(&self) -> ChannelId {
        self.id
    }
}

impl std::fmt::Debug for FlowStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowStream").field("id", &self.id).finish()
    }
}

impl FlowStream {
    /// Fails once the channel is closed, and wakes the writer then.
    fn check_open(&self, cx: &Context<'_>) -> io::Result<()> {
        let mut st = self.flow.st();
        if st.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        st.writer = Some(cx.waker().clone());
        Ok(())
    }
}

impl AsyncRead for FlowStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut st = self.flow.st();
        if st.is_empty() {
            if !(st.eof || st.closed) {
                st.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            return Poll::Ready(Ok(()));
        }
        let mut n = 0;
        while out.remaining() > 0 {
            if let Some(front) = st.buf.front_mut() {
                let k = front.len().min(out.remaining());
                #[allow(clippy::indexing_slicing)] // k is at most the length
                out.put_slice(&front[..k]);
                front.advance(k);
                if front.is_empty() {
                    st.buf.pop_front();
                }
                n += k;
            } else {
                let k = st.tail.len().min(out.remaining());
                #[allow(clippy::indexing_slicing)] // k is at most the length
                out.put_slice(&st.tail[..k]);
                st.tail.advance(k);
                n += k;
                break;
            }
        }
        st.consumed = st.consumed.saturating_add(n as u32);
        let due = st.due();
        drop(st);
        if due {
            self.poke.0.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FlowStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_open(cx)?;
        Pin::new(&mut self.tx).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tx).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_open(cx)?;
        let r = ready!(Pin::new(&mut self.tx).poll_shutdown(cx));
        if r.is_ok() {
            self.flow.st().shut = true;
        }
        Poll::Ready(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(window: u32) -> FlowGuard {
        let f = FlowGuard(Arc::new(Flow::default()));
        f.set_window(window);
        f
    }

    #[test]
    fn grants_what_was_consumed_in_quarters() {
        let f = flow(16);
        f.discard(3);
        assert_eq!(f.take_due(), 0, "below a quarter");
        f.discard(1);
        assert_eq!(f.take_due(), 4);
        assert_eq!(f.take_due(), 0, "granted once");
    }

    #[test]
    fn a_tiny_window_never_grants_nothing() {
        let f = flow(2);
        assert_eq!(f.take_due(), 0);
        f.discard(1);
        assert_eq!(f.take_due(), 1);
    }

    /// Bytes come out in order whatever the packet sizes, and tiny packets
    /// share entries.
    #[test]
    fn small_packets_are_joined_in_order() {
        let mut st = St::default();
        let mut want = Vec::new();
        for i in 0..40_000u32 {
            let len = if i % 1000 == 0 { 5000 } else { 1 + (i % 3) as usize };
            let data: Vec<u8> = (0..len).map(|j| (i as usize + j) as u8).collect();
            want.extend_from_slice(&data);
            st.append(Bytes::from(data));
        }
        assert!(st.buf.len() < 200, "{} entries", st.buf.len());
        let mut got: Vec<u8> = st.buf.iter().flat_map(|b| b.iter().copied()).collect();
        got.extend_from_slice(&st.tail);
        assert_eq!(got, want);
    }

    #[test]
    fn orphaned_once_only_the_session_holds_it() {
        let f = flow(16);
        let reader = f.0.clone();
        assert!(!f.orphaned());
        drop(reader);
        assert!(f.orphaned());
    }
}
