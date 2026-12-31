//! rmcp treats read failures as EOF and reports some failed sends only through tracing.
//! Observe the streams below its codec, including protocol replies and the final drain.
//! Implements: AC-14-1
use super::CertMcp;
use rmcp::{
    ServiceExt,
    service::{QuitReason, ServerInitializeError},
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

struct Checked<T> {
    stream: T,
    failure: watch::Sender<Option<&'static str>>,
}

pub(super) const MAX_STDIO_FRAME_BYTES: usize = 8 * 1024 * 1024;
const FRAME_ERROR: &str =
    "MCP stdin frame exceeds 8388608 bytes. Send smaller requests or use --root";

// Limit the unfinished line before rmcp can accumulate it across reads.
struct FramedInput<T> {
    stream: T,
    pending: usize,
}

impl<T: AsyncRead + Unpin> AsyncRead for FramedInput<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending > MAX_STDIO_FRAME_BYTES {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        let start = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        for &byte in buf.filled().iter().skip(start) {
            if byte == b'\n' {
                self.pending = 0;
            } else {
                self.pending += 1;
                if self.pending > MAX_STDIO_FRAME_BYTES {
                    buf.set_filled(start);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        FRAME_ERROR,
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Checked<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if let Poll::Ready(Err(e)) = &result {
            self.failure
                .send_replace(Some(if e.kind() == io::ErrorKind::InvalidData {
                    FRAME_ERROR
                } else {
                    "cannot read MCP stdin; check the host's input stream"
                }));
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> Checked<T> {
    fn write_result<R>(&self, result: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        if matches!(result, Poll::Ready(Err(_))) {
            self.failure.send_replace(Some(
                "cannot write MCP stdout; discard incomplete frames and check the host's reader",
            ));
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Checked<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.write_result(result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        self.write_result(result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.write_result(result)
    }
}

pub(super) async fn serve(server: CertMcp) -> Result<(), &'static str> {
    let (input, output) = rmcp::transport::stdio();
    let (failure, mut observed) = watch::channel(None);
    let transport = (
        Checked {
            stream: FramedInput {
                stream: input,
                pending: 0,
            },
            failure: failure.clone(),
        },
        Checked {
            stream: output,
            failure: failure.clone(),
        },
    );
    let session = async move {
        match server.serve(transport).await {
            Ok(s) => match s.waiting().await {
                Ok(QuitReason::Closed | QuitReason::Cancelled) => Ok(()),
                _ => Err("MCP session failed; check the host connection and outstanding requests"),
            },
            Err(ServerInitializeError::ConnectionClosed(_)) => Ok(()),
            Err(_) => Err(
                "MCP initialization failed; check the host's initialize request and protocol version",
            ),
        }
    };
    // A failed send must also stop a session whose peer keeps stdin open.
    let result = tokio::select! {
        result = session => result,
        _ = observed.changed() => Ok(()),
    };
    failure.borrow().map_or(result, Err)
}

#[cfg(test)]
#[tokio::test]
async fn frame_bound_resets_at_newline_and_stops_before_eof() -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    let request = b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}";
    let mut bytes = vec![b' '; MAX_STDIO_FRAME_BYTES - request.len()];
    bytes.extend_from_slice(request);
    bytes.push(b'\n');
    bytes.extend_from_slice(request);
    bytes.push(b'\n');
    let mut input = FramedInput {
        stream: bytes.as_slice().chain(tokio::io::repeat(b'x')),
        pending: 0,
    };
    let mut valid = vec![0; bytes.len()];
    input.read_exact(&mut valid).await?;
    assert_eq!(valid, bytes);
    let result = tokio::io::copy(
        &mut input.take(MAX_STDIO_FRAME_BYTES as u64 + 2),
        &mut tokio::io::sink(),
    )
    .await;
    assert_eq!(
        result.err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}
