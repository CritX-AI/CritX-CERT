//! rmcp treats read failures as EOF and reports some failed sends only through tracing.
//! Observe the streams below its codec, including protocol replies and the final drain.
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

impl<T: AsyncRead + Unpin> AsyncRead for Checked<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failure
                .send_replace(Some("cannot read MCP stdin; check the host's input stream"));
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
            stream: input,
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
