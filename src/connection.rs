use tokio::net::{TcpStream, UnixStream};

pub enum Connection {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl tokio::io::AsyncRead for Connection {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Connection::Tcp(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Connection::Unix(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for Connection {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        match self.get_mut() {
            Connection::Tcp(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Connection::Unix(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        match self.get_mut() {
            Connection::Tcp(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Connection::Unix(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        match self.get_mut() {
            Connection::Tcp(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Connection::Unix(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

