//! The connection of an IMAP client, in clear or in TLS (#927): implicit TLS
//! on the IMAPS port, STARTTLS on the clear one (RFC 3501 §6.2.1), and the
//! TLS settings read from the environment, the certificate of SMTP.
use std::fs::File;
use std::io::{self, BufReader};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use rustls::ServerConfig;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

pub enum ImapConn {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl ImapConn {
    pub fn is_tls(&self) -> bool {
        matches!(self, ImapConn::Tls(_))
    }

    /// The handshake of STARTTLS, or of the IMAPS port, on a clear connection.
    pub async fn into_tls(self, acceptor: &TlsAcceptor) -> io::Result<ImapConn> {
        match self {
            ImapConn::Plain(stream) => Ok(ImapConn::Tls(Box::new(acceptor.accept(stream).await?))),
            tls => Ok(tls),
        }
    }
}

impl AsyncRead for ImapConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ImapConn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ImapConn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ImapConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ImapConn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ImapConn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ImapConn::Plain(s) => Pin::new(s).poll_flush(cx),
            ImapConn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ImapConn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ImapConn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// TLS of the IMAP server: the acceptor when a certificate is configured, and
/// whether LOGIN needs an encrypted connection (IMAP_REQUIRE_STARTTLS,
/// default true, as SMTP_REQUIRE_STARTTLS).
#[derive(Clone, Default)]
pub struct TlsSettings {
    pub acceptor: Option<Arc<TlsAcceptor>>,
    pub require: bool,
}

impl TlsSettings {
    /// From CERT_PATH and KEY_PATH, the variables of the SMTP server. Without
    /// a certificate there is no TLS; with IMAP_REQUIRE_STARTTLS still true,
    /// LOGIN is then refused rather than sent in clear.
    pub fn from_env() -> Self {
        let require = std::env::var("IMAP_REQUIRE_STARTTLS")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no"))
            .unwrap_or(true);
        let acceptor = match (std::env::var("CERT_PATH"), std::env::var("KEY_PATH")) {
            (Ok(cert), Ok(key)) => match load_acceptor(&cert, &key) {
                Ok(acceptor) => Some(Arc::new(acceptor)),
                Err(e) => {
                    eprintln!("IMAP TLS disabled: the certificate could not be loaded: {}", e);
                    None
                }
            },
            _ => {
                eprintln!("IMAP TLS disabled: CERT_PATH and KEY_PATH are not set");
                None
            }
        };
        TlsSettings { acceptor, require }
    }
}

pub fn load_acceptor(cert_path: &str, key_path: &str) -> io::Result<TlsAcceptor> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(File::open(cert_path)?)).collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(File::open(key_path)?))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key in KEY_PATH"))?;
    // The provider of the crate, not a process default the binary may not
    // have installed (rustls 0.23).
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
