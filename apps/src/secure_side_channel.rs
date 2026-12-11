//! TCP side channel between the primary and its secondaries
//!
//! Wire format inside the (optional TLS+) TCP stream :
//! `[u32 len][u64 path_id][bincode MultiendMsg]`

use std::io;
use std::io::prelude::*;
use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::ServerName;

const LEN_PREFIX: usize = 4;

// MAX_MESSAGE_SIZE
const MAX_MSG_SIZE: usize = 64 * 1024 * 1024; // 64 MB 

/// Name the secondaries' certificate is issued for
const SERVER_NAME: &str = "multiend-side";

/// PEM files configuring TLS on the side channel.
pub struct SideTlsFiles {
    pub ca: String,
    pub cert: String,
    pub key: String,
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn client_config(f: &SideTlsFiles) -> Arc<rustls::ClientConfig> {
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 not supported by the crypto provider")
        .with_root_certificates(load_roots(&f.ca))
        .with_client_auth_cert(load_certs(&f.cert), load_key(&f.key))
        .expect("invalid side-channel certificate/key");

    Arc::new(cfg)
}

pub fn server_config(f: &SideTlsFiles) -> Arc<rustls::ServerConfig> {
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(load_roots(&f.ca)),
        provider(),
    )
    .build()
    .expect("invalid side-channel CA");

    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 not supported by the crypto provider")
        .with_client_cert_verifier(verifier)
        .with_single_cert(load_certs(&f.cert), load_key(&f.key))
        .expect("invalid side-channel certificate/key");

    cfg.send_tls13_tickets = 0; // Disable TLS session tickets
    Arc::new(cfg)
}

/// One end of the side channel
pub struct SidePeer {
    pub sock: mio::net::TcpStream,
    tls: Option<rustls::Connection>,
    // Plaintext received, not yet returned as a complete message
    rx: Vec<u8>,
}

impl SidePeer {
    /// Primary side. Without TLS this is the usual non-blocking mio connect.
    /// With TLS: blocking connect + handshake, then hand the socket to non
    /// blocking mio
    pub fn connect(
        addr: &SocketAddr, tls: Option<&Arc<rustls::ClientConfig>>,
    ) -> io::Result<Self> {
        let cfg = match tls {
            Some(cfg) => cfg,

            None => {
                let sock = mio::net::TcpStream::connect(*addr)?;
                sock.set_nodelay(true)?;

                return Ok(SidePeer {
                    sock,
                    tls: None,
                    rx: Vec::new(),
                });
            },
        };

        let mut sock = std::net::TcpStream::connect(addr)?;
        sock.set_nodelay(true)?;

        let mut c = rustls::ClientConnection::new(
            cfg.clone(),
            ServerName::try_from(SERVER_NAME).unwrap(),
        )
        .map_err(io::Error::other)?;

        // Msgs might be bigger than rustls default buffer size 64KB
        c.set_buffer_limit(None);

        while c.is_handshaking() {
            c.complete_io(&mut sock)?;
        }

        // complete_io() may return once the handshake is done on our side,
        // before our last flight has been written.
        while c.wants_write() {
            c.write_tls(&mut sock)?;
        }

        sock.set_nonblocking(true)?;

        Ok(SidePeer {
            sock: mio::net::TcpStream::from_std(sock),
            tls: Some(rustls::Connection::Client(c)),
            rx: Vec::new(),
        })
    }

    /// Secondary side. The TLS handshake is driven by read() from the event loop
    pub fn accept(
        sock: mio::net::TcpStream, tls: Option<&Arc<rustls::ServerConfig>>,
    ) -> io::Result<Self> {
        sock.set_nodelay(true)?;

        let tls = match tls {
            Some(cfg) => {
                let mut c = rustls::ServerConnection::new(cfg.clone())
                    .map_err(io::Error::other)?;
                c.set_buffer_limit(None);

                Some(rustls::Connection::Server(c))
            },

            None => None,
        };

        Ok(SidePeer {
            sock,
            tls,
            rx: Vec::new(),
        })
    }

    /// Sends one message (`[path_id][payload]`), prefixing its length.
    pub fn send(&mut self, body: &[u8]) -> io::Result<()> {
        let framed =
            [(body.len() as u32).to_be_bytes().as_slice(), body].concat();

        match self.tls.as_mut() {
            Some(tls) => {
                tls.writer().write_all(&framed)?;
                self.flush()
            },

            None => write_all_retry(&mut self.sock, &framed),
        }
    }

    /// Reads everything the socket has and returns the complete messages
    /// (`[path_id][payload]`) received so far. A partial message stays
    /// buffered until the next call.
    pub fn read(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let mut tmp = [0u8; 16 * 1024];

        // mio is edge-triggered: read until the socket would block.
        loop {
            let res = match self.tls.as_mut() {
                Some(tls) => tls.read_tls(&mut self.sock),
                None => self.sock.read(&mut tmp),
            };

            match res {
                Ok(0) => {
                    // Peer closed the connection cleanly.
                    debug!("TCP connection closed by peer (EOF)");
                    break;
                },

                Ok(n) => match self.tls.as_mut() {
                    Some(tls) => {
                        if let Err(e) = tls.process_new_packets() {
                            // Best effort: tell the peer why.
                            let _ = tls.write_tls(&mut self.sock);
                            return Err(io::Error::other(e));
                        }

                        // rustls stops reading once 16KB of plaintext is
                        // unread, so always move it out.
                        match tls.reader().read_to_end(&mut self.rx) {
                            Ok(_) => (), // close_notify received
                            Err(ref e)
                                if e.kind() == io::ErrorKind::WouldBlock => (),
                            Err(e) => return Err(e),
                        }
                    },

                    None => self.rx.extend_from_slice(&tmp[..n]),
                },

                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,

                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => (),

                Err(e) => return Err(e),
            }
        }

        // Handshake replies (secondary side).
        self.flush()?;

        self.take_frames()
    }

    /// Writes out everything rustls has queued, retrying on WouldBlock like
    /// write_all_retry() does without TLS.
    fn flush(&mut self) -> io::Result<()> {
        let tls = match self.tls.as_mut() {
            Some(tls) => tls,
            None => return Ok(()),
        };

        while tls.wants_write() {
            match tls.write_tls(&mut self.sock) {
                Ok(0) =>
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "peer accepted no bytes",
                    )),

                Ok(_) => (),

                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock ||
                        e.kind() == io::ErrorKind::Interrupted => (),

                Err(e) => return Err(e),
            }
        }

        Ok(())
    }

    /// Takes every complete `[u32 len][body]` frame out of `rx`, leaving a
    /// partial one in place.
    fn take_frames(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let mut frames = Vec::new();
        let mut off = 0;

        while self.rx.len() - off >= LEN_PREFIX {
            let len = u32::from_be_bytes(
                self.rx[off..off + LEN_PREFIX].try_into().unwrap(),
            ) as usize;

            if len > MAX_MSG_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("side-channel message too large: {len} bytes"),
                ));
            }

            if self.rx.len() - off < LEN_PREFIX + len {
                break; // incomplete message, wait for more data
            }

            frames.push(
                self.rx[off + LEN_PREFIX..off + LEN_PREFIX + len].to_vec(),
            );
            off += LEN_PREFIX + len;
        }

        self.rx.drain(..off);

        Ok(frames)
    }
}

// Keeps calling write() until the kernel has taken the whole buffer.
fn write_all_retry(
    sock: &mut mio::net::TcpStream, buf: &[u8],
) -> io::Result<()> {
    let mut off = 0;

    while off < buf.len() {
        match sock.write(&buf[off..]) {
            Ok(0) =>
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "peer accepted no bytes",
                )),

            Ok(n) => off += n,

            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock ||
                    e.kind() == io::ErrorKind::Interrupted => (),

            Err(e) => return Err(e),
        }
    }

    Ok(())
}

fn load_certs(path: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(path)
        .and_then(|it| it.collect())
        .unwrap_or_else(|e| {
            panic!("cannot load side-channel certificates from {}: {}", path, e)
        })
}

fn load_key(path: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_file(path).unwrap_or_else(|e| {
        panic!("cannot load side-channel private key from {}: {}", path, e)
    })
}

fn load_roots(path: &str) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(load_certs(path));
    assert!(added > 0, "no usable CA certificates found in {}", path);
    roots
}
