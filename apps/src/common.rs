// Copyright (C) 2020, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! Quiche application utilities.
//!
//! This module provides some utility functions that are common to quiche
//! applications.

use std::io::prelude::*;

use std::collections::HashMap;
use std::collections::HashSet;

#[cfg(feature = "sfv")]
use std::convert::TryFrom;

use std::fmt::Write as _;

use std::rc::Rc;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use std::cell::RefCell;

use std::fs::File;

use std::os::unix::fs::FileExt;

use std::path;

use std::any::Any;


use libc::NF_IP6_LOCAL_OUT;
use libc::option;
use ring::rand::SecureRandom;

use quiche::ConnectionId;

use quiche::h3::NameValue;
use quiche::h3::Priority;

pub fn stdout_sink(out: String) {
    print!("{out}");
}

const H3_MESSAGE_ERROR: u64 = 0x10E;

/// ALPN helpers.
///
/// This module contains constants and functions for working with ALPN.
pub mod alpns {
    pub const HTTP_09: [&[u8]; 2] = [b"hq-interop", b"http/0.9"];
    pub const HTTP_3: [&[u8]; 1] = [b"h3"];
}

pub struct PartialRequest {
    pub req: Vec<u8>,
}

/// Size of one disk read, mirroring nginx's `output_buffers 2 32k`: its copy
/// filter never pulls more than one buffer's worth out of the file at a time,
/// however large the object is.
pub const READ_CHUNK: usize = 32 * 1024;

thread_local! {
    /// The recycled staging buffer, standing in for nginx's `ctx->free` list.
    /// nginx keeps up to `bufs.num` of these alive per request because its
    /// writes drain asynchronously; here `stream_send` copies synchronously,
    /// so one buffer for the whole event loop is equivalent.
    static READ_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0; READ_CHUNK]);
}

/// The bytes of a response, and how far through them we are.
pub enum ResponseBody {
    /// Held in memory: generated content, 404 text, redirects. Small, and
    /// with no file behind them to stream from.
    Buf { data: Vec<u8>, written: usize },

    /// Streamed from disk READ_CHUNK at a time. The file stays open for the
    /// life of the response and only `sent` bytes have left; nothing beyond
    /// one chunk is ever resident.
    File { file: File, len: u64, sent: u64 },
}

/// Selects the legacy whole-file read path, for measuring it against the
/// chunked one. Set once at startup from `--whole-file-body`; a global rather
/// than a parameter so the read mode doesn't have to be threaded through the
/// whole `HttpConn` trait.
static WHOLE_FILE_BODY: AtomicBool = AtomicBool::new(false);

pub fn set_whole_file_body(on: bool) {
    WHOLE_FILE_BODY.store(on, Ordering::Relaxed);
}

impl ResponseBody {
    /// Opens `path` for streaming. The length comes from the metadata, since
    /// the content-length header has to go out before any body is read.
    ///
    /// Under `--whole-file-body` this instead slurps the file into memory up
    /// front, reproducing what the server did before chunked streaming.
    pub fn from_path(path: &path::Path) -> std::io::Result<Self> {
        if WHOLE_FILE_BODY.load(Ordering::Relaxed) {
            return Ok(std::fs::read(path)?.into());
        }

        let file = File::open(path)?;
        let len = file.metadata()?.len();

        Ok(ResponseBody::File { file, len, sent: 0 })
    }

    pub fn len(&self) -> u64 {
        match self {
            ResponseBody::Buf { data, .. } => data.len() as u64,

            ResponseBody::File { len, .. } => *len,
        }
    }
}

impl From<Vec<u8>> for ResponseBody {
    fn from(data: Vec<u8>) -> Self {
        ResponseBody::Buf { data, written: 0 }
    }
}

/// The outcome of one send attempt.
pub enum Sent {
    /// Accepted this many bytes, possibly fewer than offered, possibly zero.
    Bytes(usize),

    /// Stream is blocked; retry on the next writable event.
    Blocked,

    /// Unrecoverable. The response is abandoned.
    Fatal,
}

/// Feeds `body` to the peer READ_CHUNK bytes at a time, the way nginx's copy
/// filter does: read one buffer's worth, hand it over, reuse the buffer.
///
/// `send` wraps either `Connection::stream_send` or `h3::Connection::send_body`
/// and receives `(chunk, fin)`. `fin` is set only on the genuinely final chunk;
/// quiche clears it itself when it accepts less than the whole chunk.
///
/// Returns true once there is nothing left to send, so the caller can drop the
/// response. A fatal error also reports true: the response is over either way.
pub fn pump_body<S>(body: &mut ResponseBody, mut send: S) -> bool
where
    S: FnMut(&[u8], bool) -> Sent,
{
    loop {
        match body {
            ResponseBody::Buf { data, written } => {
                // A body-less response still needs one send() call carrying the
                // fin: headers go out with fin=false, so this is what closes the
                // stream. Falling through to the length check below would return
                // without ever calling send, leaving the response stream open
                // forever -- the peer keeps waiting on a request it will never
                // see finish. Hits every 302/204/304, e.g. the redirect
                // experiment's body-less 302.
                //
                // Sent::Bytes(0) is success here, not the blocked case it means
                // for a non-empty body: zero bytes written, fin delivered.
                if data.is_empty() {
                    return !matches!(send(&[], true), Sent::Blocked);
                }

                if *written >= data.len() {
                    return true;
                }

                match send(&data[*written..], true) {
                    Sent::Bytes(0) | Sent::Blocked => return false,

                    Sent::Bytes(n) => *written += n,

                    Sent::Fatal => return true,
                }
            },

            ResponseBody::File { file, len, sent } => {
                if *sent >= *len {
                    return true;
                }

                // Never read more than one buffer, and never past the end.
                // Short final chunks read short rather than allocating small,
                // which is where this differs harmlessly from nginx.
                let want = READ_CHUNK.min((*len - *sent) as usize);

                let outcome = READ_BUF.with(|buf| {
                    let mut buf = buf.borrow_mut();

                    let n = match file.read_at(&mut buf[..want], *sent) {
                        Ok(0) => return Sent::Fatal, // truncated under us
                        Ok(n) => n,
                        Err(_) => return Sent::Fatal,
                    };

                    send(&buf[..n], *sent + n as u64 >= *len)
                });

                match outcome {
                    Sent::Bytes(0) | Sent::Blocked => return false,

                    Sent::Bytes(n) => *sent += n as u64,

                    Sent::Fatal => return true,
                }
            },
        }
    }
}

pub struct PartialResponse {
    pub headers: Option<Vec<quiche::h3::Header>>,
    pub priority: Option<quiche::h3::Priority>,

    pub body: ResponseBody,
}

pub type ClientId = u64;

pub struct Client {
    pub conn: quiche::Connection,

    pub http_conn: Option<Box<dyn HttpConn>>,

    pub client_id: ClientId,

    pub app_proto_selected: bool,

    pub partial_requests: std::collections::HashMap<u64, PartialRequest>,

    pub partial_responses: std::collections::HashMap<u64, PartialResponse>,

    pub max_datagram_size: usize,

    pub loss_rate: f64,

    pub max_send_burst: usize,

    /// Subserver indices this connection's state has already been shared with.
    ///
    /// The primary shares state only with the subserver a request is actually
    /// redirected to, so a connection issuing several requests may notify
    /// several subservers -- but each of them only once, since a second copy
    /// would make the secondary rebuild a duplicate connection.
    pub state_sent_to: HashSet<usize>,
}

pub type ClientIdMap = HashMap<ConnectionId<'static>, ClientId>;
pub type ClientMap = HashMap<ClientId, Client>;

/// Makes a buffered writer for a resource with a target URL.
///
/// The file will have the same name as the resource's last path segment value.
/// Multiple requests for the same URL are indicated by the value of `cardinal`,
/// any value "N" greater than 1, will cause ".N" to be appended to the
/// filename.
fn make_resource_writer(
    url: &url::Url, target_path: &Option<String>, cardinal: u64,
) -> Option<std::io::BufWriter<std::fs::File>> {
    if let Some(tp) = target_path {
        let resource =
            url.path_segments().map(|c| c.collect::<Vec<_>>()).unwrap();

        let mut path = format!("{}/{}", tp, resource.iter().last().unwrap());

        if cardinal > 1 {
            path = format!("{path}.{cardinal}");
        }

        match std::fs::File::create(&path) {
            Ok(f) => return Some(std::io::BufWriter::new(f)),

            Err(e) => panic!(
                "Error creating file for {}, attempted path was {}: {}",
                url, path, e
            ),
        }
    }

    None
}

fn autoindex(path: path::PathBuf, index: &str) -> path::PathBuf {
    if let Some(path_str) = path.to_str() {
        if path_str.ends_with('/') {
            let path_str = format!("{path_str}{index}");
            return path::PathBuf::from(&path_str);
        }
    }

    path
}

/// Makes a buffered writer for a qlog.
pub fn make_qlog_writer(
    dir: &std::ffi::OsStr, role: &str, id: &str,
) -> std::io::BufWriter<std::fs::File> {
    let mut path = std::path::PathBuf::from(dir);
    let filename = format!("{role}-{id}.sqlog");
    path.push(filename);

    match std::fs::File::create(&path) {
        Ok(f) => std::io::BufWriter::new(f),

        Err(e) => panic!(
            "Error creating qlog file attempted path was {:?}: {}",
            path, e
        ),
    }
}

fn dump_json(reqs: &[Http3Request], output_sink: &mut dyn FnMut(String)) {
    let mut out = String::new();

    writeln!(out, "{{").unwrap();
    writeln!(out, "  \"entries\": [").unwrap();
    let mut reqs = reqs.iter().peekable();

    while let Some(req) = reqs.next() {
        writeln!(out, "  {{").unwrap();
        writeln!(out, "    \"request\":{{").unwrap();
        writeln!(out, "      \"headers\":[").unwrap();

        let mut req_hdrs = req.hdrs.iter().peekable();
        while let Some(h) = req_hdrs.next() {
            writeln!(out, "        {{").unwrap();
            writeln!(
                out,
                "          \"name\": \"{}\",",
                std::str::from_utf8(h.name()).unwrap()
            )
            .unwrap();
            writeln!(
                out,
                "          \"value\": \"{}\"",
                std::str::from_utf8(h.value()).unwrap().replace('"', "\\\"")
            )
            .unwrap();

            if req_hdrs.peek().is_some() {
                writeln!(out, "        }},").unwrap();
            } else {
                writeln!(out, "        }}").unwrap();
            }
        }
        writeln!(out, "      ]}},").unwrap();

        writeln!(out, "    \"response\":{{").unwrap();
        writeln!(out, "      \"headers\":[").unwrap();

        let mut response_hdrs = req.response_hdrs.iter().peekable();
        while let Some(h) = response_hdrs.next() {
            writeln!(out, "        {{").unwrap();
            writeln!(
                out,
                "          \"name\": \"{}\",",
                std::str::from_utf8(h.name()).unwrap()
            )
            .unwrap();
            writeln!(
                out,
                "          \"value\": \"{}\"",
                std::str::from_utf8(h.value()).unwrap().replace('"', "\\\"")
            )
            .unwrap();

            if response_hdrs.peek().is_some() {
                writeln!(out, "        }},").unwrap();
            } else {
                writeln!(out, "        }}").unwrap();
            }
        }
        writeln!(out, "      ],").unwrap();
        writeln!(out, "      \"body\": {:?}", req.response_body).unwrap();
        writeln!(out, "    }}").unwrap();

        if reqs.peek().is_some() {
            writeln!(out, "}},").unwrap();
        } else {
            writeln!(out, "}}").unwrap();
        }
    }
    writeln!(out, "]").unwrap();
    writeln!(out, "}}").unwrap();

    output_sink(out);
}

pub fn hdrs_to_strings(hdrs: &[quiche::h3::Header]) -> Vec<(String, String)> {
    hdrs.iter()
        .map(|h| {
            let name = String::from_utf8_lossy(h.name()).to_string();
            let value = String::from_utf8_lossy(h.value()).to_string();

            (name, value)
        })
        .collect()
}

/// Generate a new pair of Source Connection ID and reset token.
pub fn generate_cid_and_reset_token<T: SecureRandom>(
    rng: &T,
) -> (quiche::ConnectionId<'static>, u128) {
    let mut scid = [0; quiche::MAX_CONN_ID_LEN];
    rng.fill(&mut scid).unwrap();
    let scid = scid.to_vec().into();
    let mut reset_token = [0; 16];
    rng.fill(&mut reset_token).unwrap();
    let reset_token = u128::from_be_bytes(reset_token);
    (scid, reset_token)
}

/// Construct a priority field value from quiche apps custom query string.
pub fn priority_field_value_from_query_string(url: &url::Url) -> Option<String> {
    let mut priority = "".to_string();
    for param in url.query_pairs() {
        if param.0 == "u" {
            write!(priority, "{}={},", param.0, param.1).ok();
        }

        if param.0 == "i" && param.1 == "1" {
            priority.push_str("i,");
        }
    }

    if !priority.is_empty() {
        // remove trailing comma
        priority.pop();

        Some(priority)
    } else {
        None
    }
}

/// Construct a Priority from quiche apps custom query string.
pub fn priority_from_query_string(url: &url::Url) -> Option<Priority> {
    let mut urgency = None;
    let mut incremental = None;
    for param in url.query_pairs() {
        if param.0 == "u" {
            urgency = Some(param.1.parse::<u8>().unwrap());
        }

        if param.0 == "i" && param.1 == "1" {
            incremental = Some(true);
        }
    }

    match (urgency, incremental) {
        (Some(u), Some(i)) => Some(Priority::new(u, i)),

        (Some(u), None) => Some(Priority::new(u, false)),

        (None, Some(i)) => Some(Priority::new(3, i)),

        (None, None) => None,
    }
}

fn send_h3_dgram(
    conn: &mut quiche::Connection, flow_id: u64, dgram_content: &[u8],
) -> quiche::Result<()> {
    info!(
        "sending HTTP/3 DATAGRAM on flow_id={} with data {:?}",
        flow_id, dgram_content
    );

    let len = octets::varint_len(flow_id) + dgram_content.len();
    let mut d = vec![0; len];
    let mut b = octets::OctetsMut::with_slice(&mut d);

    b.put_varint(flow_id)
        .map_err(|_| quiche::Error::BufferTooShort)?;
    b.put_bytes(dgram_content)
        .map_err(|_| quiche::Error::BufferTooShort)?;

    conn.dgram_send(&d)
}

pub trait HttpConn {
    fn as_any(&mut self) -> &mut dyn Any;
    fn send_requests(
        &mut self, conn: &mut quiche::Connection, target_path: &Option<String>, force_resend: bool,
        stream_path_map: &mut HashMap<u64, u64>,
        req_start: &std::time::Instant,
    );

    fn handle_responses(
        &mut self, conn: &mut quiche::Connection, buf: &mut [u8],
        req_start: &std::time::Instant,
        // file: &mut std::fs::File,
        request_redirected: &mut bool,
        sub_request_pushed: &mut bool,
        to_address_from_url: &mut std::net::SocketAddr,
        path_id: &mut u64,
        //to_addresses_from_url: &mut Vec<std::net::SocketAddr>,
        pid_addresses_from_url_map: &mut HashMap<u64, std::net::SocketAddr>,
        stream_path_map: &mut HashMap<u64, u64>,
    );

    fn report_incomplete(&self, start: &std::time::Instant) -> bool;

    fn response_duration(&self) -> Option<f64>;

    fn handle_requests(
        &mut self, conn: &mut quiche::Connection,
        partial_requests: &mut HashMap<u64, PartialRequest>,
        partial_responses: &mut HashMap<u64, PartialResponse>, root: &str,
        index: &str,
        redirect_to: &[String],
        buf: &mut [u8],
    ) -> quiche::h3::Result<()>;

    fn handle_writable(
        &mut self, conn: &mut quiche::Connection,
        partial_responses: &mut HashMap<u64, PartialResponse>, stream_id: u64,
    );

    /// Returns the subserver indices that requests were redirected to since
    /// the last call, and clears them.
    ///
    /// The primary uses this to share connection state only with the
    /// subserver that will actually serve the redirected request, instead of
    /// broadcasting it to every subserver. Only the HTTP/3 server path
    /// redirects, so the default is empty.
    fn take_redirected_subservers(&mut self) -> Vec<usize> {
        Vec::new()
    }


    fn push_request(
        &mut self,
        reqs_cardinal: u64,
        urls: &[url::Url],
        multiend_dest_addr: Option<std::net::SocketAddr>,
        path_id: Option<u64>,
    ) -> Result<(), String>;

    fn debug_http(&mut self);

    fn parse_html(&mut self,
    conn: &mut quiche::Connection, 
    html_str: &String,
    path_id: &mut u64,
    to_address_from_url: &mut std::net::SocketAddr,
    //to_addresses_from_url: &mut Vec<std::net::SocketAddr>,
    pid_addresses_from_url_map: &mut HashMap<u64, std::net::SocketAddr>,
    sub_request_pushed: &mut bool,
    stream_path_map: &mut HashMap<u64, u64>,
) -> Result<(), String>;

}

pub fn writable_response_streams(
    conn: &quiche::Connection,
) -> impl Iterator<Item = u64> {
    conn.writable().filter(|id| id % 4 == 0)
}

/// Represents an HTTP/0.9 formatted request.
pub struct Http09Request {
    url: url::Url,
    cardinal: u64,
    request_line: String,
    stream_id: Option<u64>,
    response_writer: Option<std::io::BufWriter<std::fs::File>>,
}

/// Represents an HTTP/3 formatted request.
struct Http3Request {
    url: url::Url,
    cardinal: u64,
    stream_id: Option<u64>,
    hdrs: Vec<quiche::h3::Header>,
    priority: Option<Priority>,
    response_hdrs: Vec<quiche::h3::Header>,
    response_body: Vec<u8>,
    response_body_max: usize,
    response_writer: Option<std::io::BufWriter<std::fs::File>>,
    multiend_dest_addr: Option<std::net::SocketAddr>,
    path_id: Option<u64>,
}

type Http3ResponseBuilderResult = std::result::Result<
    (Vec<quiche::h3::Header>, ResponseBody, Vec<u8>),
    (u64, String),
>;

pub struct Http09Conn {
    stream_id: u64,
    reqs_sent: usize,
    reqs_complete: usize,
    reqs: Vec<Http09Request>,
    output_sink: Rc<RefCell<dyn FnMut(String)>>,
    pub response_time_s: Option<f64>,
}

impl Default for Http09Conn {
    fn default() -> Self {
        Http09Conn {
            stream_id: Default::default(),
            reqs_sent: Default::default(),
            reqs_complete: Default::default(),
            reqs: Default::default(),
            output_sink: Rc::new(RefCell::new(stdout_sink)),
            response_time_s: None,
        }
    }
}

impl Http09Conn {
    pub fn with_urls(
        urls: &[url::Url], reqs_cardinal: u64,
        output_sink: Rc<RefCell<dyn FnMut(String)>>,
    ) -> Box<dyn HttpConn> {
        let mut reqs = Vec::new();
        for url in urls {
            for i in 1..=reqs_cardinal {
                let request_line = format!("GET {}\r\n", url.path());
                reqs.push(Http09Request {
                    url: url.clone(),
                    cardinal: i,
                    request_line,
                    stream_id: None,
                    response_writer: None,
                });
            }
        }

        let h_conn = Http09Conn {
            stream_id: 0,
            reqs_sent: 0,
            reqs_complete: 0,
            reqs,
            output_sink,
            response_time_s: None,
        };

        Box::new(h_conn)
    }
}

impl HttpConn for Http09Conn {
    fn as_any(&mut self) -> &mut dyn Any {
        self
    }

    fn send_requests(
        &mut self, conn: &mut quiche::Connection, target_path: &Option<String>, force_resend: bool,
        stream_path_map: &mut HashMap<u64, u64>,
        _req_start: &std::time::Instant,
    ) {
        let mut reqs_done = 0;

        for req in self.reqs.iter_mut().skip(self.reqs_sent) {
            match conn.stream_send(
                self.stream_id,
                req.request_line.as_bytes(),
                true,
            ) {
                Ok(v) => v,

                Err(quiche::Error::StreamLimit) => {
                    debug!("not enough stream credits, retry later...");
                    break;
                },

                Err(e) => {
                    error!("failed to send request {:?}", e);
                    break;
                },
            };

            debug!("sending HTTP request {:?}", req.request_line);

            req.stream_id = Some(self.stream_id);
            req.response_writer =
                make_resource_writer(&req.url, target_path, req.cardinal);

            self.stream_id += 4;

            reqs_done += 1;
        }

        self.reqs_sent += reqs_done;
    }

    fn handle_responses(
        &mut self, conn: &mut quiche::Connection, buf: &mut [u8],
        req_start: &std::time::Instant,
        // file: &mut std::fs::File,
        request_redirected: &mut bool,
        sub_request_pushed: &mut bool,
        to_address_from_url: &mut std::net::SocketAddr,
        path_id: &mut u64,
        // to_addresses_from_url: &mut Vec<std::net::SocketAddr>,
        pid_addresses_from_url_map: &mut HashMap<u64, std::net::SocketAddr>,
        stream_path_map: &mut HashMap<u64, u64>,
    )  {
        // Process all readable streams.
        for s in conn.readable() {
            while let Ok((read, fin)) = conn.stream_recv(s, buf) {
                trace!("received {} bytes", read);

                let stream_buf = &buf[..read];

                trace!(
                    "stream {} has {} bytes (fin? {})",
                    s,
                    stream_buf.len(),
                    fin
                );

                let req = self
                    .reqs
                    .iter_mut()
                    .find(|r| r.stream_id == Some(s))
                    .unwrap();

                match &mut req.response_writer {
                    Some(rw) => {
                        rw.write_all(&buf[..read]).ok();
                    },

                    None => {
                        self.output_sink.borrow_mut()(unsafe {
                            String::from_utf8_unchecked(stream_buf.to_vec())
                        });
                    },
                }

                // The server reported that it has no more data to send on
                // a client-initiated
                // bidirectional stream, which means
                // we got the full response. If all responses are received
                // then close the connection.
                if &s % 4 == 0 && fin {
                    self.reqs_complete += 1;
                    let reqs_count = self.reqs.len();

                    debug!(
                        "{}/{} responses received",
                        self.reqs_complete, reqs_count
                    );

                    if self.reqs_complete == reqs_count {
                        self.response_time_s = Some(req_start.elapsed().as_secs_f64());
                        info!(
                            "{}/{} response(s) received in {:?}, closing...",
                            self.reqs_complete,
                            reqs_count,
                            req_start.elapsed()
                        );
                        info!("RESULT-TIME-DEBUG {:?}", req_start.elapsed());
                        match conn.close(true, 0x00, b"kthxbye") {
                            // Already closed.
                            Ok(_) | Err(quiche::Error::Done) => (),

                            Err(e) => panic!("error closing conn: {:?}", e),
                        }

                        break;
                    }
                }
            }
        }
    }

    fn report_incomplete(&self, start: &std::time::Instant) -> bool {
        if self.reqs_complete != self.reqs.len() {
            error!(
                "connection timed out after {:?} and only completed {}/{} requests",
                start.elapsed(),
                self.reqs_complete,
                self.reqs.len()
            );

            return true;
        }

        false
    }

    fn response_duration(&self) -> Option<f64> {
        self.response_time_s
    }

    fn handle_requests(
        &mut self, conn: &mut quiche::Connection,
        partial_requests: &mut HashMap<u64, PartialRequest>,
        partial_responses: &mut HashMap<u64, PartialResponse>, root: &str,
        index: &str, 
        _redirect_to: &[String], 
        buf: &mut [u8],
    ) -> quiche::h3::Result<()> {
        // Process all readable streams.
        for s in conn.readable() {
            while let Ok((read, fin)) = conn.stream_recv(s, buf) {
                trace!("{} received {} bytes", conn.trace_id(), read);

                let stream_buf = &buf[..read];

                trace!(
                    "{} stream {} has {} bytes (fin? {})",
                    conn.trace_id(),
                    s,
                    stream_buf.len(),
                    fin
                );

                let stream_buf =
                    if let Some(partial) = partial_requests.get_mut(&s) {
                        partial.req.extend_from_slice(stream_buf);

                        if !partial.req.ends_with(b"\r\n") {
                            return Ok(());
                        }

                        &partial.req
                    } else {
                        if !stream_buf.ends_with(b"\r\n") {
                            let request = PartialRequest {
                                req: stream_buf.to_vec(),
                            };

                            partial_requests.insert(s, request);
                            return Ok(());
                        }

                        stream_buf
                    };

                if stream_buf.starts_with(b"GET ") {
                    let uri = &stream_buf[4..stream_buf.len() - 2];
                    let uri = String::from_utf8(uri.to_vec()).unwrap();
                    let uri = String::from(uri.lines().next().unwrap());
                    let uri = path::Path::new(&uri);
                    let mut path = path::PathBuf::from(root);

                    partial_requests.remove(&s);

                    for c in uri.components() {
                        if let path::Component::Normal(v) = c {
                            path.push(v)
                        }
                    }

                    path = autoindex(path, index);

                    info!(
                        "{} got GET request for {:?} on stream {}",
                        conn.trace_id(),
                        path,
                        s
                    );

                    let mut body = ResponseBody::from_path(path.as_path())
                        .unwrap_or_else(|_| b"Not Found!\r\n".to_vec().into());

                    info!(
                        "{} sending response of size {} on stream {}",
                        conn.trace_id(),
                        body.len(),
                        s
                    );

                    let done = pump_body(&mut body, |chunk, fin| {
                        match conn.stream_send(s, chunk, fin) {
                            Ok(v) => Sent::Bytes(v),

                            Err(quiche::Error::Done) => Sent::Blocked,

                            Err(e) => {
                                error!(
                                    "{} stream send failed {:?}",
                                    conn.trace_id(),
                                    e
                                );
                                Sent::Fatal
                            },
                        }
                    });

                    if !done {
                        let response = PartialResponse {
                            headers: None,
                            priority: None,
                            body,
                        };

                        partial_responses.insert(s, response);
                    }
                }
            }
        }

        Ok(())
    }

    fn handle_writable(
        &mut self, conn: &mut quiche::Connection,
        partial_responses: &mut HashMap<u64, PartialResponse>, stream_id: u64,
    ) {
        debug!(
            "{} response stream {} is writable with capacity {:?}",
            conn.trace_id(),
            stream_id,
            conn.stream_capacity(stream_id)
        );

        if !partial_responses.contains_key(&stream_id) {
            return;
        }

        let resp = partial_responses.get_mut(&stream_id).unwrap();

        let done = pump_body(&mut resp.body, |chunk, fin| {
            match conn.stream_send(stream_id, chunk, fin) {
                Ok(v) => Sent::Bytes(v),

                Err(quiche::Error::Done) => Sent::Blocked,

                Err(e) => {
                    error!("{} stream send failed {:?}", conn.trace_id(), e);
                    Sent::Fatal
                },
            }
        });

        if done {
            partial_responses.remove(&stream_id);
        }
    }

    fn push_request(
        &mut self,
        reqs_cardinal: u64,
        urls: &[url::Url],
        multiend_dest_addr: Option<std::net::SocketAddr>,
        path_id: Option<u64>,
    ) -> Result<(), String>{
        Ok(())
    }

    fn debug_http(&mut self){
    }

    fn parse_html(&mut self,
    conn: &mut quiche::Connection,
    html_str: &String,
    path_id: &mut u64,
    to_address_from_url: &mut std::net::SocketAddr,
    //to_addresses_from_url: &mut Vec<std::net::SocketAddr>,
    pid_addresses_from_url_map: &mut HashMap<u64, std::net::SocketAddr>,
    sub_request_pushed: &mut bool,
    stream_path_map: &mut HashMap<u64, u64>,
    ) -> Result<(), String> {
        Ok(())
    }
}
pub struct Http3DgramSender {
    dgram_count: u64,
    pub dgram_content: String,
    pub flow_id: u64,
    pub dgrams_sent: u64,
}

impl Http3DgramSender {
    pub fn new(dgram_count: u64, dgram_content: String, flow_id: u64) -> Self {
        Self {
            dgram_count,
            dgram_content,
            flow_id,
            dgrams_sent: 0,
        }
    }
}

fn make_h3_config(
    max_field_section_size: Option<u64>, qpack_max_table_capacity: Option<u64>,
    qpack_blocked_streams: Option<u64>,
) -> quiche::h3::Config {
    let mut config = quiche::h3::Config::new().unwrap();

    if let Some(v) = max_field_section_size {
        config.set_max_field_section_size(v);
    }

    if let Some(v) = qpack_max_table_capacity {
        // quiche doesn't support dynamic QPACK, so clamp to 0 for now.
        config.set_qpack_max_table_capacity(v.clamp(0, 0));
    }

    if let Some(v) = qpack_blocked_streams {
        // quiche doesn't support dynamic QPACK, so clamp to 0 for now.
        config.set_qpack_blocked_streams(v.clamp(0, 0));
    }

    config
}

pub struct Http3Conn {
    h3_conn: quiche::h3::Connection,
    reqs_hdrs_sent: usize,
    reqs_complete: usize,
    largest_processed_request: u64,
    reqs: Vec<Http3Request>,
    body: Option<Vec<u8>>,
    sent_body_bytes: HashMap<u64, usize>,
    dump_json: bool,
    dgram_sender: Option<Http3DgramSender>,
    output_sink: Rc<RefCell<dyn FnMut(String)>>,
    pub response_time_s: Option<f64>,
    /// Subserver indices chosen by build_h3_response for redirects handled in
    /// the current handle_requests pass, drained by
    /// `take_redirected_subservers`.
    redirected_subservers: Vec<usize>,
}

struct TimedRequest {
    req: Http3Request,
    start: Option<std::time::Instant>,
}


static REDIRECT_COUNTER: AtomicUsize = AtomicUsize::new(0);

impl Http3Conn {
    #[allow(clippy::too_many_arguments)]
    pub fn with_urls(
        conn: &mut quiche::Connection, urls: &[url::Url], reqs_cardinal: u64,
        req_headers: &[String], body: &Option<Vec<u8>>, method: &str,
        send_priority_update: bool, max_field_section_size: Option<u64>,
        qpack_max_table_capacity: Option<u64>,
        qpack_blocked_streams: Option<u64>, dump_json: Option<usize>,
        dgram_sender: Option<Http3DgramSender>,
        output_sink: Rc<RefCell<dyn FnMut(String)>>,
    ) -> Box<dyn HttpConn> {
        let mut reqs = Vec::new();
        for url in urls {
            for i in 1..=reqs_cardinal {
                let authority = match url.port() {
                    Some(port) => format!("{}:{}", url.host_str().unwrap(), port),

                    None => url.host_str().unwrap().to_string(),
                };

                let mut hdrs = vec![
                    quiche::h3::Header::new(b":method", method.as_bytes()),
                    quiche::h3::Header::new(b":scheme", url.scheme().as_bytes()),
                    quiche::h3::Header::new(b":authority", authority.as_bytes()),
                    quiche::h3::Header::new(
                        b":path",
                        url[url::Position::BeforePath..].as_bytes(),
                    ),
                    quiche::h3::Header::new(b"user-agent", b"quiche"),
                ];

                let priority = if send_priority_update {
                    priority_from_query_string(url)
                } else {
                    None
                };

                // Add custom headers to the request.
                for header in req_headers {
                    let header_split: Vec<&str> =
                        header.splitn(2, ": ").collect();

                    if header_split.len() != 2 {
                        panic!("malformed header provided - \"{}\"", header);
                    }

                    hdrs.push(quiche::h3::Header::new(
                        header_split[0].as_bytes(),
                        header_split[1].as_bytes(),
                    ));
                }

                if body.is_some() {
                    hdrs.push(quiche::h3::Header::new(
                        b"content-length",
                        body.as_ref().unwrap().len().to_string().as_bytes(),
                    ));
                }


                reqs.push(Http3Request {
                    url: url.clone(),
                    cardinal: i,
                    hdrs,
                    priority,
                    response_hdrs: Vec::new(),
                    response_body: Vec::new(),
                    response_body_max: dump_json.unwrap_or_default(),
                    stream_id: None,
                    response_writer: None,
                    multiend_dest_addr: None,
                    path_id: None,
                });
            }
        }
        

        let h_conn = Http3Conn {
            h3_conn: quiche::h3::Connection::with_transport(
                conn,
                &make_h3_config(
                    max_field_section_size,
                    qpack_max_table_capacity,
                    qpack_blocked_streams,
                ),
            ).expect("Unable to create HTTP/3 connection, check the server's uni stream limit and window size"),
            reqs_hdrs_sent: 0,
            reqs_complete: 0,
            largest_processed_request: 0,
            reqs,
            body: body.as_ref().map(|b| b.to_vec()),
            sent_body_bytes: HashMap::new(),
            dump_json: dump_json.is_some(),
            dgram_sender,
            output_sink,
            response_time_s: None,
            redirected_subservers: Vec::new(),
        };

        Box::new(h_conn)
    }

    pub fn with_conn(
        conn: &mut quiche::Connection, max_field_section_size: Option<u64>,
        qpack_max_table_capacity: Option<u64>,
        qpack_blocked_streams: Option<u64>,
        dgram_sender: Option<Http3DgramSender>,
        output_sink: Rc<RefCell<dyn FnMut(String)>>,
    ) -> std::result::Result<Box<dyn HttpConn>, String> {
        let h3_conn = quiche::h3::Connection::with_transport(
            conn,
            &make_h3_config(
                max_field_section_size,
                qpack_max_table_capacity,
                qpack_blocked_streams,
            ),
        ).map_err(|_| "Unable to create HTTP/3 connection, check the client's uni stream limit and window size")?;

        let h_conn = Http3Conn {
            h3_conn,
            reqs_hdrs_sent: 0,
            reqs_complete: 0,
            largest_processed_request: 0,
            reqs: Vec::new(),
            body: None,
            sent_body_bytes: HashMap::new(),
            dump_json: false,
            dgram_sender,
            output_sink,
            response_time_s: None,
            redirected_subservers: Vec::new(),
        };

        Ok(Box::new(h_conn))
    }


    /// Builds an HTTP/3 response given a request.
    ///
    /// When the response is a multiend redirect, the index into `redirect_to`
    /// of the chosen subserver is written to `chosen_subserver`, so the caller
    /// can share connection state with just that subserver.
    fn build_h3_response(
        root: &str, index: &str,
        redirect_to: &[String],
        request: &[quiche::h3::Header],
        chosen_subserver: &mut Option<usize>,
    ) -> Http3ResponseBuilderResult {
        let mut file_path = path::PathBuf::from(root);
        let mut scheme = None;
        let mut authority = None;
        let mut host = None;
        let mut path = None;
        let mut method = None;
        let mut priority = vec![];

        // Parse some of the request headers.
        for hdr in request {
            match hdr.name() {
                b":scheme" => {
                    if scheme.is_some() {
                        return Err((
                            H3_MESSAGE_ERROR,
                            ":scheme cannot be duplicated".to_string(),
                        ));
                    }

                    scheme = Some(std::str::from_utf8(hdr.value()).unwrap());
                },

                b":authority" => {
                    if authority.is_some() {
                        return Err((
                            H3_MESSAGE_ERROR,
                            ":authority cannot be duplicated".to_string(),
                        ));
                    }

                    authority = Some(std::str::from_utf8(hdr.value()).unwrap());
                },

                b":path" => {
                    if path.is_some() {
                        return Err((
                            H3_MESSAGE_ERROR,
                            ":path cannot be duplicated".to_string(),
                        ));
                    }

                    path = Some(std::str::from_utf8(hdr.value()).unwrap())
                },

                b":method" => {
                    if method.is_some() {
                        return Err((
                            H3_MESSAGE_ERROR,
                            ":method cannot be duplicated".to_string(),
                        ));
                    }

                    method = Some(std::str::from_utf8(hdr.value()).unwrap())
                },

                b":protocol" => {
                    return Err((
                        H3_MESSAGE_ERROR,
                        ":protocol not supported".to_string(),
                    ));
                },

                b"priority" => priority = hdr.value().to_vec(),

                b"host" => host = Some(std::str::from_utf8(hdr.value()).unwrap()),

                _ => (),
            }
        }

        let decided_method = match method {
            Some(method) => {
                match method {
                    "" =>
                        return Err((
                            H3_MESSAGE_ERROR,
                            ":method value cannot be empty".to_string(),
                        )),

                    "CONNECT" => {
                        // not allowed
                        let headers = vec![
                            quiche::h3::Header::new(
                                b":status",
                                "405".to_string().as_bytes(),
                            ),
                            quiche::h3::Header::new(b"server", b"quiche"),
                        ];

                        return Ok((
                            headers,
                            b"".to_vec().into(),
                            Default::default(),
                        ));
                    },

                    _ => method,
                }
            },

            None =>
                return Err((
                    H3_MESSAGE_ERROR,
                    ":method cannot be missing".to_string(),
                )),
        };

        let decided_scheme = match scheme {
            Some(scheme) => {
                if scheme != "http" && scheme != "https" {
                    let headers = vec![
                        quiche::h3::Header::new(
                            b":status",
                            "400".to_string().as_bytes(),
                        ),
                        quiche::h3::Header::new(b"server", b"quiche"),
                    ];

                    return Ok((
                        headers,
                        b"Invalid scheme".to_vec().into(),
                        Default::default(),
                    ));
                }

                scheme
            },

            None =>
                return Err((
                    H3_MESSAGE_ERROR,
                    ":scheme cannot be missing".to_string(),
                )),
        };

        let decided_host = match (authority, host) {
            (None, Some("")) =>
                return Err((
                    H3_MESSAGE_ERROR,
                    "host value cannot be empty".to_string(),
                )),

            (Some(""), None) =>
                return Err((
                    H3_MESSAGE_ERROR,
                    ":authority value cannot be empty".to_string(),
                )),

            (Some(""), Some("")) =>
                return Err((
                    H3_MESSAGE_ERROR,
                    ":authority and host value cannot be empty".to_string(),
                )),

            (None, None) =>
                return Err((
                    H3_MESSAGE_ERROR,
                    ":authority and host missing".to_string(),
                )),

            // Any other combo, prefer :authority
            (..) => authority.unwrap(),
        };

        let decided_path = match path {
            Some("") =>
                return Err((
                    H3_MESSAGE_ERROR,
                    ":path value cannot be empty".to_string(),
                )),

            None =>
                return Err((
                    H3_MESSAGE_ERROR,
                    ":path cannot be missing".to_string(),
                )),

            Some(path) => path,
        };

        let url = format!("{decided_scheme}://{decided_host}{decided_path}");
        let url = url::Url::parse(&url).unwrap();

        let pathbuf = path::PathBuf::from(url.path());
        let pathbuf = autoindex(pathbuf, index);

        // Priority query string takes precedence over the header.
        // So replace the header with one built here.
        let query_priority = priority_field_value_from_query_string(&url);

        if let Some(p) = query_priority {
            priority = p.as_bytes().to_vec();
        }

        let (status, body, location) = match decided_method {
            "GET" => {
                for c in pathbuf.components() {
                    if let path::Component::Normal(v) = c {
                        file_path.push(v)
                    }
                }

                match ResponseBody::from_path(file_path.as_path()) {
                    Ok(body) => (200, body, None),

                    Err(_) if !redirect_to.is_empty() => {
                        let idx = REDIRECT_COUNTER.fetch_add(1, Ordering::Relaxed) %
                            redirect_to.len();
                        let (secondary_host, secondary_port) = redirect_to[idx]
                            .rsplit_once(':')
                            .expect("--redirect-to entries must be ip:port");
                        // Same URL shape parse_html() already understands:
                        // /.well-known/multiend/{secondary_ip}/{secondary_port}/{path_id}/...
                        let path_id = idx + 1;
                        // Tell the caller which subserver to share state with.
                        // path_id is idx + 1, matching the subserver's index
                        // in the primary's --subserver list.
                        *chosen_subserver = Some(idx);
                        let target = format!(
                            "{decided_scheme}://{decided_host}/.well-known/multiend/{secondary_host}/{secondary_port}/{path_id}{decided_path}"
                        );
                        (302, Vec::new().into(), Some(target))
                    },

                    Err(_) => (404, b"Not Found!".to_vec().into(), None),
                }
            },

            _ => (405, Vec::new().into(), None),
        };

        let mut headers = vec![
            quiche::h3::Header::new(b":status", status.to_string().as_bytes()),
            quiche::h3::Header::new(b"server", b"quiche"),
            quiche::h3::Header::new(
                b"content-length",
                body.len().to_string().as_bytes(),
            ),
        ];

        if let Some(location) = &location {
            headers.push(quiche::h3::Header::new(
                b"location",
                location.as_bytes(),
            ));
        }

        Ok((headers, body, priority))
    }
}

impl HttpConn for Http3Conn {
        fn as_any(&mut self) -> &mut dyn Any {
        self
    }

    ///Pushes a request to Http3con
    // fn push_request(
    //     h3_conn: &mut Http3Conn,
    //     request: Http3Request
    // ) -> Result<(), String>{

    //     h3_conn.reqs.push(request);

    //     Ok(())
    // }

    fn send_requests(
        &mut self, conn: &mut quiche::Connection, target_path: &Option<String>, force_resend: bool,
        stream_path_map: &mut HashMap<u64, u64>,
        req_start: &std::time::Instant,
    ) {

        if force_resend {
            self.reqs_hdrs_sent = 0;
            self.sent_body_bytes.clear();
            self.reqs_complete = 0;
            for r in self.reqs.iter_mut() {
                r.stream_id = None;
            }
        }


        let mut reqs_done = 0;

        // First send headers.
        for req in self.reqs.iter_mut().skip(self.reqs_hdrs_sent) {

            let s = match self.h3_conn.send_request(
                conn,
                &req.hdrs,
                self.body.is_none(),
                
            ) {
                Ok(v) => v,

                Err(quiche::h3::Error::TransportError(
                    quiche::Error::StreamLimit,
                )) => {
                    debug!("not enough stream credits, retry later...");
                    break;
                },

                Err(quiche::h3::Error::StreamBlocked) => {
                    debug!("stream is blocked, retry later...");
                    break;
                },

                Err(e) => {
                    error!("failed to send request {:?}", e);
                    break;
                },
            };

            info!("Sent HTTP request {:?} on stream id {}", &req.hdrs, s);
            info!(
                "RESULT-PHASE elapsed_ms={:.3} event=request_sent stream_id={} url={}",
                req_start.elapsed().as_secs_f64() * 1000.0,
                s,
                req.url
            );

            if let Some(priority) = &req.priority {
                // If sending the priority fails, don't try again.
                self.h3_conn
                    .send_priority_update_for_request(conn, s, priority)
                    .ok();
            }
            reqs_done += 1;

        
            req.stream_id = Some(s);
            req.response_writer =
                make_resource_writer(&req.url, target_path, req.cardinal);
            self.sent_body_bytes.insert(s, 0);

            
            if req.path_id.is_some(){
                stream_path_map.insert(s,req.path_id.unwrap());
            }
            debug!("Url requested: {:?}", req.url);
            
            //try to send the pkt here immediately
            // if req.multiend_dest_addr.is_some(){
            //     let mut out=[0; 65535];
            //     let local_addr = socket.local_addr().unwrap();
            //     let peer_addr = req.multiend_dest_addr.unwrap();
            //     loop {
            //         let (write, send_info) = match conn.send_on_path(
            //             &mut out,
            //             Some(local_addr),
            //             Some(peer_addr),
            //             None,
            //         ) {
            //             Ok(v) => v,

            //             Err(quiche::Error::Done) => {
            //                 trace!("{} -> {}: done writing", local_addr, peer_addr);
            //                 break;
            //             },

            //             Err(e) => {
            //                 error!(
            //                     "{} -> {}: send failed: {:?}",
            //                     local_addr, peer_addr, e
            //                 );

            //                 conn.close(false, 0x1, b"fail").ok();
            //                 break;
            //             },
            //         };

            //         println!("sending request to address: {:?} ******************", send_info.to);

            //         if let Err(e) = socket.send_to(&out[..write], send_info.to) {
            //             if e.kind() == std::io::ErrorKind::WouldBlock {
            //                 trace!(
            //                     "{} -> {}: send() would block",
            //                     local_addr,
            //                     send_info.to
            //                 );
            //                 break;
            //             }

            //             eprint!("{} -> {}: send() failed: {:?}", local_addr, send_info.to, e);
            //         }

            //         trace!("{} -> {}: written {}", local_addr, send_info.to, write);
            //     }

            // }
        }
        self.reqs_hdrs_sent += reqs_done;

        // Then send any remaining body.
        if let Some(body) = &self.body {
            for (stream_id, sent_bytes) in self.sent_body_bytes.iter_mut() {
                if *sent_bytes == body.len() {
                    continue;
                }

                // Always try to send all remaining bytes, so always set fin to
                // true.
                let sent = match self.h3_conn.send_body(
                    conn,
                    *stream_id,
                    &body[*sent_bytes..],
                    true,
                ) {
                    Ok(v) => v,

                    Err(quiche::h3::Error::Done) => 0,

                    Err(e) => {
                        error!("failed to send request body {:?}", e);
                        continue;
                    },
                };

                *sent_bytes += sent;
            }
        }

        // And finally any DATAGRAMS.
        if let Some(ds) = self.dgram_sender.as_mut() {
            let mut dgrams_done = 0;

            for _ in ds.dgrams_sent..ds.dgram_count {
                match send_h3_dgram(conn, ds.flow_id, ds.dgram_content.as_bytes())
                {
                    Ok(v) => v,

                    Err(e) => {
                        error!("failed to send dgram {:?}", e);
                        break;
                    },
                }

                dgrams_done += 1;
            }

            ds.dgrams_sent += dgrams_done;
        }
    }

    fn handle_responses(
        &mut self, conn: &mut quiche::Connection, buf: &mut [u8],
        req_start: &std::time::Instant,
        // file: &mut std::fs::File,
        request_redirected: &mut bool,
        sub_request_pushed: &mut bool,
        to_address_from_url: &mut std::net::SocketAddr,
        path_id: &mut u64,
        //to_addresses_from_url: &mut Vec<std::net::SocketAddr>,
        pid_addresses_from_url_map: &mut HashMap<u64, std::net::SocketAddr>,
        stream_path_map: &mut HashMap<u64, u64> ,

    )  {

        loop {
            match self.h3_conn.poll(conn) {
                Ok((stream_id, quiche::h3::Event::Headers { list, .. })) => {
                    debug!(
                        "got response headers {:?} on stream id {}",
                        hdrs_to_strings(&list),
                        stream_id
                    );

                    let req = self
                        .reqs
                        .iter_mut()
                        .find(|r| r.stream_id == Some(stream_id))
                        .unwrap();

                    req.response_hdrs = list;

                    let mut status = None;
                    let mut location = None;
                    for (name, value) in hdrs_to_strings(&req.response_hdrs) {
                        if name == ":status" {
                            status = Some(value.clone());
                        } else if name.eq_ignore_ascii_case("location"){
                            location =Some(value.clone());
                        }
                    }

                    if let Some(s) = status{
                        if s.starts_with('3'){
                            *request_redirected = true;
                            debug!("request url redirected ?{:?}", request_redirected);
                            if let Some(loc)=location{
                                if let Ok(new_url)=req.url.join(&loc){
                                    debug!("redirect target {:?}", new_url);
                                    // let mut redirect_target = Some(new_url);
                                    // Same .well-known/multiend/{ip}/{port}/{path_id}/...
                                    // URL shape parse_html() already understands: push the
                                    // real fetch as a sub-request on this same connection,
                                    // routed over the secondary's path, instead of opening a
                                    // new connection.
                                    let src = new_url.as_str();
                                    if src.contains("multiend") {
                                        let src_vec: Vec<&str> = src.split("://").collect();
                                        let src_path_vec: Vec<&str> = src_vec[1].split('/').collect();

                                        match &src_path_vec[..] {
                                            [_, ".well-known", "multiend", ..] => {
                                                let secondary_ip = src_path_vec[3];
                                                let secondary_port = src_path_vec[4];
                                                let secondary_addr = format!("{}:{}", secondary_ip, secondary_port);
                                                *path_id = src_path_vec[5].parse().unwrap();

                                                let new_base_url = format!("{}://{}", src_vec[0], secondary_addr);
                                                let new_base_url = url::Url::parse(&new_base_url).expect("cannot parse new base url");
                                                if let Ok(url) = new_base_url.join(src_path_vec[6..].join("/").as_str()) {
                                                    let ip_from_url = url.host().unwrap();
                                                    let port_from_url = url.port().unwrap();

                                                    *to_address_from_url = match ip_from_url {
                                                        url::Host::Ipv4(ipv4) => std::net::SocketAddr::new(ipv4.into(), port_from_url),
                                                        url::Host::Ipv6(ipv6) => std::net::SocketAddr::new(ipv6.into(), port_from_url),
                                                        _ => std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)), 0),
                                                    };
                                                    pid_addresses_from_url_map.insert(*path_id, *to_address_from_url);

                                                    self.push_request(1, &vec![url], Some(*to_address_from_url), Some(*path_id)).expect("cannot push redirected sub-request");
                                                    *sub_request_pushed = true;

                                                    // The redirect has been converted into a
                                                    // normal pushed sub-request on this same
                                                    // connection: let the usual
                                                    // reqs_complete == reqs_count close logic
                                                    // govern this connection's lifecycle again.
                                                    *request_redirected = false;
                                                }
                                            },
                                            _ => debug!("redirect location not a multiend sub-request, leaving connection open: {:?}", loc),
                                        }
                                    }
                                }
                                // self.send_requests(conn, &None, false);
                            }
                        }
                    }

                },

                Ok((stream_id, quiche::h3::Event::Data)) => {
                    // `h3::Event::Data` won't fire again even if buffer still has unread data.
                    // so we must drain `recv_body()` until it returns `Done`; otherwise `Finished` won't fire.

                    while let Ok(read) =
                        self.h3_conn.recv_body(conn, stream_id, buf)
                    {
                        debug!(
                            "got {} bytes of response data on stream {}",
                            read, stream_id
                        );

                        let req = self
                            .reqs
                            .iter_mut()
                            .find(|r| r.stream_id == Some(stream_id))
                            .unwrap();

                        let len = std::cmp::min(
                            read,
                            req.response_body_max - req.response_body.len(),
                        );
                        req.response_body.extend_from_slice(&buf[..len]);

                        if let Some(rw) = &mut req.response_writer {
                             let _ = rw.write_all(&buf[..read]);
                            }

                        

                        let html_str = match String::from_utf8(buf[..read].to_vec()) {
                            Ok(s) => s,
                            Err(_) => {
                                debug!("Failed to parse HTML");
                                continue;
                            }
                        };
                        // println!("HTML BODY: {:?}", html_str);
                        
                        let _ = self.parse_html(
                            conn,
                            &html_str,
                            path_id,
                            to_address_from_url,
                            //to_addresses_from_url,
                            pid_addresses_from_url_map,
                            sub_request_pushed,
                            stream_path_map,
                        );

                    }
                },

                Ok((_stream_id, quiche::h3::Event::Finished)) => {
                    info!("REQUEST FINISHED on stream id {}", _stream_id);
                    self.reqs_complete += 1;
                    let reqs_count = self.reqs.len();

                    let req = self
                        .reqs
                        .iter_mut()
                        .find(|r| r.stream_id == Some(_stream_id))
                        .unwrap();

                    info!(
                        "RESULT-PHASE elapsed_ms={:.3} event=response_complete stream_id={} url={}",
                        req_start.elapsed().as_secs_f64() * 1000.0,
                        _stream_id,
                        req.url
                    );

                    // check if request succeeded
                    let has_200 = req.response_hdrs.iter().any(|h| {
                                                    h.name() == b":status" && h.value() == b"200"
                                                    });
                    debug!(
                        "{}/{} responses received",
                        self.reqs_complete, reqs_count
                    );

                    debug!(
                        "response: {:?}",
                        req.response_hdrs
                    );

                    debug!(
                        "request is succeeded: {:?}",
                        has_200                        
                    );

                    // debug!(
                    //     "RESULT-TIME request {} {:?}",
                    //     self.reqs_complete, req_start.elapsed()
                    // );


                    // println!("REQUESTS COMPLETE: {:?}\n", self.reqs_complete);
                    // println!("REQUESTS COUNT: {:?}\n", reqs_count);
                    // if !*request_redirected && self.reqs_complete == reqs_count {
                    if !*request_redirected && self.reqs_complete == reqs_count {
                        // let has_200 = self.reqs.iter().any(|r| {
                        //                                         r.response_hdrs.iter().any(|h| {
                        //                                         h.name() == b":status" && h.value() == b"200"
                        //                                             })
                        //                                         });
                        let success_count = self.reqs.iter().filter(|r| {
                                                                r.response_hdrs.iter().any(|h| {
                                                                h.name() == b":status" && h.value() == b"200"
                                                                    })
                                                                })
                                                                .count();                        
                        debug!(
                                "{}/{} response(s) received in {:?}, closing...",
                                    self.reqs_complete,
                                    reqs_count,
                                    req_start.elapsed()
                                    );
                        debug!("SUCCEEDED: {}/{}", success_count, reqs_count);
                        self.response_time_s = Some(req_start.elapsed().as_secs_f64());
                        info!("RESULT-TIME-DEBUG {:?}", req_start.elapsed());
                        debug!("RESULT-TIME/REQ_COUNT-DEBUG {:?}", req_start.elapsed()/(reqs_count as u32));

            //file.write_all(format!("{:?} \n", req_start.elapsed()).as_bytes());

                        if self.dump_json {
                            dump_json(
                                &self.reqs,
                                &mut *self.output_sink.borrow_mut(),
                            );
                        }

                        //close if not redirected 
                        // if !*request_redirected {
                            match conn.close(true, 0x100, b"kthxbye") {
                                // Already closed.
                                Ok(_) | Err(quiche::Error::Done) => (),

                                Err(e) => panic!("error closing conn: {:?}", e),
                            }
                        // } else {
                        //     info!("Redirect detected — keeping connection open.");
                        // }

                        break;
                    }
                },

                Ok((_stream_id, quiche::h3::Event::Reset(e))) => {
                    error!("request was reset by peer with {}, closing...", e);

                    match conn.close(true, 0x100, b"kthxbye") {
                        // Already closed.
                        Ok(_) | Err(quiche::Error::Done) => (),

                        Err(e) => panic!("error closing conn: {:?}", e),
                    }

                    break;
                },

                Ok((
                    prioritized_element_id,
                    quiche::h3::Event::PriorityUpdate,
                )) => {
                    info!(
                        "{} PRIORITY_UPDATE triggered for element ID={}",
                        conn.trace_id(),
                        prioritized_element_id
                    );
                },

                Ok((goaway_id, quiche::h3::Event::GoAway)) => {
                    info!(
                        "{} got GOAWAY with ID {} ",
                        conn.trace_id(),
                        goaway_id
                    );
                },

                Err(quiche::h3::Error::Done) => {
                    // println!("DOOOOOOOOOOOOONE");
                    break;
                },

                Err(e) => {
                    error!("HTTP/3 processing failed: {:?}", e);

                    break;
                },
            }
        }

        // Process datagram-related events.
        while let Ok(len) = conn.dgram_recv(buf) {
            let mut b = octets::Octets::with_slice(buf);
            if let Ok(flow_id) = b.get_varint() {
                info!(
                    "Received DATAGRAM flow_id={} len={} data={:?}",
                    flow_id,
                    len,
                    buf[b.off()..len].to_vec()
                );
            }
        }
    }

    fn report_incomplete(&self, start: &std::time::Instant) -> bool {
        if self.reqs_complete != self.reqs.len() {
            error!(
                "connection timed out after {:?} and only completed {}/{} requests",
                start.elapsed(),
                self.reqs_complete,
                self.reqs.len()
            );

            if self.dump_json {
                dump_json(&self.reqs, &mut *self.output_sink.borrow_mut());
            }

            return true;
        }

        false
    }

    fn response_duration(&self) -> Option<f64> {
        self.response_time_s
    }

    fn take_redirected_subservers(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.redirected_subservers)
    }

    fn handle_requests(
        &mut self, conn: &mut quiche::Connection,
        _partial_requests: &mut HashMap<u64, PartialRequest>,
        partial_responses: &mut HashMap<u64, PartialResponse>, root: &str,
        index: &str,
        redirect_to: &[String],
        buf: &mut [u8],
    ) -> quiche::h3::Result<()> {
        // Process HTTP stream-related events.
        //
        // This loops over any and all received HTTP requests and sends just the
        // HTTP response headers.
        loop {
            match self.h3_conn.poll(conn) {
                Ok((stream_id, quiche::h3::Event::Headers { list, .. })) => {
                    info!(
                        "{} got request {:?} on stream id {}",
                        conn.trace_id(),
                        hdrs_to_strings(&list),
                        stream_id
                    );

                    self.largest_processed_request =
                        std::cmp::max(self.largest_processed_request, stream_id);

                    // We decide the response based on headers alone, so
                    // stop reading the request stream so that any body
                    // is ignored and pointless Data events are not
                    // generated.
                    conn.stream_shutdown(stream_id, quiche::Shutdown::Read, 0)
                        .unwrap();

                    let mut chosen_subserver = None;
                    let (mut headers, body, mut priority) =
                        match Http3Conn::build_h3_response(
                            root, index, redirect_to, &list,
                            &mut chosen_subserver,
                        ) {
                            Ok(v) => v,

                            Err((error_code, _)) => {
                                conn.stream_shutdown(
                                    stream_id,
                                    quiche::Shutdown::Write,
                                    error_code,
                                )
                                .unwrap();
                                continue;
                            },
                        };

                    if let Some(idx) = chosen_subserver {
                        self.redirected_subservers.push(idx);
                    }

                    match self.h3_conn.take_last_priority_update(stream_id) {
                        Ok(v) => {
                            priority = v;
                        },

                        Err(quiche::h3::Error::Done) => (),

                        Err(e) => error!(
                            "{} error taking PRIORITY_UPDATE {}",
                            conn.trace_id(),
                            e
                        ),
                    }

                    if !priority.is_empty() {
                        headers.push(quiche::h3::Header::new(
                            b"priority",
                            priority.as_slice(),
                        ));
                    }

                    #[cfg(feature = "sfv")]
                    let priority =
                        quiche::h3::Priority::try_from(priority.as_slice())
                            .unwrap_or_default();

                    #[cfg(not(feature = "sfv"))]
                    let priority = quiche::h3::Priority::default();

                    info!(
                        "{} prioritizing response on stream {} as {:?}",
                        conn.trace_id(),
                        stream_id,
                        priority
                    );

                    match self.h3_conn.send_response_with_priority(
                        conn, stream_id, &headers, &priority, false,
                    ) {
                        Ok(v) => {debug!("*****headers response format {:?}", &headers); v},

                        Err(quiche::h3::Error::StreamBlocked) => {
                            let response = PartialResponse {
                                headers: Some(headers),
                                priority: Some(priority),
                                body,
                            };

                            partial_responses.insert(stream_id, response);
                            continue;
                        },

                        Err(e) => {
                            error!(
                                "{} stream send failed {:?}",
                                conn.trace_id(),
                                e
                            );

                            break;
                        },
                    }

                    let response = PartialResponse {
                        headers: None,
                        priority: None,
                        body,
                    };

                    partial_responses.insert(stream_id, response);
                },

                Ok((stream_id, quiche::h3::Event::Data)) => {
                    info!(
                        "{} got data on stream id {}",
                        conn.trace_id(),
                        stream_id
                    );
                },

                Ok((_stream_id, quiche::h3::Event::Finished)) => (),

                Ok((_stream_id, quiche::h3::Event::Reset { .. })) => (),

                Ok((
                    prioritized_element_id,
                    quiche::h3::Event::PriorityUpdate,
                )) => {
                    info!(
                        "{} PRIORITY_UPDATE triggered for element ID={}",
                        conn.trace_id(),
                        prioritized_element_id
                    );
                },

                Ok((goaway_id, quiche::h3::Event::GoAway)) => {
                    trace!(
                        "{} got GOAWAY with ID {} ",
                        conn.trace_id(),
                        goaway_id
                    );
                    self.h3_conn
                        .send_goaway(conn, self.largest_processed_request)?;
                },

                Err(quiche::h3::Error::Done) => {
                    break;
                },

                Err(e) => {
                    error!("{} HTTP/3 error {:?}", conn.trace_id(), e);

                    return Err(e);
                },
            }
        }

        // Visit all writable response streams to send HTTP content.
        for stream_id in writable_response_streams(conn) {
            self.handle_writable(conn, partial_responses, stream_id);
        }

        // Process datagram-related events.
        while let Ok(len) = conn.dgram_recv(buf) {
            let mut b = octets::Octets::with_slice(buf);
            if let Ok(flow_id) = b.get_varint() {
                info!(
                    "Received DATAGRAM flow_id={} len={} data={:?}",
                    flow_id,
                    len,
                    buf[b.off()..len].to_vec()
                );
            }
        }

        if let Some(ds) = self.dgram_sender.as_mut() {
            let mut dgrams_done = 0;

            for _ in ds.dgrams_sent..ds.dgram_count {
                match send_h3_dgram(conn, ds.flow_id, ds.dgram_content.as_bytes())
                {
                    Ok(v) => v,

                    Err(e) => {
                        error!("failed to send dgram {:?}", e);
                        break;
                    },
                }

                dgrams_done += 1;
            }

            ds.dgrams_sent += dgrams_done;
        }

        Ok(())
    }

    fn handle_writable(
        &mut self, conn: &mut quiche::Connection,
        partial_responses: &mut HashMap<u64, PartialResponse>, stream_id: u64,
    ) {
        debug!(
            "{} response stream {} is writable with capacity {:?}",
            conn.trace_id(),
            stream_id,
            conn.stream_capacity(stream_id)
        );

        if !partial_responses.contains_key(&stream_id) {
            return;
        }

        let resp = partial_responses.get_mut(&stream_id).unwrap();

        if let (Some(headers), Some(priority)) = (&resp.headers, &resp.priority) {
            match self.h3_conn.send_response_with_priority(
                conn, stream_id, headers, priority, false,
            ) {
                Ok(_) => (),

                Err(quiche::h3::Error::StreamBlocked) => {
                    return;
                },

                Err(e) => {
                    error!("{} stream send failed {:?}", conn.trace_id(), e);
                    return;
                },
            }
        }

        resp.headers = None;
        resp.priority = None;

        let h3_conn = &mut self.h3_conn;

        let done = pump_body(&mut resp.body, |chunk, fin| {
            match h3_conn.send_body(conn, stream_id, chunk, fin) {
                Ok(v) => Sent::Bytes(v),

                Err(quiche::h3::Error::Done) => Sent::Blocked,

                Err(e) => {
                    error!("{} stream send failed {:?}", conn.trace_id(), e);
                    Sent::Fatal
                },
            }
        });

        if done {
            partial_responses.remove(&stream_id);
        }
    }

    fn push_request(
        &mut self,
        reqs_cardinal: u64,
        urls: &[url::Url],
        multiend_dest_addr: Option<std::net::SocketAddr>,
        path_id: Option<u64>,
    ) -> Result<(), String> {

        // let mut reqs = Vec::new();

        
        for url in urls {
            for i in 1..=reqs_cardinal {
                let authority = match url.port() {
                    Some(port) => format!("{}:{}", url.host_str().unwrap(), port),

                    None => url.host_str().unwrap().to_string(),
                };

                //for testing
                let mut method ="GET";
                let mut hdrs = vec![
                    quiche::h3::Header::new(b":method", method.as_bytes()),
                    quiche::h3::Header::new(b":scheme", url.scheme().as_bytes()),
                    quiche::h3::Header::new(b":authority", authority.as_bytes()),
                    quiche::h3::Header::new(
                        b":path",
                        url[url::Position::BeforePath..].as_bytes(),
                    ),
                    quiche::h3::Header::new(b"user-agent", b"quiche"),
                ];




                self.reqs.push(Http3Request {
                    url: url.clone(),
                    cardinal: i,
                    hdrs,
                    priority: None,
                    response_hdrs: Vec::new(),
                    response_body: Vec::new(),
                    response_body_max: 0,
                    stream_id: None,
                    response_writer: None,
                    multiend_dest_addr: multiend_dest_addr,
                    path_id: path_id,
                });
            }
        }


        Ok(())
    }

    fn debug_http(&mut self){
    debug!("
    ***********************
    http3 connection infos:
    #REQUESTS : {:?}
    #REQUESTS SENT: {:?}
    #REQUESTS COMPLETED: {:?}
    ***********************", 
    self.reqs.len(),
    self.reqs_hdrs_sent,
    self.reqs_complete);
    }

    fn parse_html(&mut self,
    conn: &mut quiche::Connection, 
    html_str: &String,
    path_id: &mut u64,
    to_address_from_url: &mut std::net::SocketAddr,
    //to_addresses_from_url: &mut Vec<std::net::SocketAddr>,
    pid_addresses_from_url_map: &mut HashMap<u64, std::net::SocketAddr>,
    sub_request_pushed: &mut bool,
    stream_path_map: &mut HashMap<u64, u64>,
) -> Result<(), String> {

    use scraper::{Html, Selector};
    use url::Url;


    let parsed_html = Html::parse_document(&html_str); 
    let img_sel = Selector::parse("img").unwrap();
    
    // Extract img src
    for element in parsed_html.select(&img_sel) {

        if let Some(src) = element.value().attr("src"){
            match src.contains("multiend") {
                true => {
                        // Handle multiend sub-requests
                        debug!("Multiend mode: {:?}", src.contains("multiend"));
                        let src_vec: Vec<&str> = src.split("://").collect();
                        let src_path_vec: Vec<&str> = src_vec[1].split('/').collect();

                        // match &src_path_vec[1..3] {
                        match &src_path_vec[..] {

                            [_, ".well-known", "multiend", ..] => {
                            let secondary_ip = src_path_vec[3];
                            let secondary_port = src_path_vec[4];
                            let secondary_addr = format!("{}:{}", secondary_ip, secondary_port);
                            *path_id = src_path_vec[5].parse().unwrap();

                            let new_base_url = format!("{}://{}", src_vec[0], secondary_addr);
                            let new_base_url = Url::parse(&new_base_url).expect("cannot parse new base url");
                            debug!("1. New base URL: {:?}", new_base_url);
                            if let Ok(url) = new_base_url.join(src_path_vec[6..].join("/").as_str()) {
                                debug!("2. url {:?}", url);
                                let mut ip_from_url = url.host().unwrap();
                                let mut port_from_url = url.port().unwrap();

                                *to_address_from_url = match ip_from_url {
                                url::Host::Ipv4(ipv4) => std::net::SocketAddr::new(ipv4.into(), port_from_url),
                                url::Host::Ipv6(ipv6) => std::net::SocketAddr::new(ipv6.into(), port_from_url),
                                 _ => std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),0),
                                };
                                //to_addresses_from_url.push(*to_address_from_url);
                                pid_addresses_from_url_map.insert(*path_id, *to_address_from_url);

                                let mut new_url = url;
                                self.push_request(1, &vec![new_url], Some(*to_address_from_url), Some(*path_id)).expect("cannot push sub-request");
                                *sub_request_pushed = true;
                                // self.send_requests(conn, &None, false, stream_path_map);

                                // if let Ok(url) = new_base_url.join(src) {
                                    // if let Some(filename) = url.path_segments().and_then(|segments| segments.last()) {
                                    //     // println!("3. URL scheme: {:?}\n URL host: {:?}", url.scheme(), url.host_str().unwrap_or_default());
                                    //     let mut new_url = format!("{}://{}", url.scheme(), url.host_str().unwrap_or_default());
                                    //     println!("New URL port: {:?}", url.port());
                                    //     if let Some(port) = url.port() {
                                    //         new_url.push_str(&format!(":{}", port));
                                    //     }
                                    //     new_url.push('/');
                                    //     new_url.push_str(filename);
                                    //     let mut new_url = new_base_url.join(&new_url).expect("cannot build new url");
                                    //     let mut new_url = url;
                                    //     println!("3. New URL: {:?}", new_url);
                                    //     self.push_request(1, &vec![new_url]);
                                    //     *sub_request_pushed = true;
                                    // }        
                                // }                            
                            }
                            },
                        _ => eprintln!("not a multiend sub-request"),
                        }
                        },
                false => {//todo!("Proxy mode");
                        debug!("not a multi-end sub request");
                        let url = url::Url::parse(src).expect("cannot parse src");
                        self.push_request(1, &vec![url], None, None).expect("cannot push sub request");
                        *sub_request_pushed = true;
                        // self.send_requests(conn, &None, false, stream_path_map);
                    },
            };
        }
    }

    Ok(())
}  
    

}

