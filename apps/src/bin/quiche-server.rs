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

#[macro_use]
extern crate log;

use std::io;

use std::net;

use std::io::prelude::*;

use std::collections::HashMap;

use std::convert::TryFrom;

use std::path;
use std::println;
use std::rc::Rc;

use std::cell::RefCell;

use quiche::MultiendMsg;
use quiche_apps::client;
use ring::rand::*;

use quiche_apps::args::*;

use quiche_apps::common::*;

use quiche_apps::sendto::*;

use quiche_apps::secure_side_channel::*;

const MAX_BUF_SIZE: usize = 65507;

const MAX_DATAGRAM_SIZE: usize = 1350;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MultiendRole {
    None,
    Primary,
    Secondary,
}

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn main() {
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();

    let mut buf = [0; MAX_BUF_SIZE];
    let mut out = [0; MAX_BUF_SIZE];
    let mut pacing = false;

    env_logger::builder().format_timestamp_nanos().init();

    // Parse CLI parameters.
    let docopt = docopt::Docopt::new(SERVER_USAGE).unwrap();
    let conn_args = CommonArgs::with_docopt(&docopt);
    let args = ServerArgs::with_docopt(&docopt);

    set_whole_file_body(args.whole_file_body);
    info!(
        "response bodies are {}",
        if args.whole_file_body {
            "read whole into memory (legacy path)"
        } else {
            "streamed from disk in 32KB chunks"
        }
    );

    // Setup the event loop.
    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(1024);

    // Create the UDP listening socket, and register it with the event loop.
    let mut socket: mio::net::UdpSocket =
        mio::net::UdpSocket::bind(args.listen.parse().unwrap()).unwrap();

    // Set SO_TXTIME socket option on the listening UDP socket for pacing
    // outgoing packets.
    if !args.disable_pacing {
        match set_txtime_sockopt(&socket) {
            Ok(_) => {
                pacing = true;
                debug!("successfully set SO_TXTIME socket option");
            },
            Err(e) => debug!("setsockopt failed {:?}", e),
        };
    }

    info!("listening on {:}", socket.local_addr().unwrap());

    let udp_token = mio::Token(0);

    poll.registry()
        .register(&mut socket, udp_token, mio::Interest::READABLE)
        .unwrap();

    let max_datagram_size = MAX_DATAGRAM_SIZE;
    let enable_gso = if args.disable_gso {
        false
    } else {
        detect_gso(&socket, max_datagram_size)
    };

    trace!("GSO detected: {}", enable_gso);

    // Create the configuration for the QUIC connections.
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();

    
    config.load_cert_chain_from_pem_file(&args.cert).unwrap();
    config.load_priv_key_from_pem_file(&args.key).unwrap();
    config.set_application_protos(&conn_args.alpns).unwrap();
    config.discover_pmtu(args.enable_pmtud);
    config.set_max_idle_timeout(conn_args.idle_timeout);
    config.set_max_recv_udp_payload_size(max_datagram_size);
    config.set_max_send_udp_payload_size(max_datagram_size);
    config.set_initial_max_data(conn_args.max_data);
    config.set_initial_max_stream_data_bidi_local(conn_args.max_stream_data);
    config.set_initial_max_stream_data_bidi_remote(conn_args.max_stream_data);
    config.set_initial_max_stream_data_uni(conn_args.max_stream_data);
    config.set_initial_max_streams_bidi(conn_args.max_streams_bidi);
    config.set_initial_max_streams_uni(conn_args.max_streams_uni);
    config.set_disable_active_migration(!conn_args.enable_active_migration);
    config.set_active_connection_id_limit(conn_args.max_active_cids);
    config.set_initial_congestion_window_packets(
        usize::try_from(conn_args.initial_cwnd_packets).unwrap(),
    );
    if let Some(initial_max_path_id) = conn_args.initial_max_path_id {
        config.set_initial_max_path_id(initial_max_path_id);
    }
    config.set_stream_path_bound(conn_args.stream_path_bound);
    config.set_multiend_max_data(conn_args.multiend_max_data);

    config.set_max_connection_window(conn_args.max_window);
    config.set_max_stream_window(conn_args.max_stream_window);

    config.enable_pacing(pacing);

    let mut keylog = None;

    if let Some(keylog_path) = std::env::var_os("SSLKEYLOGFILE") {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(keylog_path)
            .unwrap();

        keylog = Some(file);

        config.log_keys();
    }

    if conn_args.early_data {
        config.enable_early_data();
    }

    if conn_args.no_grease {
        config.grease(false);
    }

    config
        .set_cc_algorithm_name(&conn_args.cc_algorithm)
        .unwrap();

    if conn_args.disable_hystart {
        config.enable_hystart(false);
    }

    if conn_args.dgrams_enabled {
        config.enable_dgram(true, 1000, 1000);
    }

    let mut multiend_role = MultiendRole::None;
    // Has token starting from 10.
    let tcp_socket_offset = 10;
    // Option so a dead peer can be marked None instead of removed
    let mut tcp_sockets: Vec<Option<SidePeer>> = Vec::new();
    let tcp_listener_token = mio::Token(1);
    let mut tcp_listener = None;
    let mut side_tls_server = None;

    debug!("{:?}", args.subservers);
    if !args.subservers.is_empty() {
        if args.side_addr.is_some() {
            panic!("Cannot be primary and secondary at the same time");
        }
        info!(
            "Running as a primary server, contacting at {:?}",
            args.subservers
        );
        let side_tls_client = args.side_tls.as_ref().map(client_config);
        for (i, ss) in args.subservers.iter().enumerate() {
            let mut peer = SidePeer::connect(ss, side_tls_client.as_ref())
                .unwrap_or_else(|e| {
                    panic!("cannot open side channel to {}: {}", ss, e)
                });
            {
                use nix::sys::socket::setsockopt;
                use nix::sys::socket::sockopt::SndBuf;
                use std::os::unix::io::AsRawFd;
                // Increase the TCP send buffer (by 348160 bytes) to avoid handling partial writes
                // But we need to handle it properly in the future
                setsockopt(peer.sock.as_raw_fd(), SndBuf, &348160).expect("failed to set SO_SNDBUF");
            }
            // TODO: proper support for TCP establishment here.
            poll.registry()
                .register(
                    &mut peer.sock,
                    mio::Token(i + 10),
                    mio::Interest::READABLE,
                )
                .unwrap();
            tcp_sockets.push(Some(peer));
        }
        multiend_role = MultiendRole::Primary;
    }

    if let Some(ss) = args.side_addr {
        info!(
            "Running as a secondary server, listening on {:?}",
            args.side_addr
        );
        let mut socket = mio::net::TcpListener::bind(ss).unwrap();
        poll.registry()
            .register(&mut socket, tcp_listener_token, mio::Interest::READABLE)
            .unwrap();
        tcp_listener = Some(socket);
        side_tls_server = args.side_tls.as_ref().map(server_config);
        multiend_role = MultiendRole::Secondary;
    }

    let rng = SystemRandom::new();
    let conn_id_seed =
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng).unwrap();

    let mut next_client_id = 0;
    let mut clients_ids = ClientIdMap::new();
    let mut clients = ClientMap::new();

    let mut pkt_count = 0;

    let mut continue_write = false;

    let local_addr = socket.local_addr().unwrap();

    let mut dscids_pkts_map: HashMap<
        quiche::ConnectionId<'static>,
        Vec<(quiche::RecvInfo, Vec<u8>)>,
    > = HashMap::new();

    // TEMPORARY DEBUG INSTRUMENTATION:
    // let mut stuck_since: HashMap<u64, std::time::Instant> = HashMap::new();

    // let mut no_progress_since: HashMap<u64, std::time::Instant> = HashMap::new();
    // let mut no_progress_logged: std::collections::HashSet<u64> =
    //     std::collections::HashSet::new();

    // TEMPORARY DEBUG INSTRUMENTATION: 
    // let mut client_first_seen: HashMap<u64, std::time::Instant> = HashMap::new();
    // let mut last_periodic_log: HashMap<u64, std::time::Instant> = HashMap::new();

    loop {
        // Find the shorter timeout from all the active connections.
        //
        // TODO: use event loop that properly supports timers
        let timeout = match continue_write {
            true => Some(std::time::Duration::from_secs(0)),

            false => clients.values().filter_map(|c| c.conn.timeout()).min(),
        };

        let mut poll_res = poll.poll(&mut events, timeout);
        while let Err(e) = poll_res.as_ref() {
            if e.kind() == std::io::ErrorKind::Interrupted {
                trace!("mio poll() call failed, retrying: {:?}", e);
                poll_res = poll.poll(&mut events, timeout);
            } else {
                panic!("mio poll() call failed fatally: {:?}", e);
            }
        }

        // Read incoming UDP packets from the socket and feed them to quiche,
        // until there are no more packets to read.
        for event in &events {
            if event.token() == tcp_listener_token
                && multiend_role == MultiendRole::Secondary
            {
                'listen: loop {
                    match tcp_listener.as_ref().unwrap().accept() {
                        Ok((socket, address)) => {
                            info!("Got primary connection with {address}");
                            let off = tcp_sockets.len();
                            let mut peer =
                                SidePeer::accept(socket, side_tls_server.as_ref())
                                    .expect("cannot set up side channel");
                            poll.registry()
                                .register(
                                    &mut peer.sock,
                                    mio::Token(tcp_socket_offset + off),
                                    mio::Interest::READABLE,
                                )
                                .unwrap();
                            tcp_sockets.push(Some(peer));
                        },
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock =>
                        // No more connections ready to be accepted
                        {
                            break 'listen
                        },
                        Err(e) => panic!("Unexpected error: {}", e),
                    }
                }
            } else if event.token() != udp_token {
                let index = event.token().0 - 10;
                let side_peer: &mut SidePeer = match tcp_sockets.get_mut(index) {
                    Some(Some(peer)) => peer,
                    // Already marked dead (write failure) nothing to read
                    _ => continue,
                };

                // Complete messages only; a partial one stays buffered in
                // the peer until more data arrives.
                let msgs = match side_peer.read() {
                    Ok(msgs) => msgs,
                    Err(e) => {
                        warn!("side channel {} failed, marking it dead: {}", index, e);
                        tcp_sockets[index] = None;
                        continue;
                    },
                };

                for msg in msgs {
                    debug!("Multiend msg size {}", msg.len());

                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(&msg[0..8]);
                    let path_id = u64::from_be_bytes(arr);
                    // let multiend_msg: MultiendMsg =
                    //     bincode::deserialize_from(&msg[8..])
                    //         .expect("cannot deserialize MultiendMsg");
                    let multiend_msg = MultiendMsg::from_bytes(&msg[8..]).expect("cannot deserialize MultiendMsg");
                    match multiend_msg {
                        MultiendMsg::New(cs) => {
                            if multiend_role != MultiendRole::Secondary {
                                panic!(
                                    "receiving new message not as a secondary"
                                );
                            }
                            let conn = quiche::from_common(&*cs)
                                .expect("cannot deserialize from common");

                            let client_id = next_client_id;
                            let scids = conn.get_scids(path_id);

                            // Compute before conn is moved into client.
                            let received_dcid = conn
                                .source_id_on_path(path_id)
                                .unwrap()
                                .into_owned();

                            let mut client = Client {
                                conn,
                                http_conn: None, // TODO: might be wrong.
                                client_id,
                                partial_requests: HashMap::new(),
                                partial_responses: HashMap::new(),
                                app_proto_selected: false,
                                max_datagram_size,
                                loss_rate: 0.0,
                                max_send_burst: MAX_BUF_SIZE,
                                state_sent_to: std::collections::HashSet::new(),
                            };

                            // Only bother with qlog if the user specified it.
                            #[cfg(feature = "qlog")]
                            {
                                if let Some(dir) = std::env::var_os("QLOGDIR") {
                                    let id = format!("{:?}", &received_dcid);
                                    let writer =
                                        make_qlog_writer(&dir, "secondary", &id);

                                    client.conn.set_qlog(
                                        std::boxed::Box::new(writer),
                                        "quiche-server secondary qlog".to_string(),
                                        format!("{} id={}", "quiche-server secondary qlog", id),
                                    );
                                }
                            }

                            debug!("********* Got state for DCID: {:?} for path {:?} *********", received_dcid, path_id);
                            debug!("Connection ids {:?}", client.conn.active_scids());
                            debug!("trace conn id {:?}", client.conn.trace_id());
                            debug!("source conn id {:?}", client.conn.source_id());
                            debug!("received path id {:?}", path_id);
                            debug!("scids on path id {:?}", client.conn.get_scids(path_id));
                            debug!("clients ids before insertion of the new client: {:?} ", clients_ids);                           
                            
                            // Handle pending connections: replay the packets that
                            // arrived before this state did.
                            //
                            // Drain under *every* SCID this connection answers
                            // to on the path, not just source_id_on_path(). That
                            // returns oldest_scid_on_path(), while a client
                            // probing a new path must pick a fresh, unused CID
                            // from the pool -- generally not the oldest one.
                            // Keying the drain on one CID while clients_ids is
                            // populated from all of them orphaned the parked
                            // PATH_CHALLENGE, so the path never validated and the
                            // sub-request on it never completed.
                            // let mut pending: Vec<(quiche::RecvInfo, Vec<u8>)> =
                            //     Vec::new();
                            // for cid in scids.iter().chain(std::iter::once(&received_dcid)) {
                            //     if let Some(pkts) = dscids_pkts_map.remove(cid) {
                            //         pending.extend(pkts);
                            //     }
                            // }
                            // warn!(
                            //     "MULTIEND-DRAIN path_id={} drained={} received_dcid={:?} scids={:?}",
                            //     path_id, pending.len(), received_dcid, scids
                            // );
                            // // TEMPORARY DEBUG INSTRUMENTATION: 
                            // warn!(
                            //     "MULTIEND-CLIENT-MAP client_id={} trace_id={}",
                            //     client_id,
                            //     client.conn.trace_id()
                            // );
                            // {
                            if let Some(pkts) = dscids_pkts_map.remove(&received_dcid) {
                                for (recv_info, mut pkt_buf) in pkts {
                                // for (recv_info, mut pkt_buf) in pending {
                                    if let Err(e) = client
                                        .conn
                                        .recv(&mut pkt_buf[..], recv_info)
                                    {
                                        eprintln!(
                                            "Connection recv failed: {:?}",
                                            e
                                        );
                                    }
                                }
                            }
                            
                            debug!("{} The new connection is established: {} when common state is received by the backend", 
                                    client.conn.trace_id(), client.conn.is_established());
                            debug!("{:?} Timeout for the new connection is {:?} ms", client.conn.trace_id(), client.conn.timeout());
                            debug!("{} path count of the new connection: {}", client.conn.trace_id(), client.conn.paths_iter(local_addr).count());
                            for path_stats in client.conn.path_stats() {
                                debug!("Path stats: {:?}", path_stats);
                            }

                            clients.insert(client_id, client);
                            for scid in scids {
                                clients_ids.insert(scid, client_id);
                            }
                            debug!("client ids after insertion: {:?} ", clients_ids);
                            next_client_id += 1;

                            debug!("New client connection was added");
                            // Force an immediate send pass so any pending
                            // PATH_CHALLENGE frames are flushed without waiting
                            // for the next poll() wakeup.
                            // continue_write = true;
                        },
                    }

                }

            } else {
                'read_udp: loop {
                    let (len, from) = match socket.recv_from(&mut buf) {
                        Ok(v) => v,

                        Err(e) => {
                            // There are no more UDP packets to read, so end the
                            // read loop.
                            if e.kind() == std::io::ErrorKind::WouldBlock {
                                trace!("recv() udp would block");
                                break 'read_udp;
                            }
                            panic!("recv() failed: {:?}", e);
                        },
                    };

                    trace!("got {len} bytes from {from} to {local_addr}");

                    let pkt_buf: &mut [u8] = &mut buf[..len];

                    if let Some(target_path) = conn_args.dump_packet_path.as_ref()
                    {
                        let path = format!("{target_path}/{pkt_count}.pkt");

                        if let Ok(f) = std::fs::File::create(path) {
                            let mut f = std::io::BufWriter::new(f);
                            f.write_all(pkt_buf).ok();
                        }
                    }

                    pkt_count += 1;

                    // Parse the QUIC packet's header.
                    let hdr = match quiche::Header::from_slice(
                        pkt_buf,
                        quiche::MAX_CONN_ID_LEN,
                    ) {
                        Ok(v) => v,

                        Err(e) => {
                            error!("Parsing packet header failed: {:?}", e);
                            continue 'read_udp;
                        },
                    };

                    trace!("got packet {:?}", hdr);

                    let conn_id = if !cfg!(feature = "fuzzing") {
                        let conn_id = ring::hmac::sign(&conn_id_seed, &hdr.dcid);
                        let conn_id =
                            &conn_id.as_ref()[..quiche::MAX_CONN_ID_LEN];
                        conn_id.to_vec().into()
                    } else {
                        // When fuzzing use an all zero connection ID.
                        [0; quiche::MAX_CONN_ID_LEN].to_vec().into()
                    };

                    // Lookup a connection based on the packet's connection ID. If
                    // there is no connection matching, create
                    // a new one.
                    trace!(" client ids: {:?} ", clients_ids);
                    let client = if !clients_ids.contains_key(&hdr.dcid)
                        && !clients_ids.contains_key(&conn_id)
                    {
                        if hdr.ty != quiche::Type::Initial {
                            error!("Packet is not Initial");

                            // Get DCID from the header
                            let dcid = hdr.dcid.clone();

                            let recv_info: quiche::RecvInfo = quiche::RecvInfo {
                                to: local_addr,
                                from,
                            };

                            // Map DCID to a queue of packets; multiple packets
                            // may arrive before the TCP state is received.
                            warn!("MULTIEND-PARK dcid={:?}", dcid);
                            debug!("Storing packet for DCID {:?} in pending map", dcid);
                            dscids_pkts_map
                                .entry(dcid)
                                .or_default()
                                .push((recv_info, pkt_buf.to_vec()));

                             continue 'read_udp;
                        }

                        if !quiche::version_is_supported(hdr.version) {
                            warn!("Doing version negotiation");

                            let len = quiche::negotiate_version(
                                &hdr.scid, &hdr.dcid, &mut out,
                            )
                            .unwrap();

                            let out = &out[..len];

                            if let Err(e) = socket.send_to(out, from) {
                                if e.kind() == std::io::ErrorKind::WouldBlock {
                                    trace!("send() would block");
                                    break 'read_udp;
                                }

                                panic!("send() failed: {:?}", e);
                            }
                            continue 'read_udp;
                        }

                        let mut scid = [0; quiche::MAX_CONN_ID_LEN];
                        scid.copy_from_slice(&conn_id);

                        let mut odcid = None;

                        if !args.no_retry {
                            // Token is always present in Initial packets.
                            let token = hdr.token.as_ref().unwrap();

                            // Do stateless retry if the client didn't send a
                            // token.
                            if token.is_empty() {
                                warn!("Doing stateless retry");

                                let scid = quiche::ConnectionId::from_ref(&scid);
                                let new_token = mint_token(&hdr, &from);

                                let len = quiche::retry(
                                    &hdr.scid,
                                    &hdr.dcid,
                                    &scid,
                                    &new_token,
                                    hdr.version,
                                    &mut out,
                                )
                                .unwrap();

                                let out = &out[..len];

                                if let Err(e) = socket.send_to(out, from) {
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                    {
                                        trace!("send() would block");
                                        break 'read_udp;
                                    }

                                    panic!("send() failed: {:?}", e);
                                }
                                continue 'read_udp;
                            }

                            odcid = validate_token(&from, token);

                            // The token was not valid, meaning the retry failed,
                            // so drop the packet.
                            if odcid.is_none() {
                                error!("Invalid address validation token");
                                continue 'read_udp;
                            }

                            if scid.len() != hdr.dcid.len() {
                                error!("Invalid destination connection ID");
                                continue 'read_udp;
                            }

                            // Reuse the source connection ID we sent in the Retry
                            // packet, instead of changing it again.
                            scid.copy_from_slice(&hdr.dcid);
                        }

                        let scid = quiche::ConnectionId::from_vec(scid.to_vec());

                        debug!(
                            "New connection: dcid={:?} scid={:?}",
                            hdr.dcid, scid
                        );

                        #[allow(unused_mut)]
                        let mut conn = quiche::accept(
                            &scid,
                            odcid.as_ref(),
                            local_addr,
                            from,
                            &mut config,
                        )
                        .unwrap();

                        if let Some(keylog) = &mut keylog {
                            if let Ok(keylog) = keylog.try_clone() {
                                conn.set_keylog(Box::new(keylog));
                            }
                        }

                        // Only bother with qlog if the user specified it.
                        #[cfg(feature = "qlog")]
                        {
                            if let Some(dir) = std::env::var_os("QLOGDIR") {
                                let id = format!("{:?}", &scid);
                                let writer =
                                    make_qlog_writer(&dir, "server", &id);

                                conn.set_qlog(
                                    std::boxed::Box::new(writer),
                                    "quiche-server qlog".to_string(),
                                    format!("{} id={}", "quiche-server qlog", id),
                                );
                            }
                        }

                        let client_id = next_client_id;

                        let client = Client {
                            conn,
                            http_conn: None,
                            client_id,
                            partial_requests: HashMap::new(),
                            partial_responses: HashMap::new(),
                            app_proto_selected: false,
                            max_datagram_size,
                            loss_rate: 0.0,
                            max_send_burst: MAX_BUF_SIZE,
                            state_sent_to: std::collections::HashSet::new(),
                        };

                        clients.insert(client_id, client);
                        clients_ids.insert(scid.clone(), client_id);

                        next_client_id += 1;

                        clients.get_mut(&client_id).unwrap()
                    } else {
                        let cid = match clients_ids.get(&hdr.dcid) {
                            Some(v) => v,

                            None => clients_ids.get(&conn_id).unwrap(),
                        };
                        // debug!("dcid: {:?}", hdr.dcid);
                        // debug!("cid: {}", cid);
                        // debug!("clients_ids {:?}", clients_ids);
                        // debug!("clients count: {}", clients.len());
                        // debug!("{} connection is established: {}", clients.get(cid).unwrap().conn.trace_id(), clients.get(cid).unwrap().conn.is_established());
                        clients.get_mut(cid).unwrap()
                    };

                    let recv_info: quiche::RecvInfo = quiche::RecvInfo {
                        to: local_addr,
                        from,
                    };

                    // Process potentially coalesced packets.
                    let read = match client.conn.recv(pkt_buf, recv_info) {
                        Ok(v) => v,

                        Err(e) => {
                            error!(
                                "{} recv failed: {:?}",
                                client.conn.trace_id(),
                                e
                            );
                            continue 'read_udp;
                        },
                    };
                    // trace!("{} Useful statistics about connection: {:?}, avialable dest cids {:?}", client.conn.trace_id(), client.conn.stats(), client.conn.available_dcids() );
                    // trace!("{} is connection established {} during processing  ", client.conn.trace_id(), client.conn.is_established());
                    // trace!("{} is connection closed {} during processing  ", client.conn.trace_id(), client.conn.is_closed());
                    trace!("{} processed {} bytes", client.conn.trace_id(), read);

                    // Create a new application protocol session as soon as the
                    // QUIC connection is established.
                    if !client.app_proto_selected
                        && (client.conn.is_in_early_data()
                            || client.conn.is_established())
                    {
                        // At this stage the ALPN negotiation succeeded and
                        // selected a single application
                        // protocol name. We'll use this to construct
                        // the correct type of HttpConn but `application_proto()`
                        // returns a slice, so we have to convert it to a str in
                        // order to compare to our lists
                        // of protocols. We `unwrap()` because
                        // we need the value and if something fails at this stage,
                        // there is not much anyone can do
                        // to recover.
                        let app_proto = client.conn.application_proto();

                        #[allow(clippy::box_default)]
                        if alpns::HTTP_09.contains(&app_proto) {
                            client.http_conn = Some(Box::<Http09Conn>::default());

                            client.app_proto_selected = true;
                        } else if alpns::HTTP_3.contains(&app_proto) {
                            let dgram_sender = if conn_args.dgrams_enabled {
                                Some(Http3DgramSender::new(
                                    conn_args.dgram_count,
                                    conn_args.dgram_data.clone(),
                                    1,
                                ))
                            } else {
                                None
                            };

                            client.http_conn = match Http3Conn::with_conn(
                                &mut client.conn,
                                conn_args.max_field_section_size,
                                conn_args.qpack_max_table_capacity,
                                conn_args.qpack_blocked_streams,
                                dgram_sender,
                                Rc::new(RefCell::new(stdout_sink)),
                            ) {
                                Ok(v) => Some(v),

                                Err(e) => {
                                    trace!("{} {}", client.conn.trace_id(), e);
                                    None
                                },
                            };

                            client.app_proto_selected = true;
                        }

                        // Update max_datagram_size after connection established.
                        client.max_datagram_size =
                            client.conn.max_send_udp_payload_size();

                        // How connection state reaches the subservers depends
                        // on how the client is steered to them.
                        //
                        //
                        // With --redirect-to the primary round-robins each
                        // request to ONE subserver // broadcasting would make
                        // every other subserver rebuild a connection it never serves
                        if multiend_role == MultiendRole::Primary &&
                            args.redirect_to.is_empty()
                        {
                            // let msg = client
                            //     .conn
                            //     .serialize_common_connection()
                            //     .expect("cannot serialize common");

                            for idx in 0..tcp_sockets.len() {
                                if client.state_sent_to.insert(idx) {
                                    // Each secondary gets only its own path
                                    let msg = client
                                        .conn
                                        .serialize_common_connection(secondary_path_id(idx))
                                        .expect("cannot serialize common");


                                    share_conn_state(
                                        &mut tcp_sockets,
                                        idx,
                                        &msg,
                                    );
                                }
                            }
                        }
                    }

                    // Subservers a request was redirected to in this pass;
                    // collected inside the borrow below, acted on after it
                    // ends so `client.conn` can be serialised.
                    let mut redirected_subservers: Vec<usize> = Vec::new();

                    if client.http_conn.is_some() {
                        let conn = &mut client.conn;
                        let http_conn = client.http_conn.as_mut().unwrap();
                        let partial_responses = &mut client.partial_responses;

                        // Visit all writable response streams to send any remaining HTTP
                        // content.
                        for stream_id in writable_response_streams(conn) {
                            http_conn.handle_writable(
                                conn,
                                partial_responses,
                                stream_id,
                            );
                        }

                        if http_conn
                            .handle_requests(
                                conn,
                                &mut client.partial_requests,
                                partial_responses,
                                &args.root,
                                &args.index,
                                &args.redirect_to,
                                &mut buf,
                            )
                            .is_err()
                        {
                            debug!("I'm error :D");
                            continue 'read_udp;
                        }

                        redirected_subservers =
                            http_conn.take_redirected_subservers();
                    }

                    if multiend_role == MultiendRole::Primary {
                        for idx in redirected_subservers {
                            // Each subserver needs the state at most once: a
                            // second copy would make it rebuild a duplicate
                            // connection.
                            if !client.state_sent_to.insert(idx) {
                                continue;
                            }

                            let msg = client
                                .conn
                                .serialize_common_connection(secondary_path_id(idx))
                                .expect("cannot serialize common");

                            share_conn_state(&mut tcp_sockets, idx, &msg);
                        }
                    }

                    // debug!("Client {:?} with trace connection ID {:?}",
                    //     client.client_id,
                    //     client.conn.trace_id());

                    handle_path_events(client);

                    // See whether source Connection IDs have been retired.
                    while let Some(retired_scid) = client.conn.retired_scid_next()
                    {
                        info!("Retiring source CID {:?}", retired_scid);
                        clients_ids.remove(&retired_scid);
                    }

                    for path_id in client.conn.path_ids() {
                        // Provides as many CIDs as possible.
                        while client.conn.scids_left_on_path(path_id) > 0 {
                            let (scid, reset_token) =
                                generate_cid_and_reset_token(&rng);
                            if client
                                .conn
                                .new_scid_on_path(
                                    path_id,
                                    &scid,
                                    reset_token,
                                    false,
                                )
                                .is_err()
                            {
                                break;
                            }

                            clients_ids.insert(scid, client.client_id);
                        }
                    }
                }
            }
        }

        // If the event loop reported no events, it means that the timeout
        // has expired, so handle it without attempting to read packets. We
        // will then proceed with the send loop.
        if events.is_empty() && !continue_write {
            trace!("timed out");
            clients.values_mut().for_each(|c| c.conn.on_timeout());
        }

        // Generate outgoing QUIC packets for all active connections and send
        // them on the UDP socket, until quiche reports that there are no more
        // packets to be sent.
        continue_write = false;
        for client in clients.values_mut() {
            // A freshly-inherited multiend secondary client starts with zero
            // paths (paths are only created once a UDP packet actually arrives on this
            // secondary). Attempting send() on such a client always fails
            // with InvalidState until then, so skip it instead of hitting
            // that error 

            if !client.conn.path_stats().any(|s| s.active) {
                // TEMPORARY DEBUG INSTRUMENTATION (see stuck_since above).
                // stuck_since.entry(client.client_id).or_insert_with(|| {
                //     warn!(
                //         "MULTIEND-STUCK-START client_id={} no active path yet",
                //         client.client_id
                //     );
                //     std::time::Instant::now()
                // });
                continue;
            }
            // if let Some(since) = stuck_since.remove(&client.client_id) {
            //     warn!(
            //         "MULTIEND-STUCK-CLEAR client_id={} was stuck for {:?}",
            //         client.client_id,
            //         since.elapsed()
            //     );
            // }

            // Reduce max_send_burst by 25% if loss is increasing more than 0.1%.
            let loss_rate =
                client.conn.stats().lost as f64 / client.conn.stats().sent as f64;
            if loss_rate > client.loss_rate + 0.001 {
                client.max_send_burst = client.max_send_burst / 4 * 3;
                // Minimum bound of 10xMSS.
                client.max_send_burst =
                    client.max_send_burst.max(client.max_datagram_size * 10);
                client.loss_rate = loss_rate;
            }

            let send_quantum_raw = client.conn.send_quantum();
            let max_send_burst =
                send_quantum_raw.min(client.max_send_burst)
                    / client.max_datagram_size
                    * client.max_datagram_size;
            let mut total_write = 0;
            let mut dst_info: Option<quiche::SendInfo> = None;
            // TEMPORARY DEBUG INSTRUMENTATION: what the *first* send attempt
            // this pass returned, for the MULTIEND-SEND-STALL log below.
            // let mut send_result_kind: &'static str = "loop-not-entered";

            while total_write < max_send_burst {
                let res = match dst_info {
                    Some(info) => client.conn.send_on_path(
                        &mut out[total_write..max_send_burst],
                        Some(info.from),
                        Some(info.to),
                        None,
                    ),
                    None => {
                        client.conn.send(&mut out[total_write..max_send_burst])
                    },
                };

                let (write, send_info) = match res {
                    Ok(v) => {
                        if total_write == 0 {
                            // send_result_kind = "ok";
                        }
                        v
                    },

                    Err(quiche::Error::Done) => {
                        if total_write == 0 {
                            // send_result_kind = "done";
                        }
                        continue_write = dst_info.is_some();
                        trace!("{} done writing", client.conn.trace_id());
                        break;
                    },

                    Err(quiche::Error::InvalidState) => {
                        // No validated path available yet (e.g. secondary server
                        // waiting for client to probe this address). Skip and
                        // retry in the next event loop iteration.
                        if total_write == 0 {
                            // send_result_kind = "invalidstate";
                        }
                        warn!("MULTIEND-INVALIDSTATE no valid path");
                        trace!("{} send: no valid path (InvalidState), skipping",
                            client.conn.trace_id());
                        break;
                    },

                    Err(e) => {
                        if total_write == 0 {
                            // send_result_kind = "error";
                        }
                        error!("{} send failed: {:?}", client.conn.trace_id(), e);

                        client.conn.close(false, 0x1, b"fail").ok();
                        break;
                    },
                };

                total_write += write;

                // Use the first packet time to send, not the last.
                let _ = dst_info.get_or_insert(send_info);

                if write < client.max_datagram_size {
                    continue_write = true;
                    break;
                }
            }

            // // TEMPORARY DEBUG INSTRUMENTATION:
            // {
            //     let now = std::time::Instant::now();
            //     let first_seen = *client_first_seen
            //         .entry(client.client_id)
            //         .or_insert(now);
            //     if now.duration_since(first_seen)
            //         >= std::time::Duration::from_secs(2)
            //     {
            //         let should_log = match last_periodic_log.get(&client.client_id) {
            //             Some(t) => now.duration_since(*t)
            //                 >= std::time::Duration::from_secs(1),
            //             None => true,
            //         };
            //         if should_log {
            //             last_periodic_log.insert(client.client_id, now);
            //             let paths: Vec<_> = client.conn.path_stats().collect();
            //             warn!(
            //                 "MULTIEND-PERIODIC client_id={} age={:?} paths={:?}",
            //                 client.client_id,
            //                 now.duration_since(first_seen),
            //                 paths,
            //             );
            //         }
            //     }
            // }

            // // TEMPORARY DEBUG INSTRUMENTATION 
            // if total_write > 0 {
            //     no_progress_since.remove(&client.client_id);
            //     if no_progress_logged.remove(&client.client_id) {
            //         warn!(
            //             "MULTIEND-SEND-RESUME client_id={}",
            //             client.client_id
            //         );
            //     }
            // } else {
            //     let first_seen = *no_progress_since
            //         .entry(client.client_id)
            //         .or_insert_with(std::time::Instant::now);
            //     let elapsed = first_seen.elapsed();
            //     if elapsed > std::time::Duration::from_millis(300)
            //         && no_progress_logged.insert(client.client_id)
            //     {
            //         let paths: Vec<_> = client.conn.path_stats().collect();
            //         warn!(
            //             "MULTIEND-SEND-STALL client_id={} no bytes written for {:?} last_result={} has_flushable_streams={} dgram_queue_len={} paths={:?}",
            //             client.client_id,
            //             elapsed,
            //             send_result_kind,
            //             client.conn.debug_has_flushable_streams(),
            //             client.conn.dgram_send_queue_len(),
            //             paths,
            //         );
            //     }
            // }

            // info!("Have to write {total_write}");

            if total_write > 0 && client.conn.is_multipath_enabled() {
                if log::log_enabled!(log::Level::Info) {

                    for stats in client.conn.path_stats() {
                        info!(
                            "CWND write={} send_quantum_raw={} client_max_send_burst={} computed_max_send_burst={} {:?}",
                            total_write,
                            send_quantum_raw,
                            client.max_send_burst,
                            max_send_burst,
                            stats
                        );
                    }
                }
            }

            if total_write == 0 || dst_info.is_none() {
                continue;
            }

            if let Err(e) = send_to(
                &socket,
                &out[..total_write],
                &dst_info.unwrap(),
                client.max_datagram_size,
                pacing,
                enable_gso,
            ) {
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    trace!("send() would block");
                    break;
                }

                panic!("send_to() failed: {:?}", e);
            }

            trace!(
                "{} written {total_write} bytes with {dst_info:?}",
                client.conn.trace_id()
            );

            if continue_write {
                trace!(
                    "{} pause writing and consider another path",
                    client.conn.trace_id()
                );
                break;
            }

            if total_write >= max_send_burst {
                trace!("{} pause writing", client.conn.trace_id(),);
                continue_write = true;
                break;
            }
        }

        // Garbage collect closed connections.
        clients.retain(|_, ref mut c| {
            trace!("Collecting garbage");
            // trace!(" {} connection timeout {:?} ms", c.conn.trace_id(), c.conn.timeout());
            if c.conn.is_closed() {
                info!(
                    "{} connection collected {:?} {:?}",
                    c.conn.trace_id(),
                    c.conn.stats(),
                    c.conn.path_stats().collect::<Vec<quiche::PathStats>>()
                );
                info!("{} Local error {:?}, Peer error {:?}",
                    c.conn.trace_id(),
                    c.conn.local_error(),
                    c.conn.peer_error()
                );

                for id in c.conn.source_ids() {
                    let id_owned = id.clone().into_owned();
                    // info!("Client ids before removal: {:?} ", clients_ids);
                    clients_ids.remove(&id_owned);
                    // info!("Client ids after removal: {:?} ", clients_ids);
                }
            }

            !(c.conn.is_closed())
        });

    }
}


/// The path Id served by the secondary at index idx of tcp_sockets

fn secondary_path_id(idx:usize) -> u64 {
    (idx + 1) as u64
}
/// Sends one serialised connection state to the subserver at `idx`.
///
fn share_conn_state(
    tcp_sockets: &mut Vec<Option<SidePeer>>, idx: usize, msg: &[u8],
) {
    let path_id_msg: Vec<u8> =
        [secondary_path_id(idx).to_be_bytes().as_slice(), msg].concat();

    let write_res = match tcp_sockets.get_mut(idx).and_then(|s| s.as_mut()) {
        Some(peer) => peer.send(&path_id_msg),
        None => {
            error!("no live subserver at index {} to share state with", idx);
            return;
        },
    };

    match write_res {
        Ok(()) => {

            println!(
                "shared state with subserver {} ({} bytes)",
                idx,
                path_id_msg.len()
            );
        },
        Err(e) => {
            error!(
                "failed to write to secondary at subserver index {}: {:?} -- marking it dead",
                idx, e
            );
            tcp_sockets[idx] = None;
        },
    }
}

/// Generate a stateless retry token.
///
/// The token includes the static string `"quiche"` followed by the IP address
/// of the client and by the original destination connection ID generated by the
/// client.
///
/// Note that this function is only an example and doesn't do any cryptographic
/// authenticate of the token. *It should not be used in production system*.
fn mint_token(hdr: &quiche::Header, src: &net::SocketAddr) -> Vec<u8> {
    let mut token = Vec::new();

    token.extend_from_slice(b"quiche");

    let addr = match src.ip() {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    };

    token.extend_from_slice(&addr);
    token.extend_from_slice(&hdr.dcid);

    token
}

/// Validates a stateless retry token.
///
/// This checks that the ticket includes the `"quiche"` static string, and that
/// the client IP address matches the address stored in the ticket.
///
/// Note that this function is only an example and doesn't do any cryptographic
/// authenticate of the token. *It should not be used in production system*.
fn validate_token<'a>(
    src: &net::SocketAddr, token: &'a [u8],
) -> Option<quiche::ConnectionId<'a>> {
    if token.len() < 6 {
        return None;
    }

    if &token[..6] != b"quiche" {
        return None;
    }

    let token = &token[6..];

    let addr = match src.ip() {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    };

    if token.len() < addr.len() || &token[..addr.len()] != addr.as_slice() {
        return None;
    }

    Some(quiche::ConnectionId::from_ref(&token[addr.len()..]))
}

fn handle_path_events(client: &mut Client) {
    while let Some((pid, qe)) = client.conn.path_event_next() {
        match qe {
            quiche::PathEvent::New(local_addr, peer_addr) => {
                // warn!("MULTIEND-PATH-NEW pid={}", pid);
                info!(
                    "{} Seen new path ({}, {}) with ID {}",
                    client.conn.trace_id(),
                    local_addr,
                    peer_addr,
                    pid
                );

                // Directly probe the new path.
                client
                    .conn
                    .probe_path(local_addr, peer_addr)
                    .map_err(|e| error!("cannot probe: {}", e))
                    .ok();

                // TEMPORARY EXPERIMENT: mark the path active
                // immediately instead of waiting for PathEvent::Validated, so
                // the response can be scheduled onto it before this address
                // is validated.
                if client.conn.is_multipath_enabled() {
                    client
                        .conn
                        .set_active(local_addr, peer_addr, true)
                        .ok();
                }
            },

            quiche::PathEvent::Validated(local_addr, peer_addr) => {
                // warn!("MULTIEND-PATH-VALIDATED pid={}", pid);
                info!(
                    "{} Path ({}, {}) with ID {} is now validated",
                    client.conn.trace_id(),
                    local_addr,
                    peer_addr,
                    pid
                );
                if client.conn.is_multipath_enabled() {
                    client
                        .conn
                        .set_active(local_addr, peer_addr, true)
                        .map_err(|e| error!("cannot set path active: {}", e))
                        .ok();
                }
            },

            quiche::PathEvent::FailedValidation(local_addr, peer_addr) => {
                info!(
                    "{} Path ({}, {}) with ID {} failed validation",
                    client.conn.trace_id(),
                    local_addr,
                    peer_addr,
                    pid
                );
            },

            quiche::PathEvent::Closed(local_addr, peer_addr, err) => {
                info!(
                    "{} Path ({}, {}) with ID {} is now closed and unusable; err = {}",
                    client.conn.trace_id(),
                    local_addr,
                    peer_addr,
                    pid,
                    err,
                );
            },

            quiche::PathEvent::ReusedSourceConnectionId(cid_seq, old, new) => {
                info!(
                    "{} Peer reused cid seq {} (initially {:?}) on {:?} on path ID {}",
                    client.conn.trace_id(),
                    cid_seq,
                    old,
                    new,
                    pid
                );
            },

            quiche::PathEvent::PeerMigrated(local_addr, peer_addr) => {
                info!(
                    "{} Connection migrated to ({}, {}) on Path ID {}",
                    client.conn.trace_id(),
                    local_addr,
                    peer_addr,
                    pid
                );
            },

            quiche::PathEvent::PeerPathStatus(addr, path_status) => {
                info!(
                    "Peer asks status {:?} for {:?} on path ID {}",
                    path_status, addr, pid
                );
                client
                    .conn
                    .set_path_status(addr.0, addr.1, path_status, false)
                    .map_err(|e| error!("cannot follow status request: {}", e))
                    .ok();
            },
        }
    }
}

/// Set SO_TXTIME socket option.
///
/// This socket option is set to send to kernel the outgoing UDP
/// packet transmission time in the sendmsg syscall.
///
/// Note that this socket option is set only on linux platforms.
#[cfg(target_os = "linux")]
fn set_txtime_sockopt(sock: &mio::net::UdpSocket) -> io::Result<()> {
    use nix::sys::socket::setsockopt;
    use nix::sys::socket::sockopt::TxTime;
    use std::os::unix::io::AsRawFd;

    let config = nix::libc::sock_txtime {
        clockid: libc::CLOCK_MONOTONIC,
        flags: 0,
    };

    setsockopt(sock.as_raw_fd(), TxTime, &config)?;

    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_txtime_sockopt(_: &mio::net::UdpSocket) -> io::Result<()> {
    use std::io::Error;
    use std::io::ErrorKind;

    Err(Error::new(
        ErrorKind::Other,
        "Not supported on this platform",
    ))
}


fn tcp_send_buf_size(sock: &mio::net::TcpStream) -> usize {
    use nix::sys::socket::getsockopt;
    use nix::sys::socket::sockopt::SndBuf;
    use std::os::unix::io::AsRawFd;

    getsockopt(sock.as_raw_fd(), SndBuf).unwrap_or(0)
}

