// Co1yright (C) 2020, Cloudflare, Inc.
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

use crate::args::*;
use crate::common::*;

use std::collections::HashMap;

use std::io::prelude::*;

use std::path;
use std::rc::Rc;

use std::cell::RefCell;

use itertools::Itertools;
use libc::printf;
use mio::net::SocketAddr;
use nix::sys::wait::wait;
use ring::rand::*;

use slab::Slab;

use scraper::{Html, Selector};
use url::Url;

const MAX_DATAGRAM_SIZE: usize = 1350;


#[derive(Debug)]
pub enum ClientError {
    HandshakeFail,
    HttpFail,
    Other(String),
}

pub fn connect(
    args: ClientArgs, conn_args: CommonArgs,
    output_sink: impl FnMut(String) + 'static,
) -> Result<f64, ClientError> {
    let mut buf = [0; 65535];
    let mut out = [0; MAX_DATAGRAM_SIZE];
    // let mut file_out = std::fs::OpenOptions::new()
    //         .create(true)
    //         .append(true)
    //         .open("results")
    //         .unwrap();
    // let mut file_csv = std::fs::File::create("results.csv")
    //         .unwrap();
    // file_csv
    // .write_all(b"Handshake,http3 response\n");

    let output_sink =
        Rc::new(RefCell::new(output_sink)) as Rc<RefCell<dyn FnMut(_)>>;

    // Setup the event loop.
    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(1024);

    // We'll only connect to the first server provided in URL list.
    let connect_url = &args.urls[0];

    // Resolve server address.
    let peer_addr = if let Some(addr) = &args.connect_to {
        addr.parse().expect("--connect-to is expected to be a string containing an IPv4 or IPv6 address with a port. E.g. 192.0.2.0:443")
    } else {
        *connect_url.socket_addrs(|| None).unwrap().first().unwrap()
    };

    let (sockets, src_addr_to_token, local_addr) =
        create_sockets(&mut poll, &peer_addr, &args);
    let mut addrs = Vec::with_capacity(sockets.len());
    addrs.push(local_addr);
    for src in src_addr_to_token.keys() {
        if *src != local_addr {
            addrs.push(*src);
        }
    }

    // Warn the user if there are more usable addresses than the advertised
    // `active_connection_id_limit`.
    if addrs.len() as u64 > conn_args.max_active_cids {
        warn!(
            "{} addresses provided, but configuration restricts to at most {} \
               active CIDs; increase the --max-active-cids parameter to use all \
               the provided addresses",
            addrs.len(),
            conn_args.max_active_cids
        );
    }

    let mut rm_addrs = args.rm_addrs.clone();
    let mut status = args.status.clone();
    let mut retire_dcids = args.retire_dcids.clone();

    // Create the configuration for the QUIC connection.
    let mut config = quiche::Config::new(args.version).unwrap();

    if let Some(ref trust_origin_ca_pem) = args.trust_origin_ca_pem {
        config
            .load_verify_locations_from_file(trust_origin_ca_pem)
            .map_err(|e| {
                ClientError::Other(format!(
                    "error loading origin CA file : {}",
                    e
                ))
            })?;
    } else {
        config.verify_peer(!args.no_verify);
    }


    config.set_application_protos(&conn_args.alpns).unwrap();
    config.set_max_idle_timeout(conn_args.idle_timeout);
    config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
    config.set_initial_max_data(conn_args.max_data);
    config.set_initial_max_stream_data_bidi_local(conn_args.max_stream_data);
    config.set_initial_max_stream_data_bidi_remote(conn_args.max_stream_data);
    config.set_initial_max_stream_data_uni(conn_args.max_stream_data);
    config.set_initial_max_streams_bidi(conn_args.max_streams_bidi);
    config.set_initial_max_streams_uni(conn_args.max_streams_uni);
    config.set_disable_active_migration(!conn_args.enable_active_migration);
    config.set_active_connection_id_limit(conn_args.max_active_cids);
    if let Some(initial_max_path_id) = conn_args.initial_max_path_id {
        config.set_initial_max_path_id(initial_max_path_id);
    }
    config.set_stream_path_bound(conn_args.stream_path_bound);
    config.set_multiend_max_data(conn_args.multiend_max_data);

    config.set_max_connection_window(conn_args.max_window);
    config.set_max_stream_window(conn_args.max_stream_window);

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

    if conn_args.no_grease {
        config.grease(false);
    }

    if conn_args.early_data {
        config.enable_early_data();
    }

    config.set_cc_algorithm_name(&conn_args.cc_algorithm)
        .unwrap();
    
    //config.set_initial_congestion_window_packets(50);

    if conn_args.disable_hystart {
        config.enable_hystart(false);
    }

    if conn_args.dgrams_enabled {
        config.enable_dgram(true, 1000, 1000);
    }

    let mut http_conn: Option<Box<dyn HttpConn>> = None;

    let mut app_proto_selected = false;

    // Generate a random source connection ID for the connection.
    let rng = SystemRandom::new();

    let scid = if !cfg!(feature = "fuzzing") {
        let mut conn_id = [0; quiche::MAX_CONN_ID_LEN];
        rng.fill(&mut conn_id[..]).unwrap();
        conn_id.to_vec()
    } else {
        // When fuzzing use an all zero connection ID.
        [0; quiche::MAX_CONN_ID_LEN].to_vec()
    };

    let scid = quiche::ConnectionId::from_ref(&scid);

    // Create a QUIC connection and initiate handshake.
    let mut conn = quiche::connect(
        connect_url.domain(),
        &scid,
        local_addr,
        peer_addr,
        &mut config,
    )
    .unwrap();

    // Add qlog
    // let qlog_file = std::fs::File::create("connection_log.qlog").unwrap();
    // conn.set_qlog(Box::new(qlog_file), "title".to_string(), "description".to_string());
    


    if let Some(keylog) = &mut keylog {
        if let Ok(keylog) = keylog.try_clone() {
            conn.set_keylog(Box::new(keylog));
        }
    }

    // Only bother with qlog if the user specified it.
    #[cfg(feature = "qlog")]
    {
        if let Some(dir) = std::env::var_os("QLOGDIR") {
            let id = format!("{scid:?}");
            let writer = make_qlog_writer(&dir, "client", &id);

            conn.set_qlog(
                std::boxed::Box::new(writer),
                "quiche-client qlog".to_string(),
                format!("{} id={}", "quiche-client qlog", id),
            );
        }
    }

    if let Some(session_file) = &args.session_file {
        if let Ok(session) = std::fs::read(session_file) {
            conn.set_session(&session).ok();
        }
    }

    info!(
        "connecting to {:} from {:} with scid {:?}",
        peer_addr, local_addr, scid,
    );

    // Start measuring QUIC connection handshake here 
    let conn_start = std::time::Instant::now();
    let (write, send_info) = conn.send(&mut out).expect("initial send failed");
    let token = src_addr_to_token[&send_info.from];

    while let Err(e) = sockets[token].send_to(&out[..write], send_info.to) {
        if e.kind() == std::io::ErrorKind::WouldBlock {
            trace!(
                "{} -> {}: send() would block",
                sockets[token].local_addr().unwrap(),
                send_info.to
            );
            continue;
        }

        return Err(ClientError::Other(format!("send() failed: {e:?}")));
    }

    trace!("written {}", write);

    let app_data_start = std::time::Instant::now();
    let mut total_flow_completion_time_s = 0.0_f64;

    let mut probed_paths = 0;
    let mut pkt_count = 0;

    // TEMPORARY DEBUG INSTRUMENTATION://///
    // let mut alt_path_rx_logged = false;
    // let mut alt_path_rx_pkts: u64 = 0;
    // let mut alt_path_rx_bytes: u64 = 0;
    ////////////////////////////////////////

    let mut scid_sent = false;
    let mut new_path_probed = false;
    let mut migrated = false;
    let mut second_path_validated = false;
    let mut multiend_started = false;

    let mut first_time = true;

    let mut request_redirected: bool = false;
    let mut redirected_req_sent =false;

    let mut request_pushed  =false;
    let mut push_sub_requets = false;

    let mut to_address_from_url: std::net::SocketAddr = peer_addr;
    let mut to_addresses_from_url: Vec<std::net::SocketAddr> = vec![peer_addr];
    let mut pid_addresses_from_url_map: HashMap<u64, std::net::SocketAddr> = HashMap::new();

    let mut multiend_addr = args.multiend_addr;

    let mut path_id: u64 = 0;

    let mut stream_path_map: HashMap<u64, u64> = HashMap::new();


    loop {

        info!(
            "//**// \n Conn diagnostics: available_dcids={} \n multipath_enabled={} \n path_ids={:?} \n path_stats={:?}",
            conn.available_dcids(),
            conn.is_multipath_enabled(),
            conn.path_ids().collect::<Vec<_>>(),
            conn.path_stats().collect::<Vec<quiche::PathStats>>(),
        );

        debug!("# of probed paths: {}", probed_paths);

        // set primary's path
        // let mut scheduled_tuples: Box<dyn Iterator<Item = (std::net::SocketAddr, std::net::SocketAddr)>> = Box::new(std::iter::once((
        //     local_addr,  
        //     peer_addr,
        // )));


        // Poll for events
        if (!conn.is_in_early_data() || app_proto_selected) && !request_pushed  { // only poll when no request is pushed
            poll.poll(&mut events, conn.timeout()).unwrap();
        } else {
            request_pushed = false; // reset request_pushed to 0
        }

        // If the event loop reported no events, it means that the timeout
        // has expired, so handle it without attempting to read packets. We
        // will then proceed with the send loop.

        if events.is_empty() {
            trace!("timed out");
            conn.on_timeout();
        }

        // Read incoming UDP packets from the socket and feed them to quiche,
        // until there are no more packets to read.
        for event in &events {
            let token = event.token().into();
            let socket = &sockets[token];
            let local_addr = socket.local_addr().unwrap();
            'read: loop {
                let (len, from) = match socket.recv_from(&mut buf) {
                    Ok(v) => v,

                    Err(e) => {
                        // There are no more UDP packets to read on this socket.
                        // Process subsequent events.
                        if e.kind() == std::io::ErrorKind::WouldBlock {
                            trace!("{}: recv() would block", local_addr);
                            break 'read;
                        }

                        return Err(ClientError::Other(format!(
                            "{local_addr}: recv() failed: {e:?}"
                        )));
                    },
                };

                trace!("got {len} bytes from {from} to {local_addr}");

                // TEMPORARY DEBUG INSTRUMENTATION: edge-fires only on
                // packets from an address other than the primary (path 0) --
                // i.e. from a probed secondary path -- to determine whether
                // a connection that later stalls ever received *anything*
                // from the secondary, or whether nothing arrived at all.
                // if from != peer_addr {
                //     alt_path_rx_pkts += 1;
                //     alt_path_rx_bytes += len as u64;
                // }
                // if from != peer_addr && !alt_path_rx_logged {
                //     alt_path_rx_logged = true;
                //     warn!(
                //         "MULTIEND-CLIENT-RX-ALT-PATH trace_id={} from={} bytes={} t={:?}",
                //         conn.trace_id(),
                //         from,
                //         len,
                //         app_data_start.elapsed(),
                //     );
                // }

                if let Some(target_path) = conn_args.dump_packet_path.as_ref() {
                    let path = format!("{target_path}/{pkt_count}.pkt");

                    if let Ok(f) = std::fs::File::create(path) {
                        let mut f = std::io::BufWriter::new(f);
                        f.write_all(&buf[..len]).ok();
                    }
                }

                pkt_count += 1;

                let recv_info = quiche::RecvInfo {
                    to: local_addr,
                    from,
                };

                // Process potentially coalesced packets.
                let read = match conn.recv(&mut buf[..len], recv_info) {
                    Ok(v) => v,

                    Err(e) => {
                        error!("{}: recv failed: {:?}", from, e);
                        continue 'read;
                    },
                };

                trace!("{}: processed {} bytes", from, read);
            }
        }

        trace!("done reading");

        if conn.is_closed() {
            // TEMPORARY DEBUG INSTRUMENTATION:
            // warn!(
            //     "MULTIEND-CLIENT-CLOSED trace_id={} established={} elapsed={:?} socket_rx_alt_pkts={} socket_rx_alt_bytes={} paths={:?}",
            //     conn.trace_id(),
            //     conn.is_established(),
            //     app_data_start.elapsed(),
            //     alt_path_rx_pkts,
            //     alt_path_rx_bytes,
            //     conn.path_stats().collect::<Vec<quiche::PathStats>>(),
            // );
            warn!(
                "connection closed, {:?} {:?}",
                conn.stats(),
                conn.path_stats().collect::<Vec<quiche::PathStats>>()
            );

            if !conn.is_established() {
                error!(
                    "connection timed out after {:?}",
                    app_data_start.elapsed(),
                );

                return Err(ClientError::HandshakeFail);
            }

            if let Some(session_file) = &args.session_file {
                if let Some(session) = conn.session() {
                    std::fs::write(session_file, session).ok();
                }
            }

            if let Some(h_conn) = &http_conn {
                total_flow_completion_time_s = h_conn.response_duration().unwrap_or(conn_start.elapsed().as_secs_f64());
                if h_conn.report_incomplete(&app_data_start) {
                    return Err(ClientError::HttpFail);
                }
            }
            break;
        }

        // Added to measure the connection duration
        // if conn.is_established() && first_time {
        //     info!("Connected, Connection duration: {:?}", conn_start.elapsed());
        //     file_out.write_all(format!("Handshake duration: {:?} \n", conn_start.elapsed()).as_bytes());
        //     file_csv.write_all(format!("{:?},", conn_start.elapsed()).as_bytes());
        //     first_time = false;
        // }

        // Create a new application protocol session once the QUIC connection is
        // established.
        if (conn.is_established() || conn.is_in_early_data()) &&
            (!args.perform_migration || migrated) &&
            !app_proto_selected
        {
            // At this stage the ALPN negotiation succeeded and selected a
            // single application protocol name. We'll use this to construct
            // the correct type of HttpConn but `application_proto()`
            // returns a slice, so we have to convert it to a str in order
            // to compare to our lists of protocols. We `unwrap()` because
            // we need the value and if something fails at this stage, there
            // is not much anyone can do to recover.

            let app_proto = conn.application_proto();

            if alpns::HTTP_09.contains(&app_proto) {
                http_conn = Some(Http09Conn::with_urls(
                    &args.urls,
                    args.reqs_cardinal,
                    Rc::clone(&output_sink),
                ));

                app_proto_selected = true;
            } else if alpns::HTTP_3.contains(&app_proto) {
                let dgram_sender = if conn_args.dgrams_enabled {
                    Some(Http3DgramSender::new(
                        conn_args.dgram_count,
                        conn_args.dgram_data.clone(),
                        0,
                    ))
                } else {
                    None
                };

                http_conn = Some(Http3Conn::with_urls(
                    &mut conn,
                    &args.urls,
                    args.reqs_cardinal,
                    &args.req_headers,
                    &args.body,
                    &args.method,
                    args.send_priority_update,
                    conn_args.max_field_section_size,
                    conn_args.qpack_max_table_capacity,
                    conn_args.qpack_blocked_streams,
                    args.dump_json,
                    dgram_sender,
                    Rc::clone(&output_sink),
                ));
                // println!("HEADEARS {:?}", &args.req_headers);
                // println!("---------URLs: {:?}", &args.urls);
                // println!("---------reqs_cardinal: {:?}", args.reqs_cardinal);
                // println!("---------body: {:?}", &args.body);
                app_proto_selected = true;
            }
        }

        // If we have an HTTP connection, first issue the requests then
        // process received data.
        //if let Some(h_conn) = http_conn.as_mut() {
        //    h_conn.send_requests(&mut conn, &args.dump_response_path);
        //    h_conn.handle_responses(&mut conn, &mut buf, &app_data_start);
        //}

        // Handle path events.
        //std::thread::sleep(std::time::Duration::from_millis(10)); // wait for connection state to be shared from primary to secondary server
        while let Some((pid, qe)) = conn.path_event_next() {
            match qe {
                quiche::PathEvent::New(..) => unreachable!(),

                quiche::PathEvent::Validated(local_addr, peer_addr) => {
                    info!(
                        "Path ({}, {}) with ID {} is now validated",
                        local_addr, peer_addr, pid
                    );
                    info!(
                        "RESULT-PHASE elapsed_ms={:.3} event=path_validated local={} peer={} path_id={}",
                        conn_start.elapsed().as_secs_f64() * 1000.0,
                        local_addr,
                        peer_addr,
                        pid
                    );
                    if conn.is_multipath_enabled() {
                        conn.set_active(local_addr, peer_addr, true).ok();
                        second_path_validated = true;
                    } else if args.perform_migration {
                        conn.migrate(local_addr, peer_addr).unwrap();
                        migrated = true;
                    }
                },

                quiche::PathEvent::FailedValidation(local_addr, peer_addr) => {
                    info!(
                        "Path ({}, {}) with ID {} failed validation",
                        local_addr, peer_addr, pid
                    );
                },

                quiche::PathEvent::Closed(local_addr, peer_addr, e) => {
                    info!(
                        "Path ({}, {}) with ID {} is now closed and unusable; err = {}",
                        local_addr, peer_addr, pid, e,
                    );
                },

                quiche::PathEvent::ReusedSourceConnectionId(
                    cid_seq,
                    old,
                    new,
                ) => {
                    info!(
                        "Peer reused cid seq {} (initially {:?}) on {:?}, path ID {}",
                        cid_seq, old, new, pid
                    );
                },

                quiche::PathEvent::PeerMigrated(..) => unreachable!(),

                quiche::PathEvent::PeerPathStatus(..) => {},
            }
        }

        // if multiend_addr.is_some() &&
        //     !multiend_started &&
        //     conn.available_dcids() > 0
        // {
        //     // conn.probe_path(local_addr, args.multiend_addr.unwrap())
        //     //     .expect("cannot probe other end");
        //     while let Err(e) = conn.probe_path(local_addr, multiend_addr.unwrap())
        //     {
        //         error!("error probing other end: {:?}", e);
        //     }
        //     multiend_started = true;
        //     // println!("Trying to probe the Multi-end address {:?}", args.multiend_addr.unwrap());
        //     // println!("Multi-end strated? {:?}", multiend_started);
        // }

        // If we have an HTTP connection, first issue the requests then
        // process received data.
        if let Some(h_conn) = http_conn.as_mut() {
            // h_conn.debug_http();
            // Wait that a second path is there when doing multiend.
            if multiend_addr.is_none() || second_path_validated {
                debug!("second_path_validated: {:?}", second_path_validated);
                //start time measuring here
                //let relative = std::time::Instant::now();
                // if !request_redirected {
                //     h_conn
                //     .send_requests(&mut conn, &args.dump_response_path, request_redirected);
                //     // h_conn
                //     // .handle_responses(&mut conn, &mut buf, &conn_start, &mut file_csv, &mut request_redirected);
                // }
                
                h_conn
                    .send_requests(&mut conn, &args.dump_response_path, false, &mut stream_path_map, &conn_start);
                debug!("STREAM_PATH_MAP {:?}", stream_path_map);
                
                h_conn
                    .handle_responses(&mut conn, &mut buf, &conn_start, 
                        &mut request_redirected, &mut request_pushed, &mut to_address_from_url, 
                        &mut path_id, &mut pid_addresses_from_url_map, &mut stream_path_map);


                if request_redirected {
                    // h_conn
                    // .push_request(1, &args.urls, None);
                    redirected_req_sent = true;
                    request_redirected = false;
                }

                if push_sub_requets {
                    // println!("URL: {:?}, {:?}", &args.urls[0].host().unwrap(), &args.urls[0].port().unwrap());
                    h_conn
                    .push_request(1, &args.urls, None, None);
                request_pushed = true;
                push_sub_requets =false;
                }

                
                // measure the response duration after app_data_start (since a pending handshake)
                // h_conn.handle_responses(&mut conn, &mut buf, &app_data_start, &mut file_csv);

                // measure the relative response duration 
                // h_conn.handle_responses(&mut conn, &mut buf, &relative, &mut file_csv);

            }
            h_conn.debug_http();
        }

        // ---- Probe paths discovered from multiend URLs --------------------
        //
        // Move it outside the `http_conn` gate above. It reads only `conn` and the
        // map `parse_html()` just filled
        //
        // Each path is bound to the Path ID the primary put in the URL, via
        // probe_path_with_id(). Probe order is therefore irrelevant -- no
        // sorting.
        let mut newly_probed = false;

        if conn.available_dcids() > 0 && !pid_addresses_from_url_map.is_empty() {
            debug!(
                "Path IDs from URLs: {:?}",
                pid_addresses_from_url_map.keys().collect::<Vec<_>>()
            );

            for (pid, addr) in pid_addresses_from_url_map.iter() {
                debug!("Path ID: {}, Address from URL: {:?}", pid, addr);

                let path_exists =
                    conn.path_stats().any(|stats| stats.peer_addr == *addr);
                if path_exists {
                    continue;
                }

                match conn.probe_path_with_id(*pid, local_addr, *addr) {
                    Ok(_ok) => {
                        info!("Started probing path to {:?}", addr);
                        info!(
                            "RESULT-PHASE elapsed_ms={:.3} event=path_probe_started addr={:?}",
                            conn_start.elapsed().as_secs_f64() * 1000.0,
                            addr
                        );
                        // TEMPORARY EXPERIMENT: mark the path active
                        // immediately instead of waiting for
                        // PathEvent::Validated, so stream data can be
                        // scheduled onto it before validation completes.
                        // Combined with the anti-amplification bypass in
                        // quiche/src/lib.rs, this measures the fetch time
                        // if the secondary answers before the path is
                        // proven reachable. Revert by deleting this call
                        // (validation still happens via set_active in the
                        // Validated handler above).
                        conn.set_active(local_addr, *addr, true).ok();
                        probed_paths += 1;
                        newly_probed = true;
                    },

                    Err(e) => {
                        error!(
                            "error probing path_id={} to {:?}: {:?}",
                            pid, addr, e
                        );
                    },
                }
            }
        }

        // ---- Flush sub-requests pushed while handling the response --------
        //
        // `parse_html()` (called from handle_responses() above) discovers the
        // secondary URL and pushes a request for it, but the send_requests()
        // in that same block already ran *before* the URL existed. Without
        // this second call the request waits a full iteration, so its HEADERS
        // land in a separate datagram from the PATH_CHALLENGE just queued for
        // the very same path. Re-running is safe: send_requests() resumes from
        // `reqs_hdrs_sent`, so it only picks up the newly pushed request.
        if (newly_probed || request_pushed) &&
            (multiend_addr.is_none() || second_path_validated)
        {
            if let Some(h_conn) = http_conn.as_mut() {
                h_conn.send_requests(
                    &mut conn,
                    &args.dump_response_path,
                    false,
                    &mut stream_path_map,
                    &conn_start,
                );
                debug!("STREAM_PATH_MAP (post-probe) {:?}", stream_path_map);
            }
        }

        // See whether source Connection IDs have been retired.
        while let Some((path_id, retired_scid)) = conn.retired_scid_on_path_next()
        {
            info!(
                "Retiring source CID {:?} from path_id {}",
                retired_scid, path_id

            );
        }

        // Provides as many CIDs as possible.
        for path_id in conn.path_ids() {
            while conn.scids_left_on_path(path_id) > 0 {
                let (scid, reset_token) = generate_cid_and_reset_token(&rng);

                if conn
                    .new_scid_on_path(path_id, &scid, reset_token, false)
                    .is_err()
                {
                    break;
                }

                scid_sent = true;
            }
        }

        if conn_args.initial_max_path_id.is_some() &&
            probed_paths < addrs.len() &&
            conn.available_dcids() > 0
        {
            // Diagnostics before probing addrs[probed_paths]
            debug!(
                "Probe diagnostics (addrs[probed_paths]): available_dcids={} multipath_enabled={} target_addr={:?} path_ids={:?} path_stats={:?}",
                conn.available_dcids(),
                conn.is_multipath_enabled(),
                addrs[probed_paths],
                conn.path_ids().collect::<Vec<_>>(),
                conn.path_stats().collect::<Vec<quiche::PathStats>>(),
            );

            if conn.probe_path(addrs[probed_paths], peer_addr).is_ok() {
                probed_paths += 1;
            }
        }

        if conn_args.initial_max_path_id.is_none() &&
            args.perform_migration &&
            !new_path_probed &&
            scid_sent &&
            conn.available_dcids() > 0
        {
            let additional_local_addr = sockets[1].local_addr().unwrap();

            // Diagnostics before probing additional_local_addr
            info!(
                "Probe diagnostics (additional_local_addr): available_dcids={} multipath_enabled={} local_addr={:?} target_peer={:?} path_ids={:?} path_stats={:?}",
                conn.available_dcids(),
                conn.is_multipath_enabled(),
                additional_local_addr,
                peer_addr,
                conn.path_ids().collect::<Vec<_>>(),
                conn.path_stats().collect::<Vec<quiche::PathStats>>(),
            );

            conn.probe_path(additional_local_addr, peer_addr).unwrap();

            new_path_probed = true;
        }

        if conn.is_multipath_enabled() {
            rm_addrs.retain(|(d, addr)| {
                if app_data_start.elapsed() >= *d {
                    info!("Abandoning path {:?}", addr);
                    conn.abandon_path(*addr, peer_addr, 0).is_err()
                } else {
                    true
                }
            });

            status.retain(|(d, addr, available)| {
                if app_data_start.elapsed() >= *d {
                    let status = (*available).into();
                    info!("Advertising path status {status:?} to {addr:?}");
                    conn.set_path_status(*addr, peer_addr, status, true)
                        .is_err()
                } else {
                    true
                }
            });
        }

        if conn.is_established() {
            retire_dcids.retain(|(d, path_id, cid_seq)| {
                if conn.available_dcids_on_path(*path_id) > 0 && app_data_start.elapsed() >= *d {
                    info!("retiring DCID sequence number {cid_seq} with path_id {path_id}");
                    if let Err(e) = conn.retire_dcid_on_path(*path_id, *cid_seq) {
                        error!("error when retiring DCID: {e:?}");
                    }
                    false
                } else {
                    true
                }
            });
        }

        // Determine in which order we are going to iterate over paths.

        // let scheduled_tuples = lowest_latency_scheduler(&conn);
       
        // let mut scheduled_tuples = multiend_scheduler(&conn, local_addr, multiend_started && second_path_validated, request_pushed);

        // let mut scheduled_tuples: Box<dyn Iterator<Item = (std::net::SocketAddr, std::net::SocketAddr)>> = Box::new(multiend_scheduler(&conn, local_addr, multiend_started && second_path_validated, request_redirected));

        // scheduled_tuples = Box::new(multiend_scheduler(&conn, local_addr, multiend_started && second_path_validated, false));

        if ! (request_pushed || redirected_req_sent) {
            //scheduled_tuples = Box::new(multiend_scheduler(&conn, local_addr, multiend_started && second_path_validated, false));
            // scheduled_tuples = Box::new(std::iter::once((
            // local_addr,  
            // std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)), 4422),
            // )));
        } 
        
        // let mut scheduled_tuples = multiend_scheduler(&conn, local_addr, multiend_started && second_path_validated, true);
        // let mut scheduled_tuples =primary_scheduler(&conn, local_addr);
        
        // Generate outgoing QUIC packets and send them on the UDP socket, until
        // quiche reports that there are no more packets to be sent.

        let multiend_paths: Vec<(std::net::SocketAddr, std::net::SocketAddr)> = conn.path_stats()
        .map(|s| (s.local_addr, s.peer_addr))
        .collect();


        for (local_addr, peer_addr) in multiend_paths {
            debug!("{} -> {} path is validated : {:?}", local_addr, peer_addr, conn.is_path_validated(local_addr, peer_addr));
        // for (local_addr, peer_addr) in scheduled_tuples {
            debug!("******************local addr, peer addr: {:?}, {:?} ******************", local_addr, peer_addr);
            let token = src_addr_to_token[&local_addr];
            let socket = &sockets[token];
            loop {
                let (write, send_info) = match conn.send_on_path(
                    &mut out,
                    Some(local_addr),
                    Some(peer_addr),
                    Some(&stream_path_map),
                ) {
                    Ok(v) => v,

                    Err(quiche::Error::Done) => {
                        trace!("{} -> {}: done writing", local_addr, peer_addr);
                        break;
                    },

                    Err(quiche::Error::InvalidState) => {
                        // Path not yet validated or no DCID assigned (e.g.
                        // during multiend path setup). Skip this path and
                        // retry in the next event loop iteration.
                        trace!(
                            "{} -> {}: send: no valid path (InvalidState), skipping",
                            local_addr, peer_addr
                        );
                        break;
                    },

                    Err(e) => {
                        error!(
                            "{} -> {}: send failed: {:?}",
                            local_addr, peer_addr, e
                        );

                        conn.close(false, 0x1, b"fail").ok();
                        break;
                    },
                };

                // println!("SEND_ON_PATH to address: {:?} ******************", send_info.to);

                if let Err(e) = socket.send_to(&out[..write], send_info.to) {
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        trace!(
                            "{} -> {}: send() would block",
                            local_addr,
                            send_info.to
                        );
                        break;
                    }

                    return Err(ClientError::Other(format!(
                        "{} -> {}: send() failed: {:?}",
                        local_addr, send_info.to, e
                    )));
                }

                trace!("{} -> {}: written {}", local_addr, send_info.to, write);
            }
        }

        if conn.is_closed() {
            warn!(
                "connection closed, {:?} {:?}",
                conn.stats(),
                conn.path_stats().collect::<Vec<quiche::PathStats>>()
            );

            if !conn.is_established() {
                error!(
                    "connection timed out after {:?}",
                    app_data_start.elapsed(),
                );

                return Err(ClientError::HandshakeFail);
            }

            if let Some(session_file) = &args.session_file {
                if let Some(session) = conn.session() {
                    std::fs::write(session_file, session).ok();
                }
            }

            if let Some(h_conn) = &http_conn {
                total_flow_completion_time_s = h_conn.response_duration().unwrap_or(conn_start.elapsed().as_secs_f64());
                if h_conn.report_incomplete(&app_data_start) {
                    return Err(ClientError::HttpFail);
                }
            }
            break;
        }
    }

    Ok(total_flow_completion_time_s)
}

fn create_sockets(
    poll: &mut mio::Poll, peer_addr: &std::net::SocketAddr, args: &ClientArgs,
) -> (
    Slab<mio::net::UdpSocket>,
    HashMap<std::net::SocketAddr, usize>,
    std::net::SocketAddr,
) {
    let mut sockets = Slab::with_capacity(std::cmp::max(args.addrs.len(), 1));
    let mut src_addrs: HashMap<std::net::SocketAddr, usize> = HashMap::new();
    let mut first_local_addr = None;

    // Create UDP sockets backing the QUIC connection, and register them with
    // the event loop. Check first user-provided addresses and keep the ones
    // compatible with the address family of the peer.
    for src_addr in args.addrs.iter().filter(|sa| {
        (sa.is_ipv4() && peer_addr.is_ipv4()) ||
            (sa.is_ipv6() && peer_addr.is_ipv6())
    }) {
        let socket = mio::net::UdpSocket::bind(*src_addr).unwrap();
        let local_addr = socket.local_addr().unwrap();
        let token = sockets.insert(socket);
        src_addrs.insert(local_addr, token);
        poll.registry()
            .register(
                &mut sockets[token],
                mio::Token(token),
                mio::Interest::READABLE,
            )
            .unwrap();
        if first_local_addr.is_none() {
            first_local_addr = Some(local_addr);
        }
    }

    // If there is no such address, rely on the default INADDR_IN or IN6ADDR_ANY
    // depending on the IP family of the server address. This is needed on macOS
    // and BSD variants that don't support binding to IN6ADDR_ANY for both v4
    // and v6.
    if first_local_addr.is_none() {
        let bind_addr = match peer_addr {
            std::net::SocketAddr::V4(_) => "0.0.0.0:0",
            std::net::SocketAddr::V6(_) => "[::]:0",
        };
        let bind_addr = bind_addr.parse().unwrap();
        let socket = mio::net::UdpSocket::bind(bind_addr).unwrap();
        let local_addr = socket.local_addr().unwrap();
        let token = sockets.insert(socket);
        src_addrs.insert(local_addr, token);
        poll.registry()
            .register(
                &mut sockets[token],
                mio::Token(token),
                mio::Interest::READABLE,
            )
            .unwrap();
        first_local_addr = Some(local_addr)
    }

    (sockets, src_addrs, first_local_addr.unwrap())
}

/// Generate a ordered list of 4-tuples on which the host should send packets,
/// following a lowest-latency scheduling.
fn lowest_latency_scheduler(
    conn: &quiche::Connection,
) -> impl Iterator<Item = (std::net::SocketAddr, std::net::SocketAddr)> {
    use itertools::Itertools;
    conn.path_stats()
        .filter(|p| !matches!(p.state, quiche::PathState::Closed(_)))
        .sorted_by_key(|p| p.rtt)
        .map(|p| (p.local_addr, p.peer_addr))
}

pub fn round_robin_scheduler(
    conn: &quiche::Connection,
) -> impl Iterator<Item = (std::net::SocketAddr, std::net::SocketAddr)> {
    use itertools::Itertools;
    conn.path_stats()
        .sorted_by_key(|p| p.local_addr)
        .map(|p| (p.local_addr, p.peer_addr))
}

fn primary_scheduler(
    conn: &quiche::Connection,
        local: std::net::SocketAddr,
)  -> impl Iterator<Item = (std::net::SocketAddr, std::net::SocketAddr)> {
    use itertools::Itertools;
        conn.paths_iter(local)
            .nth(0)
            .map(|peer| std::iter::once((local, peer)))
            .unwrap()
}


fn multiend_scheduler(
    conn: &quiche::Connection,
    local: std::net::SocketAddr,
    multiend_started: bool,
    request_redirected: bool,
) -> impl Iterator<Item = (std::net::SocketAddr, std::net::SocketAddr)> {
    use itertools::Itertools;
    use either::Either;

    if multiend_started {
    // if multiend_started {
        if !request_redirected{
        Either::Left(
            conn.paths_iter(local)
                .nth(0)
                .map(|peer| std::iter::once((local, peer)))
                .unwrap(),
        )} else {
        Either::Left(
            conn.paths_iter(local)
                .nth(1)
                .map(|peer| std::iter::once((local, peer)))
                .unwrap(),
        )        
        }
    } else {
        Either::Right(
            conn.path_stats()
                .filter(|p| !matches!(p.state, quiche::PathState::Closed(_)))
                .sorted_by_key(|p| p.rtt)
                .map(|p| (p.local_addr, p.peer_addr)),
            // conn.paths_iter(local)
            // .nth(0)
            // .map(|peer| std::iter::once((local, peer)))
            // .unwrap(),
        )
    }
}



