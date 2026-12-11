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
use log::*;

use std::thread;
use std::time::{Duration, Instant};
use ring::rand::{SecureRandom, SystemRandom};


use quiche_apps::args::*;
use quiche_apps::common::*;
use quiche_apps::client::*;

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64 * p / 100.0).round() as usize)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn main() {
    env_logger::builder().format_timestamp_nanos().init();

    // Parse CLI parameters.
    let docopt = docopt::Docopt::new(CLIENT_USAGE).unwrap();
    let conn_args = CommonArgs::with_docopt(&docopt);
    let args = ClientArgs::with_docopt(&docopt);

    let mut handles = Vec::new();
    let experiment_start = Instant::now();

    for thread_id in 0..args.threads_number {
        let common_args = conn_args.clone();
        let client_args = args.clone();

        let handle = thread::spawn(move || -> Vec<f64> {
            debug!("Starting thread client {thread_id}");

            let interval = if client_args.rate > 0.0 {
                let ms = (client_args.threads_number as f64 / client_args.rate * 1000.0).round() as u64;
                if ms > 0 { Some(Duration::from_millis(ms)) } else { None }
            } else if client_args.connection_interval_ms > 0 {
                Some(Duration::from_millis(client_args.connection_interval_ms))
            } else {
                None
            };
            // Start at a random point of the pacing interval
            // if client_args.threads_number > 1 {
            //     if let Some(interval) = interval {
            //         let mut bytes = [0; 8];
            //         SystemRandom::new().fill(&mut bytes).unwrap();
            //         let offset = Duration::from_nanos(
            //             u64::from_le_bytes(bytes) % interval.as_nanos() as u64,
            //         );
            //         debug!("thread {thread_id}: start offset {offset:?}");
            //         thread::sleep(offset);
            //     }
            // }
            // Uniform offset
            if client_args.threads_number > 1 {
                if let Some(interval) = interval {
                    let offset = interval * thread_id as u32 / client_args.threads_number as u32;
                    debug!("thread {thread_id}: start offset {offset:?}");
                    thread::sleep(offset);
                    }
            }   


            let mut durations = Vec::new();

            for conn_id in 0..client_args.connections_per_thread {
                debug!("Starting connection {conn_id} in thread {thread_id}");

                let slot_start = Instant::now();
                let result = connect(client_args.clone(), common_args.clone(), stdout_sink);
                let slot_elapsed = slot_start.elapsed();

                match result {
                    Ok(duration_s) => durations.push(duration_s),
                    Err(ClientError::HandshakeFail) => {
                        warn!("thread {thread_id} conn {conn_id}: handshake failed, skipping");
                    },
                    Err(ClientError::HttpFail) => {
                        warn!("thread {thread_id} conn {conn_id}: http failed, skipping");
                    },
                    Err(ClientError::Other(e)) => {
                        warn!("thread {thread_id} conn {conn_id}: error: {e}, skipping");
                    },
                }

                if let Some(interval) = interval {
                    if slot_elapsed < interval {
                        thread::sleep(interval - slot_elapsed);
                    }
                }
            }

            durations
        });

        handles.push(handle);
    }

    let mut all_durations: Vec<f64> = Vec::new();
    for handle in handles {
        if let Ok(durations) = handle.join() {
            all_durations.extend(durations);
        }
    }

    let elapsed_ms = experiment_start.elapsed().as_millis() as u64;

    let n = all_durations.len();
    // debug!("All durations: {:?}\n", all_durations);
    if n > 0 {
        let mean = all_durations.iter().sum::<f64>() / n as f64;
        all_durations.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p99 = percentile(&all_durations, 99.0);
        let rate = n as f64 / (elapsed_ms as f64 / 1000.0);

        println!("RESULT-MEAN_TIME {mean:.6}");
        println!("RESULT-P99_TIME {p99:.6}");
        println!("RESULT-RATE {rate:.6}");
    } else {
        eprintln!("No successful connections recorded.");
    }
    println!("RESULT-ELAPSED_MS {elapsed_ms}");

    debug!("All clients completed.");
}
