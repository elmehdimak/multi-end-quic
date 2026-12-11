use libc::SOF_TIMESTAMPING_TX_HARDWARE;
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
use std::time::Duration;

use quiche_apps::args::*;

use quiche_apps::common::*;

use quiche_apps::client::*;

fn main() {
    env_logger::builder().format_timestamp_nanos().init();

    // Parse CLI parameters.
    let docopt = docopt::Docopt::new(CLIENT_USAGE).unwrap();
    let conn_args = CommonArgs::with_docopt(&docopt);
    let args = ClientArgs::with_docopt(&docopt);

    // println!("{:?}",args.threads_number);

    // let test_duration = Duration::from_secs(args.test_duration);
    let test_duration = Duration::from_millis(args.test_duration_in_ms);
    let mut handles = Vec::new();

    for i in 0..args.threads_number {
        let common_args = conn_args.clone();
        let client_args = args.clone();

        let handle = thread::spawn(move || {
            
            let start_time = std::time::Instant::now();
            let mut rotation_count = 0;

            info!("thread {i} started rotating...");

            while (start_time.elapsed() < test_duration) {
                rotation_count += 1;
                match connect(client_args.clone(), common_args.clone(), stdout_sink) {
                    Err(ClientError::HandshakeFail) => std::process::exit(-1),

                    Err(ClientError::HttpFail) => std::process::exit(-2),

                    Err(ClientError::Other(e)) => panic!("{}", e),

                    Ok(_) => (),
                }
            info!("Thread {i} completed a rotation. Total rotations so far: {rotation_count}");
            // thread::sleep(Duration::from_millis(500))

            }
            info!("Thread {i} finished. Total rotations: {rotation_count}");
            
        });
        handles.push(handle);
    };

    for handle in handles {
        let _ = handle.join();
    }

    debug!("All clients completed.");


    

    
}

