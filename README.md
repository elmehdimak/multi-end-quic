# Multi-end QUIC

> This repository is the anonymous artifact of the paper *"End-t-Ends:: A Transport Connection for Multi-Server Services"* under submission at ACM CoNEXT 2027.
> 
> It is built in two layers on top of [quiche](https://github.com/cloudflare/quiche) 0.23.4, Cloudflare's QUIC library:
> 
> 1. **Multipath QUIC.** This repository includes an existing implementation of
>   [draft-ietf-quic-multipath-12](https://datatracker.ietf.org/doc/draft-ietf-quic-multipath/12/) for quiche.
>   
> 2. **Multiend** (our contribution), built on top of that multipath support.
>   
> 
> The upstream quiche README is kept in [README-quiche.md](README-quiche.md).

## Multi-end overview: One QUIC connection served by several server endpoints.

In Multipath QUIC, all paths of a connection end at the same server. Multi-end QUIC lets **different paths of one QUIC connection end at different server endpoints**. Each endpoint serves its own paths without proxying and without extra handshakes.

```
                          path 0
client ────────────────────────────────────────▶ Primary
 │ │                                                │ side channel:
 │ │                                                │       Common
 │ │                                                │  Connection State
 │ │                      path 1                    ▼
 │ └──────────────────────────────────────────▶ Secondary 1
 │                                                  ⋮
 │                        path N                    ⋮
 └────────────────────────────────────────────▶ Secondary N
```

## Build

Requirements: Rust 1.81 or newer (tested with 1.94), `cmake`, and a C/C++ compiler for BoringSSL.

Fetch BoringSSL first:

```bash
git clone https://github.com/google/boringssl.git quiche/deps/boringssl
git -C quiche/deps/boringssl checkout f1c75347daa2ea81a941e953f2263e0a4d970c8d
```

Then build:

```bash
cargo build --release --bin quiche-server --bin quiche-client
```

### Example: a web page whose object lives on a backend

1. The client connects to the primary (`127.0.0.1:4433`) and fetches
  `index.html` on path 0.
2. Once the handshake completes, the primary sends the state message for path 1
  to the backend.
3. The client parses the page and finds the multiend URL. It opens path 1
  towards `127.0.0.1:4434` and sends `GET /object.bin` on that path.
4. The backend, which holds `object.bin`, answers on path 1. The primary never
  sees that request.

#### Demo:

**1. Create the content**

```bash
mkdir -p demo/primary demo/backend demo/out
cat > demo/primary/index.html <<'EOF'
<!DOCTYPE html>
<html><body>
  <img src="https://127.0.0.1:4433/.well-known/multiend/127.0.0.1/4434/1/object.bin">
</body></html>
EOF
head -c 1000000 /dev/urandom > demo/backend/object.bin
```

**2.Set options**

```bash
OPTS="--initial-max-path-id 2 --max-active-cids 2 --stream-path-bound --multiend-max-data"
SRV="--cert apps/src/bin/cert.crt --key apps/src/bin/cert.key --no-retry"
```

**3. Start the backend, then the primary**

```bash
RUST_LOG=debug target/release/quiche-server $SRV $OPTS \
    --listen 127.0.0.1:4434 --side-addr 127.0.0.1:5534 \
    --root demo/backend/ > demo/backend.log 2>&1 &
BACKEND=$!
sleep 1

RUST_LOG=debug target/release/quiche-server $SRV $OPTS \
    --listen 127.0.0.1:4433 --subserver 127.0.0.1:5534 \
    --root demo/primary/ > demo/primary.log 2>&1 &
PRIMARY=$!
sleep 1
```

**4. Run the client**

```bash
RUST_LOG=debug target/release/quiche-client $OPTS --no-verify --wire-version 1 \
    --dump-responses demo/out https://127.0.0.1:4433/index.html > demo/client.log 2>&1
```

**5. Stop the servers**

```bash
kill $BACKEND $PRIMARY
```