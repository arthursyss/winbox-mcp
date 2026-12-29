# winbox-protocol

Clean-room Rust implementation of the MikroTik WinBox M2 binary protocol (`nv::Message`), EC-SRP5 authentication, chunked/AES-128-CBC + HMAC-SHA1 transport, router file download, `.jg` GUI schema parsing and MNDP discovery over UDP 5678. Written from scratch for interoperability under the MIT license — contains no MikroTik binaries, code or bundled `.jg` UI data files.

## Modules

- `m2`: M2 TLV serializer and parser (`Message`, `Field`, `Value`).
- `framing`: stream chunk encoder and async incremental reassembly (255-byte chunks, tag `0x06` / continuation `0xFF`).
- `crypto`: Curve25519/Weierstrass EC-SRP5 math (Tonelli–Shanks + Jacobian coordinates), key derivation, custom padding, AES-128-CBC and HMAC-SHA1 records.
- `mndp`: MNDP datagram codec and active UDP 5678 discovery helper.
- `jg`: parser for the relaxed object notation used in router-provided `.jg` GUI schemas.
- `client`: asynchronous Tokio `Client` with SRP5 authentication, request/reply matching by `SYS_REQID`, push buffering and helpers (`capabilities`, `get_all`, `set_object`, `open_file`, `read_file_chunk`, `download_file`, `decompress_gzip`).

## Example

```bash
cargo run -p winbox-protocol --example inspect_router -- <router-ip> <user> <password>
```

## Tests

Offline unit tests (curve math, deterministic SRP5/AES/HMAC vectors from `docs/protocol-test-vectors.json`, M2/framing/MNDP/`.jg` codecs):

```bash
cargo test -p winbox-protocol
```

Live integration tests against the lab CHR VM (opt-in via `--ignored`; configurable with `WINBOX_LAB_HOST`, `WINBOX_LAB_USER`, `WINBOX_LAB_PASS`, `WINBOX_LAB_IFACE_IP`):

```bash
cargo test -p winbox-protocol --test live_lab -- --ignored --test-threads=1
```
