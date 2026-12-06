# beichen-feather-bridge

Independent Rust/WASM client-bridge plugin for BeichenMC with Feather Server API (protocol v6)-compatible Discord Rich Presence, mod control, and world sync.

Target runtime: **BeichenMC `v0.2.0-mc26.3`** (`beichenmc:plugin` WIT / `wasm32-wasip2`).

## Build

```bash
rustup target add wasm32-wasip2
cargo build --release --target wasm32-wasip2
```

Output component: `target/wasm32-wasip2/release/feather_bridge.wasm`

## Interoperability Notice

This is an independent Rust implementation built for BeichenMC. No upstream source code is copied or bundled. Not affiliated with or endorsed by FeatherMC / Feather Client or its authors.

## License

MIT License (see `LICENSE`).
