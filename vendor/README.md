# vendored binaries

`pycdc` — the decompiler `mcp` embeds, from
https://github.com/ejfkdev/pycdc (v0.8.4, MIT). Its licence is in
`LICENSE.pycdc`.

Built static for Android/bionic so it needs no shared libraries:

```sh
rustup target add aarch64-linux-android
RUSTFLAGS="-C target-feature=+crt-static" \
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$NDK/toolchains/llvm/prebuilt/linux-arm64/bin/aarch64-linux-android24-clang \
cargo build --release --target aarch64-linux-android
strip target/aarch64-linux-android/release/pycdc
```

`make` embeds this file into `mcp` through `tools/mkres.py`, so a rebuild here
is only needed when the upstream decompiler changes.
