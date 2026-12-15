# Unpack-MCPK

A self-contained AArch64 tool that unpacks MCPK containers, decrypts their
`.mcs` scripts and decompiles them back to Python sources.

## Build

```sh
make NDK=/opt/ndk/android-ndk-r29     # Android/Termux build (ships)
make                                  # native build, for checking the C
make check                            # ABI and CLI smoke test
```

The Android build needs the NDK; a native build needs only a C compiler and
zlib. No Rust: the decompiler binary is committed under `vendor/`.

## Layout

```
include/mcp.h        shared types and declarations
src/cli/             command line entry point
src/container/       MCPK archive parsing and the archive's hashes
src/crypto/          NLS cipher, RC4, outer zlib layer
src/format/          MCS payload parsing and .pyc writing
src/postprocess/     readability fixes applied to recovered sources
src/support/         buffers, files, paths
tools/mkres.py       embeds vendor/pycdc as a compressed C array
vendor/pycdc         the bundled decompiler
```

## CI

`.github/workflows/build.yml` builds the Android binary on every push, verifies
its ABI, and attaches it to the release when a `v*` tag is pushed.

MIT licensed. `vendor/pycdc` is a third-party binary under its own MIT notice.
