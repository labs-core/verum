# VERUM

[![CI](https://github.com/labs-core/verum/actions/workflows/ci.yml/badge.svg)](https://github.com/labs-core/verum/actions/workflows/ci.yml)
![Standard](https://img.shields.io/badge/C-C11%20freestanding-blue)
![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-green)

Configurable freestanding C11 cryptographic primitives suite for mission-critical and safety-critical software.

## Purpose

Provides constant-time, zero-allocation C11 implementations of NIST SP 800-232 Ascon primitives (Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128) with compile-time configuration across representation (direct, bit-interleaved, pre-interleaved), unrolling (speed vs. footprint), and FIPS/associated-data profiles. Emphasizes explicit assumptions and formal functional correctness against specifications while treating system-level security as an application-level composition property. Directory placeholders for Dilithium, Leighton-Micali OTS, SHA, and SPHINCS+ contain no complete implementations in this revision.

## Installation

Required tools:

- CMake >= 3.25
- Clang (C11, with LLVM `llvm-ar`, `llvm-ranlib`, `llvm-nm`)
- Ninja (or another CMake generator)
- Python 3
- Optional: cross-compilers and QEMU for ARM Cortex-M4, RISC-V 32 (RV32IMAC), and TriCore TC37x; `cppcheck`, `doxygen`, `uncrustify`

Configure and build the freestanding library object target:

```sh
cmake -B build -G Ninja
cmake --build build --target verum
```

## Usage

Primary CMake targets:

- `cmake --build build --target verum` — compiles the default freestanding library objects.
- `cmake --build build --target release_x86_64` — builds stripped `x86_64` static archives (`release/verum/<config>/x86_64/libverum.a`) across the configuration matrix.
- `cmake --build build --target release_arm` / `release_riscv` / `release_tricore` / `release` — builds cross-target release archives.
- `cmake --build build --target run_tests` / `ctest --test-dir build --output-on-failure` — builds and runs the 12-configuration Unity KAT test matrix.
- `cmake --build build --target qemu_benchmark` — runs bare-metal QEMU benchmarks.
- `cmake --build build --target cppcheck` / `docs` / `uncrustify` — static analysis, Doxygen docs, and formatting.

Minimal working example:

```sh
cmake -B build -G Ninja
cmake --build build --target release_x86_64
```

Expected output (excerpt):

```text
[*] Checking/Building x86_64 release libraries:
    [+] Built: verum/ad_direct_unrolled/x86_64/libverum.a (...)
    [+] Built: verum/ad_direct_memory/x86_64/libverum.a (...)
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. All contributions require acceptance of the [Core Labs Contributor License Agreement](https://core.onl/cla/).

## License

GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`) for original files authored by Core Labs.

Copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs.

See [LICENSE](LICENSE) for the full license text. Third-party components retain their respective upstream copyrights and licenses: ThrowTheSwitch Unity (`test/unity/*`, MIT), `docs/doxygen-awesome-css` (MIT submodule), generated Doxygen assets (`docs/html/*`), and NIST LWC / Ascon KAT vectors (`scripts/test/generators/kat/*`).
