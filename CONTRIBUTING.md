# Contributing to VERUM

All original source files in this repository are licensed under the GNU Affero General Public License v3.0 or later ([LICENSE](LICENSE)).

## Contributor License Agreement

Committing or submitting a contribution to this repository constitutes binding acceptance of the [Core Labs Contributor Assignment Agreement](https://core.onl/cla/), which assigns copyright and patent rights in each contribution to **Manoel Augusto de Souza Serafim**.

## Source File Headers

Add the following header to every new original source file:

```c
/*
 * Copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
```

Do not alter or remove third-party copyright or license notices (including `test/unity/*` and `docs/doxygen-awesome-css`).

## Verification

Run before opening a pull request:

```sh
cmake -B build -G Ninja
cmake --build build --target verum
cmake --build build --target release_x86_64
```

## Contact

Direct legal or contribution inquiries to `manoel.serafim@core.onl`.
