/**
 * @file       memory.c
 * @brief      Memory primitives.
 * @details    Defines fixed-size memory operations optimized for 32-bit embedded
 *             targets, using explicit aligned word accesses to preserve predictable
 *             instruction generation and bounded code footprint.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *             All rights reserved.
 *
 * @author Manoel Serafim
 * @email      manoel.serafim@proton.me
 * @github     https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "auxiliary/memory.h"
#include "define.h"
#include "macro.h"
#include "standard/types.h"

/**
 * @internal
 * @brief Copies 128 bits (16 bytes) from @p source to @p destination.
 *
 * @details
 * Both pointers are asserted word-aligned via @c __builtin_assume_aligned,
 * allowing the compiler to emit four aligned word stores.
 *
 * @c noinline is applied so the four stores are not duplicated at every
 * call site when optimisation is enabled, keeping the instruction cache
 * footprint predictable in constrained targets.
 *
 * @param[out] destination  4-byte aligned target buffer of at least 16 bytes.
 * @param[in]  source       4-byte aligned source buffer of at least 16 bytes.
 */
VERUM_ATTR_NOINLINE
// cppcheck-suppress-begin misra-c2012-8.14 ; DEV-005: API precondition requires source and destination 16-byte regions not to overlap.
// cppcheck-suppress unusedFunction ; DEV-006: Public library API is called by downstream applications; no in-repository caller is required.
// cppcheck-suppress misra-c2012-8.7 ; DEV-007: External linkage is required so downstream applications can link this public API.
void VERUM_AUX_MEMORY_16B_copy(void * restrict destination,
                               const void * restrict source)
{
    // cppcheck-suppress-end misra-c2012-8.14
    // cppcheck-suppress-begin misra-c2012-11.5 ; DEV-002: API precondition requires caller buffers to be 4-byte aligned for word access.
    uint32_t *const dest = (uint32_t *) __builtin_assume_aligned(destination, sizeof(uint32_t));
    const uint32_t *const src = (const uint32_t *) __builtin_assume_aligned(source, sizeof(uint32_t));
    // cppcheck-suppress-end misra-c2012-11.5

    dest[0U] = src[0U];
    dest[1U] = src[1U];
    dest[2U] = src[2U];
    dest[3U] = src[3U];
}
