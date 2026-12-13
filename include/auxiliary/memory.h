/**
 * @file      memory.h
 * @brief     Auxiliary memory operations.
 * @details   This header declares auxiliary memory operations.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *             All rights reserved.
 *
 * @author     Manoel Serafim
 * @email      manoel.serafim@proton.me
 * @github     https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef VERUM_AUX_MEMORY_H_
#define VERUM_AUX_MEMORY_H_

/**
 * @brief      Copy exactly 128 bits (16 bytes) from @p source to @p destination.
 *
 * @details    Fixed-width specialisation for 128-bit block transfers.
 *             Both pointers must be 4-byte aligned and must not overlap.
 *             Emits exactly four word-width loads and four word-width stores
 *             with no branching or runtime alignment probing.
 *
 * @param[out] destination  Target buffer.  Must be 4-byte aligned.
 * @param[in]  source       Source buffer.  Must be 4-byte aligned.
 *
 * @pre        @p destination and @p source are non-NULL.
 * @pre        Both pointers are aligned to @c sizeof(uint32_t).
 * @pre        The regions [@p destination, @p destination + 16) and
 *             [@p source, @p source + 16) do not overlap.
 */
// cppcheck-suppress-begin misra-c2012-8.14 ; DEV-005: API precondition requires source and destination 16-byte regions not to overlap.
void VERUM_AUX_MEMORY_16B_copy(void * restrict destination,
                               const void * restrict source);
// cppcheck-suppress-end misra-c2012-8.14

#endif /* VERUM_AUX_MEMORY_H_ */
