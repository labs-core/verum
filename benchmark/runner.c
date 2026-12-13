/**
 * @file      runner.c
 * @brief     Bare-metal benchmark runner main entry point.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "define.h"
#include "harness/perf.h"
#include "harness/semihost.h"
#include "macro.h"

#include "suite/ascon/bench_ascon.h"

VERUM_ATTR_NORETURN void VERUM_FAULT_HANDLER_DEF(void);
VERUM_ATTR_NORETURN void VERUM_FAULT_HANDLER_DEF(void)
{
    semihost_puts("FATAL: VERUM_FAULT_HANDLER_DEF called\n");
    semihost_exit(1);
    while (1)
    {
    }
}
int main(void)
{
    perf_init();
    int rc = bench_ascon_run();
    return rc;
}
