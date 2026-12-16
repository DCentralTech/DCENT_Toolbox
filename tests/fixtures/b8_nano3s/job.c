// SPDX-License-Identifier: MIT
// The real processes have independent IPC handle globals. This replay links both
// process translation units and supplies a recording transport at their boundary.
#define g_ipc_asic_core asic_process_core_channel
#define main sdk_asic_service
#include "asic_miner_main.c"
#undef main

void emit_work(struct toast_work *work, unsigned chip);
int dispatch_job(const mc_asic_job *job, struct toast_work *work)
{
    int rc = asic_build_work(job, 0, 0, 1, work);
    if (!rc)
        emit_work(work, 1);
    return rc;
}
