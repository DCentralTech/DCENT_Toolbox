// SPDX-License-Identifier: MIT
// The clock, IPC and SDK stub ASIC are driven synchronously. No device handles.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "osif.h"
#include "miner_ipc.h"

extern int stub_enum_chips, stub_genwork_ok, stub_work_n, stub_genwork_n;
extern uint32_t stub_genwork_seq[], stub_genwork_n2[];
extern uint16_t stub_work_chip[];
static uint64_t clock_ms;
static int running, ticks, first, stop, restarted, expired, ungranted, regranted, nocore;

#define main asic_service
#include "asic_miner_main.c"
#undef main
#include "asic_telem.c"
#include "asic_efuse.c"

uint64_t osif_now_ms(void) { return clock_ms; }
void osif_log(osif_loglvl_t level, const char *format, ...) { (void)level; (void)format; }
int fan_dev_get_rpm(int index) { (void)index; return 0; }
osif_status_t osif_lock_create(osif_lock_t **lock) { *lock = NULL; return OSIF_OK; }
void osif_lock_acquire(osif_lock_t *lock) { (void)lock; }
void osif_lock_release(osif_lock_t *lock) { (void)lock; }
osif_status_t osif_ipc_init(osif_ipc_t **handle, osif_ipc_recv_cb cb, const char *path, int server)
{
    (void)cb; (void)path; (void)server;
    *handle = NULL;
    running = 1;
    return OSIF_OK;
}
void osif_ipc_deinit(osif_ipc_t *handle) { (void)handle; }
osif_status_t osif_ipc_send(osif_ipc_t *h, uint32_t t, const void *data, int size)
{
    (void)h; (void)t; (void)data; (void)size;
    return OSIF_OK;
}

static void notify(uint32_t seq)
{
    mc_asic_job job = { .seq = seq, .n2_base = 91, .xnonce2_size = 4, .target_h = 0xffff };
    ipc_cb(MSG_ASIC_JOB, &job, sizeof job);
}

static void supervisor_grant(uint32_t seq)
{
#ifdef DCENT_NANO3S_RELEASE
    manager_message(MSG_MM_WORK_GRANT, &seq, sizeof seq);
#else
    ipc_cb(21, &seq, sizeof seq);
#endif
}

void osif_sleep_ms(uint32_t elapsed)
{
    clock_ms += elapsed;
    if (!running)
        return;
    ++ticks;
    switch (ticks) {
    case 150:
        first = stub_work_n;
        notify(7);
#ifdef DCENT_NANO3S_RELEASE
        uint32_t premature = 7;
        core_message(MSG_MM_WORK_GRANT, &premature, sizeof premature);
#endif
        break;
    case 171:
#ifdef DCENT_NANO3S_RELEASE
        assert(stub_work_n == 0);   // The datapath cannot authorize its own power grant.
#endif
        supervisor_grant(7);
        break;
    case 200:
        stop = stub_work_n;
        ipc_cb(20, NULL, 0);
        break;
    case 260:
#ifdef DCENT_NANO3S_RELEASE
        assert(stub_work_n == stop);
#endif
        supervisor_grant(8);
        notify(8);
        restarted = stub_work_n;
        break;
    case 290:
        expired = stub_work_n;
        clock_ms += 3000;
        break;
    case 390:
#ifdef DCENT_NANO3S_RELEASE
        assert(first == 0 && expired == stub_work_n);
#endif
        notify(9);  // A live core alone cannot refresh the supervisor grant.
        ungranted = stub_work_n;
        break;
    case 430:
#ifdef DCENT_NANO3S_RELEASE
        assert(stub_work_n == ungranted);
#endif
        regranted = stub_work_n;
        supervisor_grant(9);
        break;
    case 450:
        clock_ms += 3000;
        supervisor_grant(9); // A live supervisor alone cannot refresh a dead core.
        nocore = stub_work_n;
        break;
    case 500:
#ifdef DCENT_NANO3S_RELEASE
        assert(stub_work_n == nocore && nocore > ungranted);
#endif
        g_run = 0;
        break;
    }
}

int main(void)
{
    stub_enum_chips = 3;
    stub_genwork_ok = 1;
    g_pll_at_target = 1;
    assert(asic_service() == 0);
    assert(ticks >= 500 && stop > first + 3);
    assert(expired > restarted + 3 && stub_work_n == stub_genwork_n);
#ifdef DCENT_NANO3S_RELEASE
    assert(first == 0 && expired == ungranted && nocore == stub_work_n);
#else
    assert(first > 6 && stub_work_n > expired);
    assert(stub_work_chip[0] == (uint16_t)A3197S_CHIP_BROADCAST);
    for (int i = 0; i < first; ++i)
        assert(stub_genwork_seq[i] == STATIC_WORK_JOB_ID);
#endif
    for (int i = first; i < stop; ++i) {
        assert(stub_genwork_seq[i] == 7 && stub_genwork_n2[i] == (uint32_t)(91+i-first));
        assert(stub_work_chip[i] < 3);
    }
    for (int i = restarted; i < expired; ++i)
        assert(stub_genwork_seq[i] == 8 && stub_genwork_n2[i] == (uint32_t)(91+i-restarted));
    printf("unconfigured=%d job1=%d after_revoke=%d job2=%d after_expiry=%d\n",
           first, stop-first, restarted-stop, expired-restarted, ungranted-expired);
    printf("core_only=%d manager_only=%d\n", regranted-ungranted, stub_work_n-nocore);
}
