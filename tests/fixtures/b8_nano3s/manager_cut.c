// SPDX-License-Identifier: GPL-3.0-only
/* Link the release manager's real lease, child-exit, rail-off and fault
 * handlers. Keep all hardware endpoints and child operations in memory. */
#define main installed_manager_main
#include "mm_miner_main.c"
#undef main
#include <assert.h>
#include <stdio.h>

static const char *scenario;
static unsigned tick;
static void event(const char *name, int value)
{
    printf("B8_EVENT {\"case\":\"%s\",\"tick\":%u,\"event\":\"%s\",\"value\":%d}\n",
           scenario, ++tick, name, value);
}
static int rail, stuck, enables, terms, retries, fallback;
#ifdef B8_THERMAL_CASES
#include "pwm_model.h"
#else
static int cuts, fan;
#endif
static uint64_t now = 8000;
static uint32_t granted;
osif_status_t osif_ipc_send(osif_ipc_t *ch, uint32_t type, const void *data, int len)
{
    (void)ch;
    assert(type == MSG_MM_WORK_GRANT && len == sizeof granted);
    memcpy(&granted, data, sizeof granted);
    event("work_grant", (int)granted);
    return OSIF_OK;
}
uint64_t osif_now_ms(void) { return now; }
#ifndef B8_THERMAL_CASES
void osif_log(osif_loglvl_t lvl, const char *fmt, ...) { (void)lvl; (void)fmt; }
#endif
int mm_cutoff_enable(uint16_t counts)
{
    assert(counts == 3314 && !rail && !stuck);
    rail = 1;
    ++enables;
    event("load_energized", rail);
    return 0;
}
int mm_cutoff_disable(void)
{
    assert(!mm_release_work_valid() && !granted);
    ++cuts;
    event("cut_request", cuts);
    if (stuck) {
        event("load_energized", rail);
        return -1;
    }
    rail = 0;
    event("load_energized", rail);
    return 0;
}
int board_power_rail_off(void) { ++fallback; return stuck ? -1 : 0; }
int board_hash_rail_off_observed(void) { return !rail; }
void mm_asic_term(pid_t pid) { ++terms; event("terminate_asic", pid > 0); }
int mm_asic_termed(pid_t pid) { (void)pid; return 0; }
void mm_spawn_later(int core, uint64_t when)
{
    assert(core && cuts && when > now);
    ++retries;
    event("core_service_retry", 1);
}
#ifndef B8_THERMAL_CASES
void mm_fan_set_fixed(int duty)
{
    /* The HAL's applied duty is tested independently. */
    assert(cuts);
    fan = duty;
}
#endif
void mm_vf_rail_unknown(void) {}
void mm_vf_set_rail(uint16_t counts) { (void)counts; }
int board_power_read(board_power *p) { (void)p; return -1; }
const hal_psu_ops_t *hal_psu(void)
{
    static const hal_psu_ops_t ops = { .flags = HAL_PSU_F_OFF_CONFIRM };
    return &ops;
}
void mm_ctrl_cmd(const void *data, int len) { (void)data; (void)len; }
void mm_telem_ingest_core(const void *data, int len) { (void)data; (void)len; }
#ifndef B8_THERMAL_CASES
int main(int argc, char **argv)
{
    assert(argc == 2);
    scenario = argv[1];
    int core_death = !strcmp(argv[1], "core-death");
    int asic_death = !strcmp(argv[1], "asic-death");
    int pool_loss = !strcmp(argv[1], "pool-loss");
    int failed = !strcmp(argv[1], "cut-failure");
    assert(core_death || asic_death || pool_loss || failed);
    assert(mm_release_enable(3314) != 0 && !rail && !enables);
    uint32_t job = 71;
    mm_ctrl_cb(MSG_CORE_WORK_LEASE, &job, sizeof job);
    now += CORE_WORK_LEASE_MS;
    assert(!mm_release_work_valid());
    ++job;
    mm_ctrl_cb(MSG_CORE_WORK_LEASE, &job, sizeof job);
    assert(mm_release_enable(3314) == 0 && rail && enables == 1);
    release_grant(1);
    assert(granted == job);
    pid_t core = 120, asic = 121;
    if (pool_loss) {
        uint32_t no_job = 0;
        mm_ctrl_cb(MSG_CORE_WORK_LEASE, &no_job, sizeof no_job);
        assert(release_pool_lost && !rail && !retries);
    } else {
        g_asic_ever_live = 1;
        stuck = failed;
        mm_child_exited(core_death ? core : asic, SIGKILL, &core, &asic);
        assert(terms == 1 && fan > 0 && retries == core_death && g_fault_off);
        assert(core_death ? core == -1 && asic > 0 : core > 0 && asic == -1);
        assert(mm_rail_off_unconfirmed() == failed && rail == failed && fallback == failed);
    }
    release_grant(1);
    assert(!mm_release_work_valid() && cuts == 1 && !granted);
    mm_ctrl_cb(MSG_CORE_WORK_LEASE, &job, sizeof job);
    assert(mm_release_enable(3314) != 0 && enables == 1);
    event("stale_job_restart_denied", 1);
    if (failed) {
        stuck = 0;
        mm_rail_off_retry();
        assert(!mm_rail_off_unconfirmed() && !rail && cuts == 2);
    }
}
#endif
