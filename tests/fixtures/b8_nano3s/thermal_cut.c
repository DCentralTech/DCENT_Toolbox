// SPDX-License-Identifier: GPL-3.0-only
#define B8_THERMAL_CASES
#include "manager_cut.c"

/* Interpose only the requested-duty observation. Run the actual PID/fault
 * function and forward to the same release fan_dev actuator. */
void record_fan_demand(int duty)
{
    event("fan_requested_duty_x10", duty);
    fan_dev_set_duty_x10(duty);
}
#define fan_dev_set_duty_x10 record_fan_demand
#include "mm_fan.c"
#undef fan_dev_set_duty_x10

static mm_telem_t sample;
void mm_telem_get(mm_telem_t *out) { *out = sample; }
int main(int argc, char **argv)
{
    assert(argc == 2);
    scenario = argv[1];
    int stale = !strcmp(argv[1], "stale-recovery");
    int hot = !strcmp(argv[1], "high-temperature");
    int failed = !strcmp(argv[1], "hot-cut-failure");
    int unreadable = !strcmp(argv[1], "unreadable-tach");
    int stall = !strcmp(argv[1], "stalled-tach");
    int psu = !strcmp(argv[1], "psu-telemetry-loss");
    assert(stale || hot || failed || unreadable || stall || psu);

    fan_dev_install_cut(release_cooling_cut);
    assert(fan_dev_init() == 0 && applied == 10000);
    g_fan_dev_ok = 1;
    g_board.fan_count = 1;
    sample = (mm_telem_t){ .tmax = 42, .tavg = 42, .asic_live = 1,
        .poll_fresh = 1, .in_work = 1 };
    uint32_t seq = 89;
    mm_ctrl_cb(MSG_CORE_WORK_LEASE, &seq, sizeof seq);
    assert(mm_release_enable(3314) == 0);
    release_grant(1);
    assert(granted == seq && rail);

    if (psu) {
        sample.ps_vout_mv = MM_TELEM_VOUT_NONE;
        for (int i = 1; i <= 10; ++i) {
            if (i == 10)
                expected_cuts = 1;
            mm_power_watch(&sample, 802);
            if (i < 10)
                assert(rail && !cuts && !g_fault_off);
        }
        assert(g_fault_off && g_softoff_rsn == MC_SOFTOFF_POWER_FAULT && terms == 1 && cuts == 1);
    } else if (unreadable || stall) {
        tach = unreadable ? -1 : 0;
        pid_t asic = 802;
        for (int i = 0; i < FAN_BELOW_STALL_CNT; i++) {
            if (i == FAN_BELOW_STALL_CNT - 1) expected_cuts = 1;
            fan_health_rule(&g_fan_health, now);
            mm_fan_fault_act(&asic);
            if (i < FAN_BELOW_STALL_CNT - 1)
                assert(!cuts && rail);
            now += 2000;
        }
        assert(g_fault_off && g_softoff_rsn == MC_SOFTOFF_FAN_ERR && terms == 1 && cuts == 1);
    } else {
        if (stale) {
            fan_rule(&g_fan_ctx, now);
            assert(!cuts && rail);
            sample.tmax = sample.tavg = ASIC_TEMP_NONE;
            sample.asic_live = 0;
            fan_rule(&g_fan_ctx, now + TELEM_STALE_FAILSAFE_MS);
            assert(!cuts && rail);
            now += TELEM_STALE_FAILSAFE_MS + 1;
        } else {
            sample.tmax = sample.tavg = FAN_PID_TEMP_MAX + 1;
        }
        stuck = failed;
        expected_cuts = 1;
        fan_rule(&g_fan_ctx, now);
        assert(cuts == 1 && release_cooling_fault && applied == 12000);
        assert(fan_dev_last_duty_x10() == 300 && rail == failed);
        if (failed) {
            assert(mm_rail_off_unconfirmed() && fallback == 1);
            mm_rail_off_retry();
            assert(cuts == 2 && rail && applied == 12000);
            stuck = 0;
            mm_rail_off_retry();
            assert(cuts == 3 && !rail && !mm_rail_off_unconfirmed());
        }
        sample.tmax = sample.tavg = 42;
        sample.asic_live = 1;
        ++now;
        fan_rule(&g_fan_ctx, now);
    }
    assert(!rail && !granted && applied <= 12000);
    mm_ctrl_cb(MSG_CORE_WORK_LEASE, &seq, sizeof seq);
    release_grant(1);
    assert(!granted && enables == 1);
    event("stale_job_restart_denied", 1);
}
