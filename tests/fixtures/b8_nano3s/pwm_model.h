// SPDX-License-Identifier: GPL-3.0-only
#include <assert.h>
#include "fan_dev.h"
#include "board/board_tables.h"
#include "osif.h"
#include "timer.h"
#include "pwm_sys.h"

const board_fan_t board_fans[] = { BOARD_FAN_ROWS };
const size_t board_fan_count = 1;
static int applied, observed_error, cuts, expected_cuts, reject;

int pwm_pad_resolve(unsigned pad, int *chip, int *ch)
{
    assert(pad == 3);
    *chip = 0;
    *ch = 0;
    return 0;
}
int pwm_init(int chip, int ch) { return chip || ch; }
int pwm_set_period(int chip, int ch, int period) { return chip || ch || period != 40000; }
int pwm_set_status(int chip, int ch, int enable) { return chip || ch || enable != ENABLE; }
int pwm_get_duty(int chip, int ch, int *result)
{
    *result = applied + observed_error;
    return chip || ch;
}
int pwm_set_duty(int chip, int ch, int ns)
{
    assert(!chip && !ch);
    assert(cuts >= expected_cuts);
    assert(ns >= 0 && ns <= 12000);
    if (reject) return -1;
    applied = ns;
#ifdef B8_THERMAL_CASES
    event("pwm_duty_ns", ns);
#endif
    return 0;
}
static int tach = -1;
int timer_init(unsigned int t) { return t == 1 ? 0 : -1; }
int get_timer_count(unsigned int *v, int index)
{
    assert(index == 0);
    if (tach < 0) return -1;
    *v = (unsigned)tach;
    return sizeof *v;
}
void osif_log(osif_loglvl_t lvl, const char *fmt, ...) { (void)lvl; (void)fmt; }
