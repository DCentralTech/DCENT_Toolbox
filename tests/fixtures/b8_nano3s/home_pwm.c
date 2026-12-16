// SPDX-License-Identifier: GPL-3.0-only
#include "pwm_model.h"
static void revoke(void) { ++cuts; }
int main(void)
{
    fan_dev_install_cut(revoke);
    assert(fan_dev_init() == 0 && applied == 10000);
    fan_dev_set_duty_x10(298);
    assert(applied == 11920 && fan_dev_last_duty_x10() == 298);
    /* First demand above Home and upstream stale/fault maximum both revoke
     * before applying the capped PWM output. */
    expected_cuts = 1;
    fan_dev_set_duty_x10(301);
    assert(cuts == 1 && applied == 12000);
    expected_cuts = 2;
    fan_dev_set_duty_x10(1000);
    assert(cuts == 2 && applied == 12000 && fan_dev_last_duty_x10() == 300);
    reject = 1;
    fan_dev_set_duty_x10(150);
    assert(cuts == 3 && applied == 12000 && fan_dev_last_duty_x10() == -1);
    reject = 0;
    observed_error = 100;
    fan_dev_set_duty_x10(200);
    assert(cuts == 4 && fan_dev_last_duty_x10() == -1);
    observed_error = 0;
    fan_dev_set_duty_x10(200);
    assert(applied == 8000 && fan_dev_last_duty_x10() == 200);
}
