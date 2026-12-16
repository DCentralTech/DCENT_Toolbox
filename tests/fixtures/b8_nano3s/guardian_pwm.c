// SPDX-License-Identifier: GPL-3.0-only
/* Invoke the exact cooling callback installed by the service, in the
 * surviving guardian process. Only the PWM register interface is modeled. */
#define main installed_manager_main
#include "mm_miner_main.c"
#undef main
#include "pwm_model.h"
#include <stdlib.h>

/* The process fixture supplies these operations independently through its
 * cutoff_io table. Calling one from this cooling callback is a regression. */
int board_power_rail_on(uint16_t counts) { (void)counts; abort(); }
int board_power_rail_off(void) { abort(); }
int board_hash_rail_off_observed(void) { abort(); }

int apply_guardian_cooling(void)
{
    guardian_io.emergency_cooling();
    return applied;
}
