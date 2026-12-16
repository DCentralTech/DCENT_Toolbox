// SPDX-License-Identifier: GPL-3.0-only
/* Reuse the original SDK recording I2C/GPIO model intact. The first test
 * invocation separately runs its complete original assertions. */
#define main sdk_original_dcdc_protection
#include "test_dcdc_protection.c"
#undef main

int main(void)
{
    const hal_psu_ops_t *psu = hal_psu();
    uint16_t watts = 0;
    const int writes[][2] = {{DCDC, 0xf8}, {INA, 0x00}, {INA, 0x05}};
    for (size_t i = 0; i < sizeof writes / sizeof writes[0]; ++i) {
        reset();
        fail_write(writes[i][0], writes[i][1]);
        assert(psu->rail_on(VOL_ENUM) != HAL_PSU_RAIL_OK && !energized && pin == GPIO_LOW);
    }
    const int reads[][2] = {{DCDC, 0xf8}, {INA, 0x02}};
    for (size_t i = 0; i < sizeof reads / sizeof reads[0]; ++i) {
        reset();
        fail_read(reads[i][0], reads[i][1], -1);
        assert(psu->rail_on(VOL_ENUM) != HAL_PSU_RAIL_OK && !energized && pin == GPIO_LOW);
    }
    const int budget[][2] = {{PD, 0x02}, {PD, 0x19}, {PD, 0x18}};
    for (size_t i = 0; i < sizeof budget / sizeof budget[0]; ++i) {
        reset();
        fail_write(budget[i][0], budget[i][1]);
        assert(psu->pout_limit(&watts) < 0 && !watts && !energized && pin == GPIO_LOW);
    }
    reset();
    fail_init = 1;
    assert(psu->rail_on(VOL_ENUM) != HAL_PSU_RAIL_OK && !energized && pin == GPIO_LOW);
    reset();
    bus_mv(1000);
    assert(psu->rail_on(VOL_ENUM) != HAL_PSU_RAIL_OK && !energized && pin == GPIO_LOW);
    reset();
    assert(psu->pout_limit(&watts) == 0 && watts);
    assert(psu->rail_on(VOL_ENUM) == HAL_PSU_RAIL_OK && energized == 1 && pin == GPIO_HIGH);
    assert(psu->rail_off() == HAL_PSU_RAIL_OK && pin == GPIO_LOW);
    puts("B8_PSU {\"negative_cases\":10,\"unexpected_enables\":0,\"positive_enables\":1}");
}
