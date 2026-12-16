// SPDX-License-Identifier: GPL-3.0-only
/* Record the complete i2c-dev message boundary on an ordinary file. */
#include <assert.h>
#include <string.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <linux/i2c.h>
#include <linux/i2c-dev.h>
#include <fcntl.h>
#include <unistd.h>
#include "i2c_dev.h"

static unsigned calls;
static uint8_t chip[8], written;
static int fake_open(const char *path, int flags)
{
    (void)path;
    return open("bus", flags | O_CREAT, 0600);
}
static int fake_ioctl(int fd, unsigned long op, unsigned long arg)
{
    assert(fd >= 0);
    if (op != I2C_RDWR) return 0;
    struct i2c_rdwr_ioctl_data *q = (void *)arg;
    ++calls;
    unsigned addr = q->msgs[0].addr;
    if (q->nmsgs == 2) {
        assert(q->msgs[0].len == 1 && q->msgs[0].flags == 0);
        assert(q->msgs[1].addr == addr && q->msgs[1].flags == I2C_M_RD);
        *q->msgs[1].buf = chip[addr - 0x50];
    } else {
        assert(q->nmsgs == 1 && q->msgs[0].flags == 0);
        if (addr >= 0x50 && addr <= 0x57) chip[addr - 0x50] = 0;
        else written = q->msgs[0].buf[1];
    }
    return q->nmsgs;
}
#define open fake_open
#define ioctl fake_ioctl
#include "i2c_dev.c"
#undef open
#undef ioctl

int main(void)
{
    uint8_t value = 0x93;
    memset(chip, 0xc7, sizeof chip);
    const unsigned slots[] = { I2C_PD, I2C_POWER_E2P };
    for (unsigned s = 0; s < 2; s++) {
        unsigned bus = slots[s];
        assert(i2c_init(bus) == 0);
        for (unsigned addr = 0x50; addr <= 0x57; addr++) {
            unsigned before = calls;
            assert(i2c_write(bus, addr, 0xf0, &value, 1) < 0);
            assert(i2c_write(bus, addr, 0xf0, NULL, 0) < 0);
            assert(i2c_write(bus, addr + 0x80, 0xf0, &value, 1) < 0);
            assert(i2c_write(bus, addr << 1, 0xf0, &value, 1) < 0);
            assert(i2c_write(bus, (addr << 1) | 1, 0xf0, &value, 1) < 0);
            assert(calls == before && chip[addr - 0x50] == 0xc7);
            uint8_t sample = 0;
            assert(i2c_read(bus, addr, 0xf0, &sample, 1) == 0 && sample == 0xc7);
            assert(calls == before + 1);
        }
        unsigned before = calls;
        assert(i2c_write(bus, 0x40, 0x05, &value, 1) == 0);
        assert(calls == before + 1 && written == 0x93);
        assert(i2c_deinit(bus) == 0);
    }
}
