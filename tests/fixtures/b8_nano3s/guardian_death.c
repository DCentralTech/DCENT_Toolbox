// SPDX-License-Identifier: GPL-3.0-only
#define main installed_manager_main
#include "mm_miner_main.c"
#undef main
#include <assert.h>
#include <stdio.h>
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>

struct board_model { int powered, attempts; pid_t actuator; };
static struct board_model *board;
static uint32_t grant;
static int enable(uint16_t counts)
{
    assert(counts == 3314);
    board->actuator = getpid();
    board->powered = 1;
    return 0;
}
int board_power_rail_off(void)
{
    board->powered = 0;
    ++board->attempts;
    return 0;
}
int board_hash_rail_off_observed(void) { return !board->powered; }
static void cooling(void) {}
const hal_psu_ops_t *hal_psu(void)
{
    static const hal_psu_ops_t ops = { .flags = HAL_PSU_F_OFF_CONFIRM };
    return &ops;
}
int board_power_read(board_power *p) { (void)p; return -1; }
void mm_vf_set_rail(uint16_t v) { (void)v; }
void mm_vf_rail_unknown(void) {}
uint64_t osif_now_ms(void) { return 9999; }
void osif_log(osif_loglvl_t l, const char *fmt, ...) { (void)l; (void)fmt; }
osif_status_t osif_ipc_send(osif_ipc_t *ch, uint32_t type, const void *buf, int len)
{
    (void)ch;
    assert(type == MSG_MM_WORK_GRANT && len == sizeof grant);
    memcpy(&grant, buf, sizeof grant);
    return OSIF_OK;
}
int main(void)
{
    board = mmap(NULL, sizeof *board, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    assert(board != MAP_FAILED);
    const struct cutoff_io io = { enable, board_power_rail_off, board_hash_rail_off_observed, cooling };
    assert(mm_cutoff_arm(&io, "fixture.lock") == 0);
    update_lease(55);
    assert(mm_release_enable(3314) == 0 && board->powered);
    release_grant(1);
    assert(grant == 55);
    pid_t actuator = board->actuator;
    assert(actuator > 1 && actuator != getpid() && kill(actuator, SIGKILL) == 0);
    int status = 0;
    assert(waitpid(actuator, &status, 0) == actuator && WIFSIGNALED(status));
    assert(mm_cutoff_heartbeat() < 0 && board->powered);
    int before = board->attempts;
    /* Production fallback when the manager loop observes control loss. */
    assert(rail_power_off() == HAL_PSU_RAIL_E_UNCONFIRMED);
    assert(!grant && !board->powered && board->attempts == before + 1);
    assert(mm_rail_off_unconfirmed() && !mm_release_work_valid());
    update_lease(56);
    assert(mm_release_enable(3314) != 0 && !board->powered);
    puts("B8_SAFETY {\"case\":\"guardian-death\",\"load_remained_on_after_death\":true,"
         "\"fallback_cut\":true,\"load_on_after_fallback\":false,\"restart_inhibited\":true}");
}
