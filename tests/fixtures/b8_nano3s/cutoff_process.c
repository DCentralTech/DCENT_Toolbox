// SPDX-License-Identifier: GPL-3.0-only
/* Exercise the release guardian as an actual process. The GPIO transaction
 * and the independent load sensor deliberately have separate failure modes. */
#include "mm_cutoff.h"
#include <assert.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

extern int apply_guardian_cooling(void);

struct rig {
    atomic_int powered, stuck, failed, cuts, observes, enables, cooling, stale_off, duty_ns;
};
static struct rig *r;
static int enable(uint16_t counts)
{
    assert(counts == 3314 && !r->powered);
    ++r->enables;
    r->powered = 1;
    return 0;
}
static int disable(void)
{
    ++r->cuts;
    if (r->failed) return -1;
    if (!r->stuck) r->powered = 0;
    return 0;
}
static int sense(void) { ++r->observes; return r->stale_off || !r->powered; }
static void cool(void)
{
    assert(r->cuts);
    r->duty_ns = apply_guardian_cooling();
    assert(r->duty_ns == 12000);
    ++r->cooling;
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    alarm(15);
    struct cutoff_io io = { enable, disable, sense, cool };
    r = mmap(NULL, sizeof *r, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    assert(r != MAP_FAILED);
    assert(mm_cutoff_enable(3314) < 0 && mm_cutoff_disable() < 0);
    /* Adopt the orphan for cleanup and verify the process which performed
     * the post-crash cut actually survives the supervisor under test. */
    assert(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
    int ready[2];
    assert(pipe(ready) == 0);
    int missing = !strcmp(argv[1], "missing-feedback");
    int failed = !strcmp(argv[1], "command-failure");
    int stuck = !strcmp(argv[1], "stuck-load");
    int wedged = !strcmp(argv[1], "watchdog");
    int ordinary = !strcmp(argv[1], "supervisor-death");
    int sensor = !strcmp(argv[1], "stuck-off-sensor");
    assert(missing || failed || stuck || wedged || ordinary || sensor);
    pid_t owner = fork();
    assert(owner >= 0);
    if (!owner) {
        close(ready[0]);
        if (missing) io.off_observed = NULL;
        assert(mm_cutoff_arm(&io, "test-guardian.lock") == 0);
        if (missing) {
            assert(mm_cutoff_heartbeat() < 0 && mm_cutoff_enable(3314) < 0 && !r->powered);
        } else if (sensor) {
            r->stale_off = 1;
            assert(mm_cutoff_enable(3314) < 0 && !r->powered && r->enables == 1 && r->cooling);
        } else {
            assert(mm_cutoff_heartbeat() == 0 && mm_cutoff_enable(3314) == 0 && r->powered);
            if (failed || stuck) {
                r->failed = failed;
                r->stuck = stuck;
                assert(mm_cutoff_disable() < 0 && r->powered);
                assert(mm_cutoff_enable(3314) < 0 && r->enables == 1);
            }
        }
        char ok = 'R';
        assert(write(ready[1], &ok, 1) == 1);
        for (;;) pause();
    }
    close(ready[1]);
    char ok = 0;
    assert(read(ready[0], &ok, 1) == 1 && ok == 'R');
    close(ready[0]);
    if (wedged) {
        for (int i = 0; i < 55 && r->powered; i++) usleep(100000);
        assert(!r->powered && r->cooling);
    }
    int prev = r->cuts;
    assert(kill(owner, SIGKILL) == 0);
    int status;
    assert(waitpid(owner, &status, 0) == owner && WIFSIGNALED(status));
    if (missing || failed || stuck) {
        for (int i = 0; i < 25 && r->cuts < prev + 2; i++) usleep(100000);
        assert(r->cuts >= prev + 2 && r->cooling);
        /* A competing manager cannot acquire the unconfirmed guardian's lock. */
        assert(mm_cutoff_arm(&io, "test-guardian.lock") < 0);
        r->failed = r->stuck = 0;
        if (missing) {
            /* This intentionally unresolved fixture has no sensor to repair.
             * End only its test guardian, with the modeled load already off. */
            assert(!r->powered && r->enables == 0);
            char children[100];
            snprintf(children, sizeof children, "/proc/self/task/%d/children", getpid());
            FILE *list = fopen(children, "r");
            int pid;
            assert(list);
            while (fscanf(list, "%d", &pid) == 1) kill(pid, SIGKILL);
            fclose(list);
        }
    }
    while (wait(&status) > 0) {}
    assert(!r->powered && r->enables == !missing);
    assert(missing || (r->cuts >= 2 && r->observes >= 2 && r->cooling));
    assert(r->duty_ns == 12000);
    printf("B8_SAFETY {\"case\":\"%s\",\"rail_enables\":%d,\"cut_attempts\":%d,"
           "\"load_observations\":%d,\"end_powered\":%d,\"cooling_calls\":%d,\"final_pwm_ns\":%d}\n",
           argv[1], (int)r->enables, (int)r->cuts, (int)r->observes,
           (int)r->powered, (int)r->cooling, (int)r->duty_ns);
}
