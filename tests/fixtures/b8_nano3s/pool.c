// SPDX-License-Identifier: MIT
#include <assert.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "core_stratum.c"

void incremental_header_kat(void);
int dispatch_job(const mc_asic_job *job, struct toast_work *work);
void decode_response(const char *path, uint32_t *versions, avalon_nonce_out *decoded);

static mc_asic_job dispatched;
static uint32_t lease;
static int submits, revocations, closures;
uint64_t osif_now_ms(void) { return now_ms(); }
void osif_sleep_ms(uint32_t ms) { (void)ms; }
void osif_log(osif_loglvl_t level, const char *fmt, ...) { (void)level; (void)fmt; }
osif_status_t osif_ipc_send(osif_ipc_t *h, uint32_t type, const void *data, int len)
{
    (void)h;
    if (type == MSG_ASIC_JOB) {
        assert(len == sizeof dispatched);
        memcpy(&dispatched, data, sizeof dispatched);
    } else if (type == MSG_ASIC_REVOKE) {
        assert(len == 0);
        ++revocations;
    } else if (type == MSG_CORE_WORK_LEASE) {
        assert(len == sizeof lease);
        memcpy(&lease, data, sizeof lease);
    }
    return OSIF_OK;
}
static int record_submission(void *io, const char *line)
{
    (void)io;
    ++submits;
    printf("submit %s\n", line);
    return 0;
}
void __wrap_stratum_tcp_shutdown(stratum_transport *t)
{
    assert(t && t == g_stratum.t);
    ++closures;
}
/* Link the real SV1 session driver. Replace its socket boundary with single-process I/O. */
static unsigned connects, dialogue;
static int primary_session, broken_json;
static int request_id;
static const char *backup_job;

static int record_handshake(void *io, const char *line)
{
    (void)io;
    const char *id = strstr(line, "\"id\"");
    assert(id);
    request_id = atoi(strchr(id, ':') + 1);
    assert(request_id > 0);
    return 0;
}
static int backup_line(void *io, char *buf, size_t cap)
{
    (void)io;
    switch (++dialogue) {
    case 1: return snprintf(buf, cap, "{\"id\":%d,\"result\":{\"version-rolling\":false}}", request_id);
    case 2: return snprintf(buf, cap, "{\"id\":%d,\"result\":[[],\"00\",4]}", request_id);
    case 3: return snprintf(buf, cap, "{\"id\":%d,\"result\":true}", request_id);
    case 4: return snprintf(buf, cap, "%s", backup_job);
    default:
        assert(lease && dispatched.seq == lease);
        assert(dialogue == 5);
        if (connects == 1 && broken_json)
            return snprintf(buf, cap, "{bad");
        return 0; // Last usable job lost on EOF.
    }
}
int __wrap_stratum_tcp_connect(stratum_transport *t, const char *host, int port)
{
    assert(port == 1);
    if (++connects == 1) {
        assert(!strcmp(host, "fixture.invalid"));
        if (!primary_session)
            return STRATUM_CONNECT_TIMEOUT;
    } else {
        assert(connects == 2 && !strcmp(host, "backup.invalid"));
    }
    dialogue = 0;
    t->io = NULL;
    t->send_line = record_handshake;
    t->recv_line = backup_line;
    return STRATUM_CONNECT_OK;
}
void __wrap_stratum_tcp_close(stratum_transport *t)
{
    (void)t;
    if (primary_session && connects == 1)
        assert(!lease && !g_stratum.have_job && g_dead_seq == 1);
    else
        assert(connects == 2 && !lease && !g_stratum.have_job);
}

static void post(const char *router, const char *file, const char *op)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        execl(router, router, file, op, (char *)NULL);
        _exit(127);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "kat")) {
        incremental_header_kat();
        return 0;
    }
    if (argc == 4) {
        primary_session = strcmp(argv[1], "failover") != 0;
        broken_json = !strcmp(argv[1], "malformed-session");
        assert(!primary_session || broken_json || !strcmp(argv[1], "ended-session"));
        core_pool_watch(argv[2]);
        pool_set pools;
        pool_init(&pools, 1000, 60000);
        post(argv[3], argv[2], "pair");
        core_pool_refresh(&pools);
        assert(pools.count == 2);
        mc_pipeline pipe;
        mc_pipeline_init(&pipe);
        g_stratum.pipe = &pipe;
        char line[16000];
        assert(fgets(line, sizeof line, stdin));
        backup_job = line;
        pool_session_once(&pools, &pipe);
        assert(connects == 1 && !lease && !pools.pools[0].alive);
        assert(primary_session ? dialogue == 5 && g_dead_seq == 1 : dialogue == 0 && g_dead_seq == 0);
        pool_session_once(&pools, &pipe);
        assert(connects == 2 && dialogue == 5 && !lease && !g_stratum.t && revocations);
        sv1_free(&pipe.sv1);
        return 0;
    }
    assert(argc == 8);
    core_pool_watch(argv[1]);
    pool_set pools;
    pool_init(&pools, 1000, 60000);
    core_pool_refresh(&pools);
    assert(pools.count == 0 && lease == 0);
    post(argv[7], argv[1], NULL);
    core_pool_refresh(&pools);
    assert(pools.count == 1 && lease == 0);
    mc_pipeline pipe;
    mc_pipeline_init(&pipe);
    stratum_transport transport = { .send_line = record_submission };
    g_stratum.t = &transport;
    g_stratum.pipe = &pipe;
    publish_active_pool(0);

    sv1_client client;
    sv1_init(&client);
    client.state = SV1_SUBSCRIBED;
    snprintf(client.xnonce1, sizeof client.xnonce1, "%s", argv[2]);
    client.xnonce2_size = 4;
    client.version_mask = strtoul(argv[3], NULL, 16);
    client.version_rolling = client.version_mask != 0;
    client.difficulty = strtod(argv[4], NULL);
    client.next_diff = client.difficulty;
    char line[16000];
    assert(fgets(line,sizeof line,stdin));
    sv1_event event;
    core_session_ctx ctx = { .pipe=&pipe, .user="b8", .start_ms=now_ms() };
    assert(sv1_feed_line(&client, line, &event) == 0 && event.type == SV1_EV_NOTIFY);
    assert(on_sv1_event(&ctx, &client, &event) == 0 && !lease && !dispatched.seq);
    client.state = SV1_AUTHORIZED;
    event.type = SV1_EV_AUTHORIZED;
    uint64_t received = ctx.pending_job_at;
    ctx.pending_job_at -= STRATUM_RECV_TIMEOUT_S * 1000u;
    assert(on_sv1_event(&ctx, &client, &event) == 0 && !lease && !dispatched.seq);
    assert(!ctx.pending_job_at);
    ctx.pending_job_at = received - 2000u;
    assert(on_sv1_event(&ctx, &client, &event) == 0);
    assert(g_stratum.have_job && dispatched.seq == 1 && lease == 1);
    assert(atomic_load(&g_job_at_ms) == received - 2000u && !ctx.pending_job_at);

    struct toast_work work;
    assert(dispatch_job(&dispatched, &work) == 0);
    avalon_nonce_out record;
    decode_response(argv[5], work.version, &record);
    nonce_cb(MSG_ASIC_NONCE, &record, sizeof record);
    int want = atoi(argv[6]);
    assert(submits == want);
    nonce_cb(MSG_ASIC_NONCE, &record, sizeof record);
    assert(submits == want);
    if (want)
        assert(pipe.dups == 1);
    // A malformed clean replacement retires outstanding work.
    strcpy(client.job.nbits, "invalid");
    on_notify(&ctx, &client, 0);
    assert(!g_stratum.have_job && !lease && revocations > 0);
    nonce_cb(MSG_ASIC_NONCE, &record, sizeof record);
    assert(submits == want);
    strcpy(client.job.nbits, "1701ffff");
    on_notify(&ctx, &client, 0);
    assert(lease == 2);
    core_lease_tick();
    assert(lease == 2 && !closures);
    atomic_store(&g_job_at_ms, now_ms() - STRATUM_RECV_TIMEOUT_S * 1000u);
    core_lease_tick();
    assert(!g_stratum.have_job && !lease && closures == 1);
    session_drop();
    assert(!g_stratum.t && !lease && g_dead_seq == 2);
    // The same running core observes the next saved pool before reconnect.
    g_stratum.t = &transport;
    g_stratum.release_closing = 0;
    post(argv[7], argv[1], "replace");
    core_lease_tick();
    assert(g_stratum.release_closing && !lease && closures == 2);
    session_drop();
    core_pool_refresh(&pools);
    assert(pools.count == 1 && !strcmp(pools.pools[0].url, "stratum+tcp://next.invalid:1"));
    pool_set restarted;
    pool_init(&restarted, 1000, 60000);
    assert(pool_config_load(&restarted, argv[1]) == 1 && same_config(&restarted, &pools));
    sv1_free(&client);
    sv1_free(&pipe.sv1);
}
