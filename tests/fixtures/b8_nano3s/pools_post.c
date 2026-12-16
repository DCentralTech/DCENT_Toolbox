// SPDX-License-Identifier: MIT
// Reuse the SDK's in-memory web session and file-backed config writer stubs.
#define main sdk_router_regression
#include "test_router.c"
#undef main
#include <assert.h>
int main(int argc, char **argv)
{
    assert(argc == 2 || argc == 3);
    snprintf(cred.user, sizeof cred.user, "admin");
    snprintf(cred.pass, sizeof cred.pass, "%s", CRED_PASS);
    cred.loaded = 1;
    ctx.creds = &cred;
    ctx.telemetry = &tele;
    ctx.pool_conf = argv[1];
    web_response r;
    char out[2048];
    const char *form = "pool1=stratum%2Btcp%3A%2F%2Ffixture.invalid%3A1&worker1=b8&passwd1=x";
    if (argc == 3) {
        if (!strcmp(argv[2], "pair")) {
            const char *pair = "pool1=stratum%2Btcp%3A%2F%2Ffixture.invalid%3A1&worker1=b8&passwd1=x"
                               "&pool2=stratum%2Btcp%3A%2F%2Fbackup.invalid%3A1&worker2=b8&passwd2=x";
            rest(WEB_POST,"/api/v1/pools",NULL,pair,NULL,1,out,sizeof out,&r);
            assert(r.status == 200 && !g_rebooted);
            return 0;
        }
        assert(!strcmp(argv[2], "replace"));
        const char *next = "pool1=stratum%2Btcp%3A%2F%2Fnext.invalid%3A1&worker1=b8&passwd1=x";
        rest(WEB_POST,"/api/v1/pools",NULL,next,NULL,1,out,sizeof out,&r);
        assert(r.status == 200 && !g_rebooted);
        return 0;
    }
    assert(access(argv[1], F_OK) != 0);
    rest(WEB_POST,"/api/v1/pools",NULL,form,NULL,0,out,sizeof out,&r);
    assert(r.status == 401 && access(argv[1], F_OK) != 0);
    rest(WEB_POST,"/api/v1/pools",NULL,"",NULL,1,out,sizeof out,&r);
    assert(r.status == 400 && access(argv[1], F_OK) != 0);
    ctx.pool_conf = NULL;
    rest(WEB_POST,"/api/v1/pools",NULL,form,NULL,1,out,sizeof out,&r);
    assert(r.status == 500 && access(argv[1], F_OK) != 0);
    ctx.pool_conf = argv[1];
    for (int i=0; i<2; i++) {
        rest(WEB_POST,"/api/v1/pools",NULL,form,NULL,1,out,sizeof out,&r);
        assert(r.status == 200 && strstr(out, "saved; waiting for usable pool work"));
    }
    assert(!g_rebooted);
}
