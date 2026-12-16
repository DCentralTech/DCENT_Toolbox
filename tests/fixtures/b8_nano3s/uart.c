// SPDX-License-Identifier: MIT
// Drive the SDK serializer and FIFO decoder with bytes held in process memory.
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <unistd.h>
#include "driver_avalon.h"

static unsigned char response[256];
static size_t remaining, offset;
static ssize_t memory_read(int fd, void *dst, size_t n)
{
    assert(fd == 42);
    if (n > remaining)
        n = remaining;
    memcpy(dst, response+offset, n);
    remaining -= n;
    offset += n;
    return (ssize_t)n;
}
static ssize_t memory_write(int fd, const void *src, size_t n)
{
    assert(fd == 42);
    printf("%s ", n == 10 ? "poll" : "work");
    for (size_t i = 0; i < n; ++i)
        printf("%02x", ((const unsigned char *)src)[i]);
    puts("");
    return (ssize_t)n;
}
static int memory_select(int nfds, fd_set *readfds, fd_set *w, fd_set *x, struct timeval *timeout)
{
    (void)w; (void)x; (void)timeout;
    assert(nfds == 43 && FD_ISSET(42, readfds));
    return remaining > 0;
}
#define read memory_read
#define write memory_write
#define select memory_select
#include "uart_pro.c"
#undef select
#undef write
#undef read
#include "a3197s_reg.h"

void emit_work(struct toast_work *work, unsigned chip)
{
    uart_hdl[0].fd = 42;
    uart_chip_select(0, chip);
    assert(uart_write_fifo(0, A3197S_WORK_ADDR, &work->nonce,
           (sizeof(*work) - sizeof(work->version))/4, UART_WRITE_MODE) == 0);
}

void incremental_header_kat(void)
{
    uint32_t words[20];
    unsigned char *bytes = (unsigned char *)words;
    for (unsigned i = 0; i < sizeof words; i++)
        bytes[i] = i;
    avalon_job_in input = { .ntime = words[17], .nbits = words[18],
                            .user_note = {0x12345678u, 0xdeadbeefu, 0x2a017856u, 0} };
    memcpy(input.prev_hash, words+1, sizeof input.prev_hash);
    memcpy(input.merkle_root, words+9, sizeof input.merkle_root);
    struct toast_work work;
    avalon_build_work(&input, &work);
    emit_work(&work, 0x12a);
    assert(uart_write_fifo(0, TOAST_NONCEBUF_ADDR, NULL, TOAST_NONCEBUF_FIFO_LEN, UART_READ_MODE) == 0);
}

void decode_response(const char *path, uint32_t *versions, avalon_nonce_out *decoded)
{
    FILE *input = fopen(path,"rb");
    assert(input);
    offset = 0;
    remaining = fread(response, 1, sizeof response, input);
    assert(remaining && remaining < sizeof response && !ferror(input));
    assert(fclose(input) == 0);
    struct toast_nonce raw[TOAST_NONCE_COUNT];
    uint8_t count = 0;
    assert(uart_get_nonce(0, raw, &count, versions) == 0 && count == 1 && remaining == 0);
    avalon_decode_nonce(raw, decoded);
}
