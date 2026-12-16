/* SPDX-License-Identifier: GPL-3.0-only
 * Fixed physical S9 FPGA windows. Adapted from first_install/am2_nand_window.c.
 * Caller authenticates the payload and erases stock mtd0 after BOTH checks.
 * Known bad blocks are skipped inside the physical window only. New program
 * failures stop immediately. No erase, environment access, selector or reboot.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#define ERASE 131072U
#define PAGE 2048U
#define CAPACITY 2097152U
static void die(const char *s) { fprintf(stderr,"s9-nand-window: %s (errno=%d)\n",s,errno); exit(1); }
static void text(const char *path,char *buf,size_t cap) {
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0) die("identity open");
    ssize_t n=read(fd,buf,cap-1);
    if(n<=0 || n==(ssize_t)cap-1 || close(fd)) die("identity read");
    buf[n]=0; if(buf[n-1]=='\n') buf[n-1]=0;
}
static void layout(void) {
    static const char *names[]={"BOOT.bin-env-dts-kernel","angstram-rootfs","upgrade-rootfs"};
    static const unsigned sizes[]={0x2000000,0x9000000,0x5000000};
    FILE *f=fopen("/proc/mtd","r"); char line[512],name[256],extra; unsigned row=0,index,size,erase;
    if(!f || !fgets(line,sizeof(line),f) || strncmp(line,"dev:",4)) die("partition header");
    while(fgets(line,sizeof(line),f)) {
        if(row>=3 || sscanf(line,"mtd%u: %x %x \"%255[^\"]\" %c",&index,&size,&erase,name,&extra)!=4 ||
           index!=row || size!=sizes[row] || erase!=ERASE || strcmp(name,names[row])) die("stock S9 map differs");
        row++;
    }
    if(ferror(f) || row!=3 || fclose(f)) die("partition inventory");
    text("/sys/class/mtd/mtd0/name",name,sizeof(name));
    if(strcmp(name,names[0])) die("MTD name differs");
}
static void transfer(int fd,void *buf,size_t size,off_t offset,int writing) {
    unsigned char *p=buf;
    while(size) {
        ssize_t n=writing ? pwrite(fd,p,size,offset) : pread(fd,p,size,offset);
        /* Never retry a failed/partial NAND page at a different offset. */
        if(n<=0 || (writing && n!=(ssize_t)size)) die(writing ? "bounded page write failed" : "bounded read failed");
        p+=n; size-=(size_t)n; offset+=n;
    }
}
static void page_read(int fd,void *buf,off_t off) {
    struct mtd_ecc_stats before,after;
    if(ioctl(fd,ECCGETSTATS,&before)) die("ECC status before read unavailable");
    transfer(fd,buf,PAGE,off,0);
    if(ioctl(fd,ECCGETSTATS,&after) || before.failed!=after.failed) die("uncorrectable ECC read");
}
static int stock3_main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"--version")) { puts("dcent-s9-nand-window-v1"); return 0; }
    if(argc!=4 || (strcmp(argv[1],"check") && strcmp(argv[1],"write")))
        die("usage: check|write fpga1|fpga2 FILE");
    unsigned start=!strcmp(argv[2],"fpga1") ? 0x300000 : !strcmp(argv[2],"fpga2") ? 0x500000 : 0;
    if(!start || geteuid()!=0) die("exact window and root required");
    int writing=!strcmp(argv[1],"write"); layout();
    int fd=open("/dev/mtd0",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    struct stat status; struct mtd_info_user info; char identity[128]; unsigned maj,min; char extra;
    if(fd<0 || fstat(fd,&status) || !S_ISCHR(status.st_mode) || ioctl(fd,MEMGETINFO,&info) ||
       info.type!=MTD_NANDFLASH || info.size!=0x2000000 || info.erasesize!=ERASE || info.writesize!=PAGE ||
       flock(fd,(writing ? LOCK_EX : LOCK_SH)|LOCK_NB)) die("MTD identity/geometry/lock");
    text("/sys/class/mtd/mtd0/dev",identity,sizeof(identity));
    if(sscanf(identity,"%u:%u%c",&maj,&min,&extra)!=2 || major(status.st_rdev)!=maj || minor(status.st_rdev)!=min)
        die("MTD character node differs");
    unsigned good_blocks[CAPACITY/ERASE],good=0;
    for(unsigned pos=start;pos<start+CAPACITY;pos+=ERASE) {
        int64_t off=pos;
        int bad=ioctl(fd,MEMGETBADBLOCK,&off);
        if(bad<0) die("unreadable bad-block map in fixed FPGA window");
        if(!bad) good_blocks[good++]=pos;
    }
    int source=open(argv[3],O_RDONLY|O_CLOEXEC|O_NOFOLLOW); struct stat old,new;
    if(source<0 || fstat(source,&old) || !S_ISREG(old.st_mode) || old.st_size<=0 || old.st_size>CAPACITY)
        die("ordinary payload extent");
    size_t length=(size_t)old.st_size,padded=(length+PAGE-1)/PAGE*PAGE;
    if(padded>(size_t)good*ERASE) die("insufficient good capacity inside fixed FPGA window");
    if(!writing) {
        if(close(source) || close(fd)) die("check close");
        printf("state=checked\ngood_capacity=%u\nbytes=%zu\n",good*ERASE,length); return 0;
    }
    unsigned char *payload=malloc(padded),page[PAGE]; if(!payload) die("allocation");
    memset(payload,0xff,padded); transfer(source,payload,length,0,0);
    if(fstat(source,&new) || old.st_size!=new.st_size || old.st_mtim.tv_sec!=new.st_mtim.tv_sec ||
       old.st_mtim.tv_nsec!=new.st_mtim.tv_nsec || close(source)) die("payload changed");
    /* Verify the caller's erase completed BEFORE the first bounded write. */
    for(unsigned pos=0;pos<good*ERASE;pos+=PAGE) {
        unsigned physical=good_blocks[pos/ERASE]+pos%ERASE;
        page_read(fd,page,physical);
        for(unsigned i=0;i<PAGE;i++) if(page[i]!=0xff) die("FPGA window is not erased");
    }
    /* mtdchar writable close performs mtd_sync. Keep a distinct read-only
       description/flock alive while closing the independent writer. */
    int writer=open("/dev/mtd0",O_RDWR|O_CLOEXEC|O_NOFOLLOW); struct stat reopened;
    if(writer<0 || fstat(writer,&reopened) || !S_ISCHR(reopened.st_mode) || reopened.st_rdev!=status.st_rdev ||
       reopened.st_ino!=status.st_ino || reopened.st_dev!=status.st_dev) die("writer node changed");
    for(size_t pos=0;pos<padded;pos+=PAGE) {
        unsigned physical=good_blocks[pos/ERASE]+pos%ERASE;
        transfer(writer,payload+pos,PAGE,physical,1);
    }
    if(close(writer)) die("NAND sync/close");
    for(unsigned pos=0;pos<good*ERASE;pos+=PAGE) {
        unsigned physical=good_blocks[pos/ERASE]+pos%ERASE;
        page_read(fd,page,physical);
        if(pos<padded) { if(memcmp(page,payload+pos,PAGE)) die("FPGA readback differs"); }
        else for(unsigned i=0;i<PAGE;i++) if(page[i]!=0xff) die("FPGA erased tail differs");
    }
    free(payload); if(close(fd)) die("close");
    printf("state=readback_verified\nwindow=%s\nbytes=%zu\n",argv[2],length); return 0;
}

/* Qualified ten-row S9 profile: each FPGA is its own 2 MiB MTD partition.
 * Authentication belongs to the signed-capsule coordinator. These commands
 * independently admit the physical map, running kernel/UBI identity and extent.
 * No argument or environment variable can select/override the active bank.
 */
#define STOCK95_BYTES 164570U
struct stock95_window {
    int fd;
    unsigned bank, mtd, count, good[CAPACITY/ERASE];
    struct stat identity;
};
static const char *stock95_names[] = {
    "boot", "uboot", "fpga1", "fpga2", "uboot_env", "miner_cfg",
    "recovery", "firmware1", "firmware2", "factory"
};
static const unsigned stock95_sizes[] = {
    0x80000,0x280000,0x200000,0x200000,0x80000,0x80000,
    0x1600000,0x5f00000,0x5f00000,0x2400000
};
static void stock95_layout(void) {
    FILE *f=fopen("/proc/mtd","r");
    char line[512],name[256],extra; unsigned row=0,index,size,erase;
    if(!f || !fgets(line,sizeof(line),f) || strncmp(line,"dev:",4)) die("stock95 partition header");
    while(fgets(line,sizeof(line),f)) {
        if(row>=10 || sscanf(line,"mtd%u: %x %x \"%255[^\"]\" %c",&index,&size,&erase,name,&extra)!=4 ||
           index!=row || size!=stock95_sizes[row] || erase!=ERASE || strcmp(name,stock95_names[row]))
            die("stock95 exact ten-row map differs");
        row++;
    }
    if(ferror(f) || row!=10 || fclose(f)) die("stock95 partition inventory");
}
static unsigned stock95_active(void) {
    char cmdline[8192],value[128],path[128];
    unsigned kernel=0,count=0;
    text("/proc/cmdline",cmdline,sizeof(cmdline));
    char *save=NULL;
    for(char *token=strtok_r(cmdline," \t\r\n",&save);token;token=strtok_r(NULL," \t\r\n",&save)) {
        if(strncmp(token,"ubi.mtd=",8)) continue;
        count++;
        const char *arg=token+8;
        if(!strcmp(arg,"7") || !strcmp(arg,"firmware1") ||
           !strcmp(arg,"7,2048") || !strcmp(arg,"firmware1,2048")) kernel=1;
        else if(!strcmp(arg,"8") || !strcmp(arg,"firmware2") ||
                !strcmp(arg,"8,2048") || !strcmp(arg,"firmware2,2048")) kernel=2;
        else die("stock95 running kernel UBI selector is not exact");
    }
    if(count!=1 || !kernel) die("stock95 running kernel UBI selector is absent or ambiguous");
    text("/sys/class/ubi/ubi0/mtd_num",value,sizeof(value));
    if(strcmp(value,kernel==1 ? "7" : "8")) die("stock95 kernel and actual UBI0 disagree");
    snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/name",kernel==1 ? 7U : 8U);
    text(path,value,sizeof(value));
    if(strcmp(value,kernel==1 ? "firmware1" : "firmware2")) die("stock95 active MTD name differs");
    static const char *volumes[]={"kernel","rootfs","rootfs_data"};
    for(unsigned i=0;i<3;i++) {
        snprintf(path,sizeof(path),"/sys/class/ubi/ubi0_%u/name",i);
        text(path,value,sizeof(value));
        if(strcmp(value,volumes[i])) die("stock95 actual active UBI0 volume identity differs");
    }
    return kernel;
}
static void stock95_inactive(unsigned bank) {
    if(stock95_active()==bank) die("stock95 active FPGA bank is immutable");
}
static void stock95_open(struct stock95_window *w,unsigned bank,int mutation) {
    memset(w,0,sizeof(*w)); w->fd=-1; w->bank=bank; w->mtd=bank+1;
    stock95_layout();
    /* Even a capacity check cannot authorize the active bank for mutation. */
    if(mutation) stock95_inactive(bank);
    char path[128],value[128],extra; unsigned maj,min;
    snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/name",w->mtd);
    text(path,value,sizeof(value));
    if(strcmp(value,stock95_names[w->mtd])) die("stock95 FPGA MTD name differs");
    snprintf(path,sizeof(path),"/dev/mtd%u",w->mtd);
    w->fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    struct mtd_info_user info;
    if(w->fd<0 || fstat(w->fd,&w->identity) || !S_ISCHR(w->identity.st_mode) ||
       ioctl(w->fd,MEMGETINFO,&info) || info.type!=MTD_NANDFLASH || info.size!=CAPACITY ||
       info.erasesize!=ERASE || info.writesize!=PAGE || flock(w->fd,(mutation ? LOCK_EX : LOCK_SH)|LOCK_NB))
        die("stock95 FPGA MTD identity/geometry/lock");
    snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/dev",w->mtd);
    text(path,value,sizeof(value));
    if(sscanf(value,"%u:%u%c",&maj,&min,&extra)!=2 ||
       major(w->identity.st_rdev)!=maj || minor(w->identity.st_rdev)!=min)
        die("stock95 FPGA character node differs");
    for(unsigned pos=0;pos<CAPACITY;pos+=ERASE) {
        int64_t offset=pos;
        int bad=ioctl(w->fd,MEMGETBADBLOCK,&offset);
        if(bad<0) die("stock95 unreadable bad-block map");
        if(!bad) w->good[w->count++]=pos;
    }
    if(((STOCK95_BYTES+PAGE-1)/PAGE)*PAGE>w->count*ERASE)
        die("stock95 insufficient good capacity before erase");
}
static unsigned char *stock95_payload(const char *path) {
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW); struct stat before,after;
    if(fd<0 || fstat(fd,&before) || !S_ISREG(before.st_mode) || before.st_size!=STOCK95_BYTES)
        die("stock95 payload must have exact admitted 164570-byte extent");
    unsigned padded=(STOCK95_BYTES+PAGE-1)/PAGE*PAGE;
    unsigned char *payload=malloc(padded);
    if(!payload) die("stock95 payload allocation");
    memset(payload,0xff,padded); transfer(fd,payload,STOCK95_BYTES,0,0);
    if(fstat(fd,&after) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino ||
       before.st_size!=after.st_size || before.st_mtim.tv_sec!=after.st_mtim.tv_sec ||
       before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec || before.st_ctim.tv_sec!=after.st_ctim.tv_sec ||
       before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec || close(fd)) die("stock95 payload changed");
    return payload;
}
static void stock95_read_logical(struct stock95_window *w,unsigned char *output) {
    unsigned char page[PAGE]; unsigned copied=0;
    for(unsigned logical=0;copied<STOCK95_BYTES;logical+=PAGE) {
        if(logical/PAGE >= w->count*ERASE/PAGE) die("stock95 logical read escapes fixed window");
        unsigned physical=w->good[logical/ERASE]+logical%ERASE;
        page_read(w->fd,page,physical);
        unsigned amount=STOCK95_BYTES-copied;
        if(amount>PAGE) amount=PAGE;
        memcpy(output+copied,page,amount); copied+=amount;
    }
}
static void stock95_verify_installed(struct stock95_window *w,const unsigned char *payload) {
    unsigned padded=(STOCK95_BYTES+PAGE-1)/PAGE*PAGE;
    unsigned char page[PAGE];
    for(unsigned logical=0;logical<w->count*ERASE;logical+=PAGE) {
        unsigned physical=w->good[logical/ERASE]+logical%ERASE;
        page_read(w->fd,page,physical);
        if(logical<padded) {
            if(memcmp(page,payload+logical,PAGE)) die("stock95 installed logical readback differs");
        } else for(unsigned i=0;i<PAGE;i++) if(page[i]!=0xff) die("stock95 erased tail differs");
    }
}
static void stock95_install(struct stock95_window *w,const unsigned char *payload) {
    /* All capacity/source checks have completed before opening a writer. */
    char path[128]; snprintf(path,sizeof(path),"/dev/mtd%u",w->mtd);
    int writer=open(path,O_RDWR|O_CLOEXEC|O_NOFOLLOW); struct stat current;
    if(writer<0 || fstat(writer,&current) || !S_ISCHR(current.st_mode) ||
       current.st_rdev!=w->identity.st_rdev || current.st_ino!=w->identity.st_ino ||
       current.st_dev!=w->identity.st_dev) die("stock95 writable MTD node changed");
    for(unsigned i=0;i<w->count;i++) {
        stock95_inactive(w->bank);
        struct erase_info_user erase={.start=w->good[i],.length=ERASE};
        if(erase.start>=CAPACITY || erase.length>CAPACITY-erase.start) die("stock95 erase escaped fixed window");
        if(ioctl(writer,MEMERASE,&erase)) die("stock95 bounded erase failed");
    }
    unsigned char page[PAGE];
    for(unsigned logical=0;logical<w->count*ERASE;logical+=PAGE) {
        unsigned physical=w->good[logical/ERASE]+logical%ERASE;
        page_read(w->fd,page,physical);
        for(unsigned i=0;i<PAGE;i++) if(page[i]!=0xff) die("stock95 good window is not erased");
    }
    unsigned padded=(STOCK95_BYTES+PAGE-1)/PAGE*PAGE;
    for(unsigned logical=0;logical<padded;logical+=PAGE) {
        stock95_inactive(w->bank);
        unsigned physical=w->good[logical/ERASE]+logical%ERASE;
        if(physical>=CAPACITY || PAGE>CAPACITY-physical) die("stock95 page escaped fixed window");
        transfer(writer,(void *)(payload+logical),PAGE,physical,1);
    }
    if(close(writer)) die("stock95 NAND sync/close");
    stock95_verify_installed(w,payload);
}
static int stock95_main(int argc,char **argv) {
    if(geteuid()!=0) die("stock95 requires root");
    int read=argc==5 && !strcmp(argv[1],"stock95-read");
    int check=argc==4 && !strcmp(argv[1],"stock95-check");
    int verify=argc==4 && !strcmp(argv[1],"stock95-verify");
    int install=argc==4 && !strcmp(argv[1],"stock95-install");
    if(!(read || check || verify || install))
        die("usage: stock95-read fpga1|fpga2 164570 EXCLUSIVE_OUT | stock95-check|stock95-verify|stock95-install fpga1|fpga2 FILE");
    unsigned bank=!strcmp(argv[2],"fpga1") ? 1U : !strcmp(argv[2],"fpga2") ? 2U : 0U;
    if(!bank || (read && strcmp(argv[3],"164570"))) die("stock95 exact bank/extent required");
    struct stock95_window w; stock95_open(&w,bank,check || install);
    unsigned char *payload=NULL;
    if(read) {
        payload=malloc(STOCK95_BYTES); if(!payload) die("stock95 read allocation");
        stock95_read_logical(&w,payload);
        int out=open(argv[4],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        struct stat output;
        if(out<0 || fstat(out,&output) || !S_ISREG(output.st_mode) || output.st_nlink!=1 ||
           output.st_uid!=geteuid() || (output.st_mode&0777)!=0600) die("stock95 exclusive output admission");
        transfer(out,payload,STOCK95_BYTES,0,1);
        if(fsync(out) || close(out)) die("stock95 output durability");
    } else {
        payload=stock95_payload(argv[3]);
        if(install) stock95_install(&w,payload);
        else if(verify) {
            unsigned char *observed=malloc(STOCK95_BYTES);
            if(!observed) die("stock95 verify allocation");
            stock95_read_logical(&w,observed);
            if(memcmp(observed,payload,STOCK95_BYTES)) die("stock95 logical readback differs");
            free(observed);
        }
    }
    free(payload); if(close(w.fd)) die("stock95 close");
    printf("profile=am1-s9-stock95-v1\nstate=%s\nwindow=fpga%u\nbytes=%u\nphysical_limit=%u\n",
           check ? "checked" : read ? "read_complete" : "readback_verified",bank,STOCK95_BYTES,CAPACITY);
    return 0;
}
/* Carrier-only read authority. Physical env banks never skip a bad PEB;
 * crossing into the second bank would destroy their independence. The RAM
 * caller joins these raw CRC/flag snapshots with warning-free full fwtools
 * inventories before mutation and again before releasing its global epoch.
 * This verb opens NAND read-only and only creates an exclusive ordinary file.
 */
#define CARRIER_ENV_BYTES 0x20000U
static uint32_t carrier_env_crc(const unsigned char *data,size_t size) {
    uint32_t crc=0xffffffffU;
    for(size_t i=0;i<size;i++) {
        crc^=data[i];
        for(unsigned bit=0;bit<8;bit++) crc=(crc>>1)^((crc&1U) ? 0xedb88320U : 0U);
    }
    return crc^0xffffffffU;
}
static void carrier_env_validate(const unsigned char *data) {
    uint32_t stored=(uint32_t)data[0]|((uint32_t)data[1]<<8)|
        ((uint32_t)data[2]<<16)|((uint32_t)data[3]<<24);
    if(carrier_env_crc(data+5,CARRIER_ENV_BYTES-5)!=stored) die("carrier env copy CRC differs");
    unsigned terminated=0,end=0;
    for(unsigned i=5;i<CARRIER_ENV_BYTES-1;i++)
        if(!data[i] && !data[i+1]) { terminated=1; end=i; break; }
    if(!terminated) die("carrier env copy lacks complete inventory terminator");
    /* fw_printenv emits values without escaping. An embedded newline can
     * masquerade as another key and survive a text comparison after batch
     * rollback changed the actual NUL-delimited inventory. Refuse before
     * projecting either independently CRC-valid physical bank to text. */
    for(unsigned i=5;i<end;i++)
        if(data[i]=='\n' || data[i]=='\r') die("carrier env record contains inline LF/CR");
}
static int carrier_env_main(int argc,char **argv) {
    if(argc!=3 || strcmp(argv[1],"carrier-env-read") || geteuid()!=0)
        die("usage: carrier-env-read EXCLUSIVE_OUT (root required)");
    stock95_layout();
    char value[128],extra; unsigned maj,min;
    static const char *keys[]={"name","size","erasesize","writesize","type"};
    static const char *values[]={"uboot_env","524288","131072","2048","nand"};
    for(unsigned i=0;i<5;i++) {
        char path[128]; snprintf(path,sizeof(path),"/sys/class/mtd/mtd4/%s",keys[i]);
        text(path,value,sizeof(value)); if(strcmp(value,values[i])) die("carrier env sysfs geometry differs");
    }
    text("/sys/class/mtd/mtd4/dev",value,sizeof(value));
    if(sscanf(value,"%u:%u%c",&maj,&min,&extra)!=2) die("carrier env sysfs device malformed");
    int fd=open("/dev/mtd4",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    struct stat identity; struct mtd_info_user info;
    if(fd<0 || fstat(fd,&identity) || !S_ISCHR(identity.st_mode) ||
       identity.st_uid!=0 || identity.st_gid!=0 ||
       ((identity.st_mode&0777)!=0600 && (identity.st_mode&0777)!=0640 && (identity.st_mode&0777)!=0660) ||
       major(identity.st_rdev)!=maj || minor(identity.st_rdev)!=min ||
       ioctl(fd,MEMGETINFO,&info) || info.type!=MTD_NANDFLASH || info.size!=0x80000 ||
       info.erasesize!=ERASE || info.writesize!=PAGE || flock(fd,LOCK_SH|LOCK_NB))
        die("carrier env character identity/geometry/lock differs");
    unsigned char *pair=malloc(2*CARRIER_ENV_BYTES),page[PAGE];
    if(!pair) die("carrier env pair allocation");
    for(unsigned bank=0;bank<2;bank++) {
        int64_t physical=(int64_t)bank*CARRIER_ENV_BYTES;
        if(ioctl(fd,MEMGETBADBLOCK,&physical)!=0) die("carrier physical env bank is bad or unreadable");
        for(unsigned offset=0;offset<CARRIER_ENV_BYTES;offset+=PAGE)
            page_read(fd,pair+bank*CARRIER_ENV_BYTES+offset,(off_t)physical+offset);
        carrier_env_validate(pair+bank*CARRIER_ENV_BYTES);
    }
    /* A stable CRC-valid pair is copied, never a mixture observed while a
     * foreign writer was finishing. No offset remapping is possible. */
    for(unsigned offset=0;offset<2*CARRIER_ENV_BYTES;offset+=PAGE) {
        page_read(fd,page,offset);
        if(memcmp(page,pair+offset,PAGE)) die("carrier env pair changed during read");
    }
    if(close(fd)) die("carrier env read close");
    int out=open(argv[2],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat output;
    if(out<0 || fstat(out,&output) || !S_ISREG(output.st_mode) || output.st_uid!=0 ||
       output.st_gid!=0 || output.st_nlink!=1 || (output.st_mode&0777)!=0600)
        die("carrier exclusive env output admission");
    transfer(out,pair,2*CARRIER_ENV_BYTES,0,1);
    if(fsync(out) || close(out)) die("carrier env snapshot durability");
    printf("state=carrier_env_pair_read\nbytes=%u\nheader_bytes=5\ncopy0_offset=0\ncopy0_flags=%u\ncopy1_offset=%u\ncopy1_flags=%u\n",
           2*CARRIER_ENV_BYTES,pair[4],CARRIER_ENV_BYTES,pair[CARRIER_ENV_BYTES+4]);
    free(pair); return 0;
}
/* Stock3 boot-path write hardening (WP-39): fixed physical windows for FSBL,
 * U-Boot, fallback FIT and both initial U-Boot env copies. No caller-selected
 * MTD or offset is accepted; mtd1 ("angstram-rootfs") stays outside write
 * authority. Unlike the good-block-mapped FPGA mirrors, fixed boot/env windows
 * refuse any bad physical block in their required extent and refuse any newly
 * corrected or uncorrectable ECC event on freshly programmed critical pages.
 */
static void page_read_strict(int fd,void *buf,off_t off) {
    struct mtd_ecc_stats before,after;
    if(ioctl(fd,ECCGETSTATS,&before)) die("stock3 ECC status before strict read unavailable");
    transfer(fd,buf,PAGE,off,0);
    if(ioctl(fd,ECCGETSTATS,&after)) die("stock3 ECC status after strict read unavailable");
    if(after.failed!=before.failed) die("uncorrectable ECC read on stock3 boot page");
    if(after.corrected!=before.corrected) die("corrected ECC bitflip refused on fresh stock3 boot page");
}
struct stock3_boot_region {
    const char *role;
    unsigned mtd;
    unsigned mtd_size;
    const char *mtd_name;
    unsigned start;
    unsigned limit;
    int exact_env;
};
static const struct stock3_boot_region stock3_boot_regions[]={
    {"fsbl",  0U, 0x2000000U, "BOOT.bin-env-dts-kernel", 0x000000U, 0x080000U, 0},
    {"uboot", 0U, 0x2000000U, "BOOT.bin-env-dts-kernel", 0x080000U, 0x280000U, 0},
    {"env1",  0U, 0x2000000U, "BOOT.bin-env-dts-kernel", 0x700000U, 0x020000U, 1},
    {"env2",  0U, 0x2000000U, "BOOT.bin-env-dts-kernel", 0x720000U, 0x020000U, 1},
    {"fit",   2U, 0x5000000U, "upgrade-rootfs",          0x000000U, 0x1600000U, 0},
};
static const struct stock3_boot_region *stock3_boot_find(const char *role) {
    for(size_t i=0;i<sizeof(stock3_boot_regions)/sizeof(stock3_boot_regions[0]);i++)
        if(!strcmp(stock3_boot_regions[i].role,role)) return &stock3_boot_regions[i];
    return NULL;
}
static int stock3_boot_open_mtd(unsigned mtd,unsigned expected_size,const char *expected_name,
                                int writing,struct stat *status_out) {
    if(mtd!=0U && mtd!=2U) die("stock3 boot MTD outside admitted devices");
    layout();
    char path[128],value[128],expected_size_str[32],extra;
    unsigned maj=0,min=0;
    snprintf(expected_size_str,sizeof(expected_size_str),"%u",expected_size);
    static const char *keys[]={"name","size","erasesize","writesize","type"};
    const char *values[]={expected_name,expected_size_str,"131072","2048","nand"};
    for(unsigned i=0;i<5U;i++) {
        snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/%s",mtd,keys[i]);
        text(path,value,sizeof(value));
        if(strcmp(value,values[i])) die("stock3 boot sysfs geometry differs");
    }
    snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/dev",mtd);
    text(path,value,sizeof(value));
    if(sscanf(value,"%u:%u%c",&maj,&min,&extra)!=2) die("stock3 boot sysfs device malformed");
    snprintf(path,sizeof(path),"/dev/mtd%u",mtd);
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    struct mtd_info_user info;
    struct mtd_ecc_stats ecc;
    if(fd<0 || fstat(fd,status_out) || !S_ISCHR(status_out->st_mode) ||
       major(status_out->st_rdev)!=maj || minor(status_out->st_rdev)!=min ||
       ioctl(fd,MEMGETINFO,&info) || info.type!=MTD_NANDFLASH || info.size!=expected_size ||
       info.erasesize!=ERASE || info.writesize!=PAGE ||
       flock(fd,(writing ? LOCK_EX : LOCK_SH)|LOCK_NB))
        die("stock3 boot MTD identity/geometry/lock differs");
    if(ioctl(fd,ECCGETSTATS,&ecc)) die("stock3 boot ECC status unavailable");
    return fd;
}
static unsigned char *stock3_boot_load_payload(const char *path,unsigned limit,int exact_env,
                                               size_t *length_out,size_t *padded_out) {
    int src=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    struct stat before,after;
    if(src<0 || fstat(src,&before) || !S_ISREG(before.st_mode) || before.st_size<=0)
        die("stock3 boot payload must be a non-empty regular file");
    if(exact_env) {
        if((uint64_t)before.st_size!=CARRIER_ENV_BYTES)
            die("stock3 env payload must have exact 131072-byte extent");
    } else if((uint64_t)before.st_size>(uint64_t)limit) {
        die("stock3 boot payload exceeds fixed window limit");
    }
    size_t length=(size_t)before.st_size;
    size_t padded=((length+PAGE-1U)/PAGE)*PAGE;
    size_t required=((padded+ERASE-1U)/ERASE)*ERASE;
    if(padded>(size_t)limit || required>(size_t)limit)
        die("stock3 page-rounded boot payload exceeds fixed window limit");
    unsigned char *payload=malloc(padded);
    if(!payload) die("stock3 boot payload allocation");
    memset(payload,0xff,padded);
    transfer(src,payload,length,0,0);
    if(fstat(src,&after) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino ||
       before.st_size!=after.st_size || before.st_mtim.tv_sec!=after.st_mtim.tv_sec ||
       before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec || before.st_ctim.tv_sec!=after.st_ctim.tv_sec ||
       before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec || close(src))
        die("stock3 boot payload changed during read");
    if(exact_env) {
        if(payload[4]==0xff) die("stock3 env record flag byte is invalid");
        carrier_env_validate(payload);
    }
    *length_out=length;
    *padded_out=padded;
    return payload;
}
static void stock3_boot_check_blocks(int fd,const struct stock3_boot_region *r,size_t required) {
    if(!required || required>(size_t)r->limit || (size_t)r->start+required>(size_t)r->mtd_size)
        die("stock3 fixed boot extent escapes partition bounds");
    for(size_t pos=0;pos<required;pos+=ERASE) {
        int64_t off=(int64_t)r->start+(int64_t)pos;
        int bad=ioctl(fd,MEMGETBADBLOCK,&off);
        if(bad<0) die("stock3 unreadable bad-block map in fixed boot window");
        if(bad!=0) die("stock3 bad physical block in fixed boot window");
    }
}
static void stock3_boot_verify_readback(int fd,const struct stock3_boot_region *r,
                                        const unsigned char *payload,size_t padded,size_t required) {
    unsigned char page[PAGE];
    unsigned char *env_copy=NULL;
    if(r->exact_env) {
        env_copy=malloc(CARRIER_ENV_BYTES);
        if(!env_copy) die("stock3 env readback allocation");
    }
    for(size_t pos=0;pos<required;pos+=PAGE) {
        off_t physical=(off_t)r->start+(off_t)pos;
        page_read_strict(fd,page,physical);
        if(pos<padded) {
            if(memcmp(page,payload+pos,PAGE)) die("stock3 boot readback differs");
            if(env_copy && pos+PAGE<=CARRIER_ENV_BYTES) memcpy(env_copy+pos,page,PAGE);
        } else {
            for(unsigned i=0;i<PAGE;i++)
                if(page[i]!=0xff) die("stock3 boot erased tail differs");
        }
    }
    if(env_copy) {
        if(env_copy[4]==0xff) die("stock3 env readback flag byte is invalid");
        carrier_env_validate(env_copy);
        free(env_copy);
    }
}
static int stock3_boot_verify_fpga(const char *role,const char *path) {
    unsigned start=!strcmp(role,"fpga1") ? 0x300000U : !strcmp(role,"fpga2") ? 0x500000U : 0U;
    if(!start) die("stock3 FPGA verify requires fpga1 or fpga2");
    struct stat status;
    int fd=stock3_boot_open_mtd(0U,0x2000000U,"BOOT.bin-env-dts-kernel",0,&status);
    size_t length=0,padded=0;
    unsigned char *payload=stock3_boot_load_payload(path,CAPACITY,0,&length,&padded);
    unsigned good_blocks[CAPACITY/ERASE],good=0;
    for(unsigned pos=start;pos<start+CAPACITY;pos+=ERASE) {
        int64_t off=pos;
        int bad=ioctl(fd,MEMGETBADBLOCK,&off);
        if(bad<0) die("unreadable bad-block map in fixed FPGA window");
        if(!bad) good_blocks[good++]=pos;
    }
    if(padded>(size_t)good*ERASE) die("insufficient good capacity inside fixed FPGA window");
    unsigned char page[PAGE];
    for(size_t pos=0;pos<(size_t)good*ERASE;pos+=PAGE) {
        unsigned physical=good_blocks[pos/ERASE]+(unsigned)(pos%ERASE);
        page_read(fd,page,(off_t)physical);
        if(pos<padded) {
            if(memcmp(page,payload+pos,PAGE)) die("stock3 FPGA readback differs");
        } else {
            for(unsigned i=0;i<PAGE;i++)
                if(page[i]!=0xff) die("stock3 FPGA erased tail differs");
        }
    }
    free(payload);
    if(close(fd)) die("stock3 FPGA verify close");
    printf("state=readback_verified\nrole=%s\nmtd=0\noffset=0x%x\nbytes=%zu\npadded=%zu\n",
           role,start,length,padded);
    return 0;
}
static int stock3_boot_main(int argc,char **argv) {
    if(geteuid()!=0) die("stock3 boot operations require root");
    if(argc!=4) die("usage: stock3-boot-check|stock3-boot-program|stock3-boot-verify ROLE FILE");
    int is_check=!strcmp(argv[1],"stock3-boot-check");
    int is_program=!strcmp(argv[1],"stock3-boot-program");
    int is_verify=!strcmp(argv[1],"stock3-boot-verify");
    if(!(is_check || is_program || is_verify))
        die("usage: stock3-boot-check|stock3-boot-program|stock3-boot-verify ROLE FILE");
    if(is_verify && (!strcmp(argv[2],"fpga1") || !strcmp(argv[2],"fpga2")))
        return stock3_boot_verify_fpga(argv[2],argv[3]);
    const struct stock3_boot_region *r=stock3_boot_find(argv[2]);
    if(!r) die("stock3 boot role must be fsbl, uboot, fit, env1 or env2");
    struct stat status;
    int fd=stock3_boot_open_mtd(r->mtd,r->mtd_size,r->mtd_name,is_program,&status);
    size_t length=0,padded=0;
    unsigned char *payload=stock3_boot_load_payload(argv[3],r->limit,r->exact_env,&length,&padded);
    size_t required=((padded+ERASE-1U)/ERASE)*ERASE;
    stock3_boot_check_blocks(fd,r,required);
    if(is_check) {
        free(payload);
        if(close(fd)) die("stock3 boot check close");
        printf("state=checked\nrole=%s\nmtd=%u\noffset=0x%x\nbytes=%zu\npadded=%zu\n",
               r->role,r->mtd,r->start,length,padded);
        return 0;
    }
    if(is_program) {
        unsigned char page[PAGE];
        for(size_t pos=0;pos<required;pos+=PAGE) {
            off_t physical=(off_t)r->start+(off_t)pos;
            page_read_strict(fd,page,physical);
            for(unsigned i=0;i<PAGE;i++)
                if(page[i]!=0xff) die("stock3 boot window is not erased before program");
        }
        char path[128];
        snprintf(path,sizeof(path),"/dev/mtd%u",r->mtd);
        int writer=open(path,O_RDWR|O_CLOEXEC|O_NOFOLLOW);
        struct stat reopened;
        if(writer<0 || fstat(writer,&reopened) || !S_ISCHR(reopened.st_mode) ||
           reopened.st_rdev!=status.st_rdev || reopened.st_ino!=status.st_ino ||
           reopened.st_dev!=status.st_dev)
            die("stock3 boot writer node changed");
        for(size_t pos=0;pos<padded;pos+=PAGE) {
            off_t physical=(off_t)r->start+(off_t)pos;
            if((size_t)r->start+pos+PAGE>(size_t)r->mtd_size || pos+PAGE>(size_t)r->limit)
                die("stock3 boot page write escaped fixed window");
            transfer(writer,payload+pos,PAGE,physical,1);
        }
        if(close(writer)) die("stock3 boot NAND sync/close");
        stock3_boot_verify_readback(fd,r,payload,padded,required);
        free(payload);
        if(close(fd)) die("stock3 boot program close");
        printf("state=programmed_verified\nrole=%s\nmtd=%u\noffset=0x%x\nbytes=%zu\npadded=%zu\n",
               r->role,r->mtd,r->start,length,padded);
        return 0;
    }
    stock3_boot_verify_readback(fd,r,payload,padded,required);
    free(payload);
    if(close(fd)) die("stock3 boot verify close");
    printf("state=readback_verified\nrole=%s\nmtd=%u\noffset=0x%x\nbytes=%zu\npadded=%zu\n",
           r->role,r->mtd,r->start,length,padded);
    return 0;
}
int main(int argc,char **argv) {
    if(argc>1 && !strcmp(argv[1],"carrier-env-read")) return carrier_env_main(argc,argv);
    if(argc==2 && !strcmp(argv[1],"--capabilities")) {
        puts("stock3-check-write-v1\nstock95-read-verify-inactive-install-v1"); return 0;
    }
    if(argc>1 && !strncmp(argv[1],"stock95-",8)) return stock95_main(argc,argv);
    if(argc>1 && !strncmp(argv[1],"stock3-boot-",12)) return stock3_boot_main(argc,argv);
    return stock3_main(argc,argv);
}
