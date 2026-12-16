"""Execute unchanged helper source with file-backed MTD syscall adapters.

This test never opens host device nodes or loads modules. The separate disposable
nandsim guest proof validates the real Linux MTD API behind the same C source.
"""

import hashlib
import os
import shutil
import subprocess

import pytest
from dcent_toolbox.core import s9_nand_tool as tool

EXTENT = 164570
ERASE = 0x20000
WINDOW = 0x200000
NAMES = (
    "boot",
    "uboot",
    "fpga1",
    "fpga2",
    "uboot_env",
    "miner_cfg",
    "recovery",
    "firmware1",
    "firmware2",
    "factory",
)
SIZES = (
    0x80000,
    0x280000,
    WINDOW,
    WINDOW,
    0x80000,
    0x80000,
    0x1600000,
    0x5F00000,
    0x5F00000,
    0x2400000,
)
ADAPTER = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
static int devices[4096];
static void init(void) __attribute__((constructor));
static void init(void) { for(unsigned i=0;i<4096;i++) devices[i]=-1; }
static const char *mapped(const char *path,char *buffer) {
 if(!strncmp(path,"/proc/",6) || !strncmp(path,"/sys/",5) || !strncmp(path,"/dev/mtd",8)) {
  snprintf(buffer,4096,"%s%s",getenv("S9_MODEL_ROOT"),path);return buffer;
 }
 return path;
}
int open(const char *path,int flags,...) {
 mode_t mode=0; if(flags&O_CREAT) { va_list ap;va_start(ap,flags);mode=va_arg(ap,int);va_end(ap); }
 int (*real)(const char *,int,...)=dlsym(RTLD_NEXT,"open");char buffer[4096];
 int fd=real(mapped(path,buffer),flags,mode);
 if(fd>=0 && fd<4096) {
  devices[fd]=-1;unsigned index;char extra;
  if(sscanf(path,"/dev/mtd%u%c",&index,&extra)==1) devices[fd]=(int)index;
 }
 return fd;
}
FILE *fopen(const char *path,const char *mode) {
 FILE *(*real)(const char *,const char *)=dlsym(RTLD_NEXT,"fopen");char buffer[4096];return real(mapped(path,buffer),mode);
}
int fstat(int fd,struct stat *info) {
 int (*real)(int,struct stat *)=dlsym(RTLD_NEXT,"fstat");int rc=real(fd,info);
 if(!rc) info->st_uid=0;
 if(!rc && fd>=0 && fd<4096 && devices[fd]>=0) {
  info->st_mode=(info->st_mode&07777)|S_IFCHR;
  info->st_rdev=makedev(90,devices[fd]*2);
 }
 return rc;
}
uid_t geteuid(void) { return 0; }
static void event(const char *verb,int mtd,unsigned long off,unsigned long size,int rc) {
 FILE *(*real)(const char *,const char *)=dlsym(RTLD_NEXT,"fopen");FILE *f=real(getenv("S9_MODEL_TRACE"),"a");
 if(!f) _exit(92);fprintf(f,"%s %d %lu %lu %d\n",verb,mtd,off,size,rc);fclose(f);
}
static int fails(const char *name,unsigned long offset) {
 const char *value=getenv(name);return value && strtoul(value,NULL,0)==offset;
}
int ioctl(int fd,unsigned long request,...) {
 va_list ap;va_start(ap,request);void *arg=va_arg(ap,void *);va_end(ap);
 if(fd<0 || fd>=4096 || devices[fd]<0) { errno=ENOTTY;return -1; }
 if(request==MEMGETINFO) {
  struct mtd_info_user *info=arg;memset(info,0,sizeof(*info));info->type=MTD_NANDFLASH;
  info->size=0x200000;info->erasesize=0x20000;info->writesize=2048;return 0;
 }
 if(request==MEMGETBADBLOCK) {
  unsigned long block=*(long long *)arg/0x20000;char bads[1024];snprintf(bads,sizeof(bads),"%s",getenv("S9_MODEL_BAD")?getenv("S9_MODEL_BAD"):"");
  for(char *p=strtok(bads,",");p;p=strtok(NULL,",")) if(strtoul(p,NULL,0)==block) return 1;
  return 0;
 }
 if(request==ECCGETSTATS) { memset(arg,0,sizeof(struct mtd_ecc_stats));return 0; }
 if(request==MEMERASE) {
  struct erase_info_user *erase=arg;int rc=fails("S9_MODEL_ERASE_EIO",erase->start)?-1:0;
  event("erase",devices[fd],erase->start,erase->length,rc);
  if(rc) { errno=EIO;return -1; }
  if(erase->start>=0x200000 || erase->length!=0x20000 || erase->start+erase->length>0x200000) _exit(91);
  ssize_t (*real)(int,const void *,size_t,off_t)=dlsym(RTLD_NEXT,"pwrite");char *blank=malloc(erase->length);memset(blank,255,erase->length);
  ssize_t count=real(fd,blank,erase->length,erase->start);free(blank);return count==(ssize_t)erase->length?0:-1;
 }
 errno=ENOTTY;return -1;
}
ssize_t pwrite(int fd,const void *buffer,size_t count,off_t offset) {
 ssize_t (*real)(int,const void *,size_t,off_t)=dlsym(RTLD_NEXT,"pwrite");
 if(fd>=0 && fd<4096 && devices[fd]>=0) {
  if(fails("S9_MODEL_WRITE_EIO",offset)) { event("write",devices[fd],offset,count,-1);errno=EIO;return -1; }
  if(fails("S9_MODEL_PARTIAL",offset)) { event("write",devices[fd],offset,count,1024);return real(fd,buffer,1024,offset); }
  ssize_t rc=real(fd,buffer,count,offset);event("write",devices[fd],offset,count,(int)rc);return rc;
 }
 return real(fd,buffer,count,offset);
}
"""


@pytest.fixture(scope="module")
def executables(tmp_path_factory):
    compiler = shutil.which("gcc")
    if not compiler:
        pytest.skip("native C compiler unavailable")
    directory = tmp_path_factory.mktemp("s9-stock95-c")
    shim = directory / "model.c"
    shim.write_text(ADAPTER)
    library = directory / "model.so"
    binary = directory / "helper"
    subprocess.run(
        [compiler, "-shared", "-fPIC", "-O2", str(shim), "-ldl", "-o", str(library)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            compiler,
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(tool.SOURCE),
            "-o",
            str(binary),
        ],
        check=True,
        capture_output=True,
    )
    return binary, library


@pytest.fixture
def model(tmp_path, executables):
    root = tmp_path / "view"
    for directory in ("proc", "dev", "sys/class/ubi/ubi0"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    rows = "dev: size erasesize name\n"
    for i, (name, size) in enumerate(zip(NAMES, SIZES)):
        rows += f'mtd{i}: {size:08x} 00020000 "{name}"\n'
        directory = root / f"sys/class/mtd/mtd{i}"
        directory.mkdir(parents=True)
        (directory / "name").write_text(name + "\n")
        (directory / "dev").write_text(f"90:{i * 2}\n")
    (root / "proc/mtd").write_text(rows)
    (root / "proc/cmdline").write_text("ubi.mtd=7 root=/dev/ubiblock0_1\n")
    (root / "sys/class/ubi/ubi0/mtd_num").write_text("7\n")
    for i, name in enumerate(("kernel", "rootfs", "rootfs_data")):
        directory = root / f"sys/class/ubi/ubi0_{i}"
        directory.mkdir()
        (directory / "name").write_text(name + "\n")
    for i in (2, 3):
        (root / f"dev/mtd{i}").write_bytes(b"F" * WINDOW)
    payload = tmp_path / "TEST_ONLY-fpga"
    payload.write_bytes(hashlib.shake_256(b"S9 MODEL ONLY").digest(EXTENT))
    trace = tmp_path / "effects"
    env = os.environ.copy()
    env.update(LD_PRELOAD=str(executables[1]), S9_MODEL_ROOT=str(root), S9_MODEL_TRACE=str(trace))
    for name in ("S9_MODEL_BAD", "S9_MODEL_ERASE_EIO", "S9_MODEL_WRITE_EIO", "S9_MODEL_PARTIAL"):
        env.pop(name, None)
    return root, payload, trace, env, executables[0]


def invoke(model, *arguments):
    root, payload, trace, env, binary = model
    result = subprocess.run(
        [str(binary), *map(str, arguments)], env=env, capture_output=True, text=True, timeout=20
    )
    effects = [line.split() for line in trace.read_text().splitlines()] if trace.exists() else []
    return result, effects


@pytest.mark.parametrize("verb", ["stock95-check", "stock95-install"])
def test_active_bank_refuses_before_any_mutation(model, verb):
    result, effects = invoke(model, verb, "fpga1", model[1])
    assert result.returncode == 1 and "active FPGA bank is immutable" in result.stderr
    assert effects == []


@pytest.mark.parametrize(
    "kind",
    [
        "missing",
        "duplicate",
        "noncanonical",
        "actual-mismatch",
        "volume-mismatch",
        "map-extra",
        "map-name",
        "node",
    ],
)
def test_incomplete_identity_refuses_before_any_mutation(model, kind):
    root, payload, *_ = model
    if kind == "missing":
        (root / "proc/cmdline").write_text("root=/dev/ubiblock0_1\n")
    if kind == "duplicate":
        (root / "proc/cmdline").write_text("ubi.mtd=7 ubi.mtd=7\n")
    if kind == "noncanonical":
        (root / "proc/cmdline").write_text("ubi.mtd=07\n")
    if kind == "actual-mismatch":
        (root / "sys/class/ubi/ubi0/mtd_num").write_text("8\n")
    if kind == "volume-mismatch":
        (root / "sys/class/ubi/ubi0_1/name").write_text("foreign\n")
    if kind == "map-extra":
        p = root / "proc/mtd"
        p.write_text(p.read_text() + 'mtd10: 00020000 00020000 "extra"\n')
    if kind == "map-name":
        p = root / "proc/mtd"
        p.write_text(p.read_text().replace('"fpga2"', '"wrong"'))
    if kind == "node":
        (root / "sys/class/mtd/mtd3/dev").write_text("91:6\n")
    result, effects = invoke(model, "stock95-install", "fpga2", payload)
    assert result.returncode == 1, result.stdout
    assert effects == []


@pytest.mark.parametrize("active", [1, 2])
def test_inactive_install_read_verify_preserve_other_bank(model, tmp_path, active):
    root, payload, _, env, _ = model
    bank = 3 - active
    mtd = bank + 1
    (root / "proc/cmdline").write_text(f"ubi.mtd={6 + active}\n")
    (root / "sys/class/ubi/ubi0/mtd_num").write_text(f"{6 + active}\n")
    protected = (root / f"dev/mtd{active + 1}").read_bytes()
    result, effects = invoke(model, "stock95-install", f"fpga{bank}", payload)
    assert result.returncode == 0, result.stderr
    assert "state=readback_verified" in result.stdout
    assert len([e for e in effects if e[0] == "erase"]) == 16
    assert len([e for e in effects if e[0] == "write"]) == 81
    assert all(
        int(e[1]) == mtd and 0 <= int(e[2]) < WINDOW and int(e[2]) + int(e[3]) <= WINDOW
        for e in effects
    )
    assert (root / f"dev/mtd{active + 1}").read_bytes() == protected
    target = tmp_path / "exclusive-read"
    result, _ = invoke(model, "stock95-read", f"fpga{bank}", str(EXTENT), target)
    assert result.returncode == 0, result.stderr
    assert target.read_bytes() == payload.read_bytes()
    result, _ = invoke(model, "stock95-verify", f"fpga{bank}", payload)
    assert result.returncode == 0, result.stderr


def test_known_bad_blocks_skip_only_inside_fixed_window(model):
    root, payload, _, env, _ = model
    env["S9_MODEL_BAD"] = "0,15"
    before = (root / "dev/mtd3").read_bytes()
    result, effects = invoke(model, "stock95-install", "fpga2", payload)
    assert result.returncode == 0, result.stderr
    assert len([e for e in effects if e[0] == "erase"]) == 14
    assert all(int(e[2]) // ERASE not in (0, 15) for e in effects)
    after = (root / "dev/mtd3").read_bytes()
    assert after[:ERASE] == before[:ERASE] and after[15 * ERASE :] == before[15 * ERASE :]
    assert after[ERASE : ERASE + EXTENT] == payload.read_bytes()


def test_capacity_denial_has_zero_erases_or_writes(model):
    root, payload, _, env, _ = model
    env["S9_MODEL_BAD"] = ",".join(map(str, range(15)))
    before = (root / "dev/mtd3").read_bytes()
    result, effects = invoke(model, "stock95-install", "fpga2", payload)
    assert result.returncode == 1 and "insufficient good capacity before erase" in result.stderr
    assert effects == [] and (root / "dev/mtd3").read_bytes() == before


@pytest.mark.parametrize("failure", ["erase", "write", "partial"])
def test_new_runtime_failure_is_terminal_without_escape(model, failure):
    root, payload, _, env, _ = model
    env["S9_MODEL_BAD"] = ",".join(map(str, range(14)))
    offset = 15 * ERASE
    env[
        {
            "erase": "S9_MODEL_ERASE_EIO",
            "write": "S9_MODEL_WRITE_EIO",
            "partial": "S9_MODEL_PARTIAL",
        }[failure]
    ] = str(offset)
    result, effects = invoke(model, "stock95-install", "fpga2", payload)
    assert result.returncode == 1 and "state=readback_verified" not in result.stdout
    assert effects[-1] == (
        ["erase", "3", str(offset), str(ERASE), "-1"]
        if failure == "erase"
        else ["write", "3", str(offset), "2048", "1024" if failure == "partial" else "-1"]
    )
    assert all(int(e[2]) + int(e[3]) <= WINDOW for e in effects)
    assert (root / "dev/mtd2").read_bytes() == b"F" * WINDOW
    assert (root / "dev/mtd3").stat().st_size == WINDOW


@pytest.mark.parametrize("kind", ["extent", "existing", "symlink"])
def test_read_output_admission_preserves_existing_paths(model, tmp_path, kind):
    root, payload, *_ = model
    (root / "dev/mtd2").write_bytes(payload.read_bytes() + b"\xff" * (WINDOW - EXTENT))
    target = tmp_path / "output"
    victim = tmp_path / "victim"
    victim.write_bytes(b"operator bytes")
    if kind == "existing":
        target.write_bytes(b"preserve")
    if kind == "symlink":
        target.symlink_to(victim)
    result, effects = invoke(
        model, "stock95-read", "fpga1", "0164570" if kind == "extent" else str(EXTENT), target
    )
    assert result.returncode == 1
    assert effects == [] and victim.read_bytes() == b"operator bytes"
    if kind == "existing":
        assert target.read_bytes() == b"preserve"
    if kind == "symlink":
        assert target.is_symlink()
    if kind == "extent":
        assert not target.exists()


def test_active_read_and_verify_are_allowed_without_mutations(model, tmp_path):
    root, payload, *_ = model
    (root / "dev/mtd2").write_bytes(payload.read_bytes() + b"\xff" * (WINDOW - EXTENT))
    target = tmp_path / "active-read"
    result, effects = invoke(model, "stock95-read", "fpga1", str(EXTENT), target)
    assert result.returncode == 0, result.stderr
    assert target.read_bytes() == payload.read_bytes() and effects == []
    result, effects = invoke(model, "stock95-verify", "fpga1", payload)
    assert result.returncode == 0, result.stderr
    assert effects == []


def test_wrong_payload_extent_refuses_before_erase(model):
    model[1].write_bytes(b"wrong extent")
    result, effects = invoke(model, "stock95-install", "fpga2", model[1])
    assert result.returncode == 1 and "exact admitted 164570-byte extent" in result.stderr
    assert effects == []
