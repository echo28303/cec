/* Test executable preload only. The production node never links this library.
 * A caller must set an exact CEC database path and create the configured arm
 * file after opening that database. Only its numbered RocksDB WAL is affected.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static atomic_flag fired = ATOMIC_FLAG_INIT;
static int target(int fd) {
    const char *db = getenv("CEC_TEST_WAL_DATABASE");
    const char *arm = getenv("CEC_TEST_WAL_ARM");
    if (!db || db[0] != '/' || !arm || access(arm, F_OK) != 0) return 0;
    char link[64], path[PATH_MAX];
    int n = snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    if (n < 0 || (size_t)n >= sizeof(link)) return 0;
    ssize_t len = readlink(link, path, sizeof(path) - 1);
    if (len <= 0) return 0;
    path[len] = 0;
    size_t prefix = strlen(db);
    if (strncmp(path, db, prefix) || path[prefix] != '/') return 0;
    const char *name = path + prefix + 1;
    if (*name < '0' || *name > '9') return 0;
    while (*name >= '0' && *name <= '9') ++name;
    return strcmp(name, ".log") == 0;
}
static int mode_is(const char *mode) {
    const char *actual = getenv("CEC_TEST_WAL_MODE");
    return actual && strcmp(actual, mode) == 0;
}
ssize_t write(int fd, const void *bytes, size_t count) {
    ssize_t (*real_write)(int,const void *,size_t) = dlsym(RTLD_NEXT,"write");
    if (target(fd) && (mode_is("tear") || mode_is("enospc")) && !atomic_flag_test_and_set(&fired)) {
        if (mode_is("enospc")) { errno=ENOSPC; return -1; }
        if (count > 1) (void)real_write(fd,bytes,count/2);
        (void)syscall(SYS_kill,getpid(),SIGKILL);
        _exit(89);
    }
    return real_write(fd,bytes,count);
}
int fdatasync(int fd) {
    int (*real_sync)(int) = dlsym(RTLD_NEXT,"fdatasync");
    if (mode_is("sync") && target(fd) && !atomic_flag_test_and_set(&fired)) { errno=EIO;return -1; }
    return real_sync(fd);
}
int fsync(int fd) {
    int (*real_sync)(int) = dlsym(RTLD_NEXT,"fsync");
    if (mode_is("sync") && target(fd) && !atomic_flag_test_and_set(&fired)) { errno=EIO;return -1; }
    return real_sync(fd);
}
