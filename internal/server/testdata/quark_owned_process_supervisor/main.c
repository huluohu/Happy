/* Owned Linux fixture supervisor. No credential or vendor integration. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define HAPPY_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define HAPPY_ARCH AUDIT_ARCH_AARCH64
#else
#error Unsupported owned supervisor architecture
#endif

#define AT_TARGET 4
#define DENY_CALL(NR)                                              \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (NR), 0, 1),                \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0xffff))

static int restrict_syscalls(void) {
    const struct sock_filter rules[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HAPPY_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        DENY_CALL(SYS_openat),
        DENY_CALL(SYS_openat2),
        DENY_CALL(SYS_open_by_handle_at),
#ifdef SYS_open
        DENY_CALL(SYS_open),
#endif
#ifdef SYS_creat
        DENY_CALL(SYS_creat),
#endif
#ifdef SYS_mkdir
        DENY_CALL(SYS_mkdir),
#endif
#ifdef SYS_unlink
        DENY_CALL(SYS_unlink),
#endif
#ifdef SYS_rename
        DENY_CALL(SYS_rename),
#endif
#ifdef SYS_link
        DENY_CALL(SYS_link),
#endif
#ifdef SYS_symlink
        DENY_CALL(SYS_symlink),
#endif
#ifdef SYS_mknod
        DENY_CALL(SYS_mknod),
#endif
        DENY_CALL(SYS_mkdirat),
        DENY_CALL(SYS_unlinkat),
        DENY_CALL(SYS_renameat),
        DENY_CALL(SYS_renameat2),
        DENY_CALL(SYS_linkat),
        DENY_CALL(SYS_symlinkat),
        DENY_CALL(SYS_mknodat),
        DENY_CALL(SYS_truncate),
        DENY_CALL(SYS_execve),
        DENY_CALL(SYS_memfd_create),
        DENY_CALL(SYS_socket),
        DENY_CALL(SYS_socketpair),
        DENY_CALL(SYS_io_uring_setup),
        DENY_CALL(SYS_ptrace),
        DENY_CALL(SYS_process_vm_readv),
        DENY_CALL(SYS_process_vm_writev),
        DENY_CALL(SYS_pidfd_getfd),
        DENY_CALL(SYS_bpf),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    const struct sock_fprog p = {
        .len = (unsigned short)(sizeof(rules) / sizeof(rules[0])),
        .filter = (struct sock_filter *)rules,
    };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p);
}

int main(int argc, char **argv, char **envp) {
    if (argc != 3) return 64;
    const int mask = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    int seals = fcntl(AT_TARGET, F_GET_SEALS);
    if (seals < 0 || (seals & mask) != mask) return 70;
    if (fcntl(3, F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(AT_TARGET, F_SETFD, FD_CLOEXEC) < 0) return 70;
    const struct rlimit artifact = {16UL << 20, 16UL << 20};
    const struct rlimit core_dump = {0, 0};
    if (setrlimit(RLIMIT_FSIZE, &artifact) < 0 ||
        setrlimit(RLIMIT_CORE, &core_dump) < 0) return 70;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        restrict_syscalls() < 0) return 70;
    syscall(SYS_execveat, AT_TARGET, "", argv, envp, AT_EMPTY_PATH);
    return 70;
}
