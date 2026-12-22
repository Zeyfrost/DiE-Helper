/* Debugger checks as Linux programs do them (only scanned, never run). One program per check, chosen by -DCASE_<name>:
   hostile ones quit without a word or need the check to work; the harmless ones (CASE_B_*) use the same functions for
   an ordinary purpose. None of them does more than print or exit. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NOINLINE __attribute__((noinline))
/* keeps a short loop a loop at -O2 */
#define PLAIN_LOOP _Pragma("clang loop unroll(disable) vectorize(disable) interleave(disable)")

static NOINLINE int work(int n)
{
    int nResult = 7;

    for (int i = 0; i < n + 20; i++) {
        nResult = nResult * 31 + (i ^ n);
    }

    return nResult;
}

/* the number behind "name:" in /proc/self/status, or -1 */
static NOINLINE int status_value(const char *pszName)
{
    char szLine[256];
    int nResult = -1;
    FILE *pFile = fopen("/proc/self/status", "r");

    if (!pFile) {
        return -1;
    }

    while (fgets(szLine, sizeof(szLine), pFile)) {
        if (strncmp(szLine, pszName, strlen(pszName)) == 0) {
            nResult = atoi(szLine + strlen(pszName));
            break;
        }
    }

    fclose(pFile);

    return nResult;
}

static inline unsigned long long ticks(void)
{
    unsigned int nLow, nHigh;
    __asm__ volatile("rdtsc" : "=a"(nLow), "=d"(nHigh));

    return ((unsigned long long)nHigh << 32) | nLow;
}

/* ---------------------------------------------------------------- hostile */

#if defined(CASE_PTRACE_LIBC)
int main(int argc, char **argv)
{
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) {
        _exit(1);
    }

    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_PTRACE_RAW)
static inline long raw_ptrace(void)
{
    long nResult;
#ifdef __x86_64__
    register long r10 __asm__("r10") = 0;
    __asm__ volatile("syscall" : "=a"(nResult) : "a"(101L), "D"(0L), "S"(0L), "d"(0L), "r"(r10) : "rcx", "r11", "memory");
#else
    __asm__ volatile("int $0x80" : "=a"(nResult) : "a"(26), "b"(0), "c"(0), "d"(0), "S"(0) : "memory");
#endif
    return nResult;
}

int main(int argc, char **argv)
{
    if (raw_ptrace() < 0) {
        _exit(1);
    }

    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_TRACERPID)
int main(int argc, char **argv)
{
    if (status_value("TracerPid:") > 0) {
        exit(1);
    }

    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_PARENT)
static NOINLINE int parent_is_debugger(void)
{
    char szPath[64];
    char szName[64] = {0};
    snprintf(szPath, sizeof(szPath), "/proc/%d/comm", (int)getppid());
    FILE *pFile = fopen(szPath, "r");

    if (!pFile) {
        return 0;
    }

    if (!fgets(szName, sizeof(szName), pFile)) {
        szName[0] = 0;
    }

    fclose(pFile);

    return strstr(szName, "gdb") || strstr(szName, "strace") || strstr(szName, "ltrace") || strstr(szName, "radare2");
}

int main(int argc, char **argv)
{
    if (parent_is_debugger()) {
        exit(1);
    }

    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_NANOMITE)
/* the child stops at int3; only the parent, its debugger, knows how to go on */
static NOINLINE int child(int n)
{
    long nValue = n;
    ptrace(PTRACE_TRACEME, 0, 0, 0);

    for (int i = 0; i < 4; i++) {
        __asm__ volatile("int3" : "+a"(nValue));
    }

    printf("%ld\n", nValue);
    return 0;
}

int main(int argc, char **argv)
{
    pid_t nPid = fork();
    int nStatus = 0;

    if (nPid == 0) {
        return child(argc);
    }

    while ((waitpid(nPid, &nStatus, 0) == nPid) && WIFSTOPPED(nStatus)) {
        struct user_regs_struct regs;

        if (WSTOPSIG(nStatus) != SIGTRAP) {
            ptrace(PTRACE_KILL, nPid, 0, 0);
            break;
        }

        ptrace(PTRACE_GETREGS, nPid, 0, &regs);
#ifdef __x86_64__
        regs.rax = regs.rax * 3 + (regs.rip & 0xF);
#else
        regs.eax = regs.eax * 3 + (regs.eip & 0xF);
#endif
        ptrace(PTRACE_SETREGS, nPid, 0, &regs);
        ptrace(PTRACE_CONT, nPid, 0, 0);
    }

    return 0;
}

#elif defined(CASE_SCAN_CC)
static NOINLINE int has_breakpoint(const unsigned char *p, int nSize)
{
    PLAIN_LOOP
    for (int i = 0; i < nSize; i++) {
        if (p[i] == 0xCC) {
            return 1;
        }
    }

    return 0;
}

int main(int argc, char **argv)
{
    if (has_breakpoint((const unsigned char *)&work, 32)) {
        exit(1);
    }

    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_SIGTRAP)
static volatile sig_atomic_t g_bHandled = 0;

static void on_trap(int nSignal)
{
    g_bHandled = 1;
}

int main(int argc, char **argv)
{
    signal(SIGTRAP, on_trap);
    __asm__ volatile("int3");

    if (!g_bHandled) {
        exit(1); /* a debugger swallowed it */
    }

    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_RDTSC)
int main(int argc, char **argv)
{
    unsigned long long nStart = ticks();
    int nResult = work(argc);

    if (ticks() - nStart > 0x1000000) {
        exit(1);
    }

    printf("%d\n", nResult);
    return 0;
}

#elif defined(CASE_CLOCK)
int main(int argc, char **argv)
{
    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    int nResult = work(argc);
    clock_gettime(CLOCK_MONOTONIC, &end);

    if (end.tv_sec - start.tv_sec > 1) {
        exit(1);
    }

    printf("%d\n", nResult);
    return 0;
}

#elif defined(CASE_DUMPABLE)
int main(int argc, char **argv)
{
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_PRELOAD)
int main(int argc, char **argv)
{
    if (getenv("LD_PRELOAD")) {
        exit(1);
    }

    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_PTRACE_MIX)
static unsigned char g_data[] = {0x2A, 0x27, 0x2E, 0x2E, 0x2D, 0x62, 0x35, 0x2D, 0x30, 0x2E, 0x26, 0x00};

int main(int argc, char **argv)
{
    /* 0 without a debugger, -1 with one: the text comes out wrong then, and nothing says why */
    unsigned char nAnswer = (unsigned char)ptrace(PTRACE_TRACEME, 0, 0, 0);

    PLAIN_LOOP
    for (int i = 0; i < 11; i++) {
        g_data[i] ^= (unsigned char)(nAnswer + 0x42);
    }

    puts((const char *)g_data);
    return 0;
}

#elif defined(CASE_PTRACE_MSG)
int main(int argc, char **argv)
{
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) {
        fprintf(stderr, "cannot be traced: %s\n", strerror(errno));
        return 1;
    }

    printf("%d\n", work(argc));
    return 0;
}

/* ---------------------------------------------------------------- harmless */

#elif defined(CASE_B_TRACER)
int main(int argc, char **argv)
{
    int nStatus = 0;
    struct user_regs_struct regs;

    if (argc < 2) {
        fprintf(stderr, "usage: %s pid\n", argv[0]);
        return 2;
    }

    pid_t nPid = atoi(argv[1]);

    if (ptrace(PTRACE_ATTACH, nPid, 0, 0) == -1) {
        perror("attach");
        return 1;
    }

    waitpid(nPid, &nStatus, 0);
    ptrace(PTRACE_GETREGS, nPid, 0, &regs);
#ifdef __x86_64__
    printf("at %llx\n", (unsigned long long)regs.rip);
#else
    printf("at %lx\n", (unsigned long)regs.eip);
#endif
    ptrace(PTRACE_DETACH, nPid, 0, 0);
    return 0;
}

#elif defined(CASE_B_CRASH)
static void on_crash(int nSignal)
{
    fprintf(stderr, "signal %d, debugger attached: %s\n", nSignal, (status_value("TracerPid:") > 0) ? "yes" : "no");
    signal(nSignal, SIG_DFL);
}

int main(int argc, char **argv)
{
    signal(SIGSEGV, on_crash);
    signal(SIGABRT, on_crash);
    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_B_SETNAME)
int main(int argc, char **argv)
{
    prctl(PR_SET_NAME, "worker", 0, 0, 0);
    printf("%d\n", work(argc));
    return 0;
}

#elif defined(CASE_B_BENCH)
int main(int argc, char **argv)
{
    unsigned long long nStart = ticks();
    int nResult = work(argc * 1000);
    unsigned long long nTime = ticks() - nStart;
    printf("%d in %llu ticks%s\n", nResult, nTime, (nTime > 1000000) ? " (slow)" : "");
    return 0;
}

#elif defined(CASE_B_VMRSS)
int main(int argc, char **argv)
{
    printf("%d, memory %d KB\n", work(argc), status_value("VmRSS:"));
    return 0;
}

#elif defined(CASE_B_PRELOAD)
int main(int argc, char **argv)
{
    const char *pszValue = getenv("LD_PRELOAD");
    printf("%d, LD_PRELOAD=%s\n", work(argc), pszValue ? pszValue : "(not set)");
    return 0;
}

#elif defined(CASE_B_HELLO)
int main(int argc, char **argv)
{
    printf("hello %d\n", work(argc));
    return 0;
}

#elif defined(CASE_B_FORKEXEC)
int main(int argc, char **argv)
{
    int nStatus = 0;
    pid_t nPid = fork();

    if (nPid == 0) {
        execlp("true", "true", (char *)0);
        _exit(127);
    }

    waitpid(nPid, &nStatus, 0);
    printf("%d, exit code %d\n", work(argc), WIFEXITED(nStatus) ? WEXITSTATUS(nStatus) : -1);
    return 0;
}

#else
#error "choose a program with -DCASE_<name>"
#endif
