/* Timing checks: code that measures how long a short piece of work takes, because stepping through it in a debugger
   makes it slow (only scanned, never run; see anti_common.h): rdtsc, QueryPerformanceCounter, GetTickCount. The benign
   build measures the same way and only reports it, like profiling code. */
#include "anti_common.h"

static volatile int g_nWork = 0;

static void anti_work(void)
{
    for (int i = 0; i < 1000; i++) {
        g_nWork += i;
    }
}

static ANTI_NOINLINE int check_rdtsc(void)
{
    unsigned long long nStart = __rdtsc();
    anti_work();
    return (__rdtsc() - nStart) > 10000000ULL;
}

static ANTI_NOINLINE int check_performance_counter(void)
{
    LARGE_INTEGER start, end;
    QueryPerformanceCounter(&start);
    anti_work();
    QueryPerformanceCounter(&end);
    return (end.QuadPart - start.QuadPart) > 1000000;
}

static ANTI_NOINLINE int check_tick_count(void)
{
    DWORD nStart = GetTickCount();
    anti_work();
    return (GetTickCount() - nStart) > 500;
}

int main(void)
{
    ANTI_REACT("rdtsc", check_rdtsc());
    ANTI_REACT("QueryPerformanceCounter", check_performance_counter());
    ANTI_REACT("GetTickCount", check_tick_count());
    return 0;
}
