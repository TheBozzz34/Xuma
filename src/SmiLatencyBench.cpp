#include <windows.h>
#include <iostream>
#include <vector>
#include <algorithm>
#include <iomanip>
#include <intrin.h>
#include <functional>

extern "C" {
    #include "Api.h"
}

struct Measurement {
    uint64_t tscDelta;
    int64_t  qpcDelta;
};

static double gTscFreqGhz = 0.0;
static double gQpcFreq    = 0.0;

static void MeasureTscFrequency() {
    LARGE_INTEGER qpcBefore, qpcAfter;
    uint64_t tscBefore, tscAfter;
    QueryPerformanceCounter(&qpcBefore);
    tscBefore = __rdtsc();
    Sleep(200);
    QueryPerformanceCounter(&qpcAfter);
    tscAfter  = __rdtsc();
    double elapsedSec = (double)(qpcAfter.QuadPart - qpcBefore.QuadPart) / gQpcFreq;
    gTscFreqGhz = (double)(tscAfter - tscBefore) / (elapsedSec * 1e9);
}

static void PrintResults(const char* testName, std::vector<Measurement>& results,
                         const char* note = nullptr) {
    std::sort(results.begin(), results.end(),
              [](const Measurement& a, const Measurement& b) {
                  return a.tscDelta < b.tscDelta;
              });

    int size   = (int)results.size();
    int p10    = size / 10;
    int median = size / 2;
    int p90    = size - p10 - 1;

    uint64_t tscP10    = results[p10].tscDelta;
    uint64_t tscMedian = results[median].tscDelta;
    uint64_t tscP90    = results[p90].tscDelta;
    int64_t  qpcMedian = results[median].qpcDelta;

    double usP10    = (double)tscP10    / (gTscFreqGhz * 1000.0);
    double usMedian = (double)tscMedian / (gTscFreqGhz * 1000.0);
    double usP90    = (double)tscP90    / (gTscFreqGhz * 1000.0);
    double usQpc    = (double)qpcMedian * 1e6 / gQpcFreq;

    std::cout << "[" << testName << "]";
    if (note) std::cout << "  // " << note;
    std::cout << "\n";
    std::cout << "  10th pct (cleanest): " << tscP10    << " cycles  ("
              << std::fixed << std::setprecision(2) << usP10    << " us)\n";
    std::cout << "  50th pct (median):   " << tscMedian << " cycles  ("
              << usMedian << " us)\n";
    std::cout << "  90th pct (noisy):    " << tscP90    << " cycles  ("
              << usP90    << " us)\n";
    std::cout << "  QPC median:          " << std::setprecision(3)
              << usQpc << " us\n\n";
}

static std::vector<Measurement> RunBenchmark(int iterations, std::function<void()> fn) {
    std::vector<Measurement> results;
    results.reserve(iterations);
    for (int i = 0; i < iterations; i++) {
        LARGE_INTEGER qpcStart, qpcEnd;
        uint64_t tscStart, tscEnd;
        QueryPerformanceCounter(&qpcStart);
        tscStart = __rdtsc();
        fn();
        tscEnd = __rdtsc();
        QueryPerformanceCounter(&qpcEnd);
        results.push_back({ tscEnd - tscStart,
                            qpcEnd.QuadPart - qpcStart.QuadPart });
        Sleep(0);
    }
    return results;
}

int main() {
    LARGE_INTEGER qpcFreqLi;
    QueryPerformanceFrequency(&qpcFreqLi);
    gQpcFreq = (double)qpcFreqLi.QuadPart;

    std::cout << "Measuring TSC frequency...\n";
    MeasureTscFrequency();
    std::cout << "TSC frequency: " << std::fixed << std::setprecision(4)
              << gTscFreqGhz << " GHz\n\n";

    if (!Init()) {
        std::cerr << "Failed to initialize. Run as Admin.\n";
        return 1;
    }

    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    SetThreadAffinityMask(GetCurrentThread(), 1);

    const int ITERATIONS = 5000;
    const int WARMUP      = 200;

    // Buffers
    static uint8_t buf352 [352];
    static uint8_t buf4096[4096];
    static uint8_t buf1   [1];
    uint64_t addr = 0x1000;

    std::cout << "Warming up (" << WARMUP << " pings)...\n";
    for (int i = 0; i < WARMUP; i++) Ping();
    std::cout << "Done.\n\n";

    std::cout << "============================================\n";
    std::cout << "         BENCHMARK RESULTS                  \n";
    std::cout << "  Iterations: " << ITERATIONS << "\n";
    std::cout << "============================================\n\n";

    // Test 1: Ping — pure SMI entry/exit
    {
        std::cout << "Running Ping...\n";
        auto r = RunBenchmark(ITERATIONS, []{ Ping(); });
        PrintResults("Ping  [1 SMI, no payload]", r,
                     "baseline SMI roundtrip cost");
    }

    // Test 2: ReadPhys 1 byte — 1 SMI, minimal copy
    {
        std::cout << "Running ReadPhys 1 byte...\n";
        auto r = RunBenchmark(ITERATIONS, [&]{ ReadPhys(addr, buf1, 1); });
        PrintResults("ReadPhys  [1 SMI, 1 byte]", r,
                     "SMI + SmmIo overhead, near-zero copy");
    }

    // Test 3: ReadPhys 352 bytes — exactly 1 SMI, full chunk
    {
        std::cout << "Running ReadPhys 352 bytes (1 chunk)...\n";
        auto r = RunBenchmark(ITERATIONS, [&]{ ReadPhys(addr, buf352, sizeof(buf352)); });
        PrintResults("ReadPhys  [1 SMI, 352 bytes]", r,
                     "SMI + SmmIo copy cost for 1 full chunk");
    }

    // Test 4: ReadPhys 4096 bytes — 12 SMIs
    {
        std::cout << "Running ReadPhys 4096 bytes (12 chunks)...\n";
        auto r = RunBenchmark(ITERATIONS, [&]{ ReadPhys(addr, buf4096, sizeof(buf4096)); });
        PrintResults("ReadPhys  [12 SMIs, 4096 bytes]", r,
                     "12 SMI roundtrips + full copy");
    }

    std::cout << "--------------------------------------------\n";
    std::cout << "DERIVED METRICS\n";
    std::cout << "--------------------------------------------\n";
    std::cout << "  Compare test 1 vs 2: SmmIo dispatch overhead for 1 byte\n";
    std::cout << "  Compare test 2 vs 3: Per-byte copy cost within SmmIo\n";
    std::cout << "  Compare test 3 vs 4: Cost of 11 additional SMI roundtrips\n";
    std::cout << "  If (test3 - test2) is large -> SmmIo throughput is bottleneck\n";
    std::cout << "  If (test3 - test1) is small -> Hyper-V intercept dominates\n\n";

    Close();
    return 0;
}