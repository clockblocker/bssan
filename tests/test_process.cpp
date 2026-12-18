#include "test_harness.hpp"

#include "bssan/core/process.hpp"

#include <chrono>

using namespace bssan;

int main() {
    // 1. Basic command execution & stdout/stderr/RSS capture
    {
        auto res = run_timed_subprocess({"/bin/sh", "-c", "echo hello-out; echo hello-err >&2"});
        BSSAN_CHECK_EQ(res.outcome.returncode, 0);
        BSSAN_CHECK(!res.outcome.timed_out);
        BSSAN_CHECK(res.outcome.stdout_text.find("hello-out") != std::string::npos);
        BSSAN_CHECK(res.outcome.stderr_text.find("hello-err") != std::string::npos);
        BSSAN_CHECK(res.timing.wall_s.has_value() && *res.timing.wall_s >= 0.0);
        BSSAN_CHECK(res.timing.rss_mb.has_value() && *res.timing.rss_mb > 0.0);
    }

    // 2. Stdin delivery
    {
        auto res = run_subprocess_guarded({"/bin/cat"}, std::nullopt, std::string_view("ping-pong\n"), 5.0);
        BSSAN_CHECK_EQ(res.returncode, 0);
        BSSAN_CHECK_EQ(res.stdout_text, std::string("ping-pong\n"));
    }

    // 3. Process-group timeout watchdog kills child + grandchild promptly without hang
    {
        const auto t0 = std::chrono::steady_clock::now();
        auto res = run_timed_subprocess({"/bin/sh", "-c", "sleep 30 & wait"}, std::nullopt, std::nullopt, 0.25);
        const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        BSSAN_CHECK(res.outcome.timed_out);
        BSSAN_CHECK(res.timing.timed_out);
        BSSAN_CHECK_EQ(res.outcome.returncode, -1);
        BSSAN_CHECK(res.outcome.stderr_text.find("TimeoutError") != std::string::npos);
        BSSAN_CHECK(elapsed < 2.5);
    }

    return bssan::test::finish("test_process");
}
