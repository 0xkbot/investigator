#pragma once

#include "common.h"

namespace investigator {

bool create_harness_job();
// A supplied creation time must also match; an unreadable identity is not a positive match.
bool is_harness_process(std::uint32_t pid, std::optional<UtcTime> created_at = {});

// Borrowed event handles, valid until the associated operation/child has finished.
// Null handles disable their respective stop source; requested() never waits.
struct StopEvents {
    HANDLE interrupt = nullptr;
    HANDLE cancel = nullptr;
    bool requested() const {
        return (interrupt && WaitForSingleObject(interrupt, 0) == WAIT_OBJECT_0) ||
            (cancel && WaitForSingleObject(cancel, 0) == WAIT_OBJECT_0);
    }
};

struct HarnessChild {
    UniqueHandle process;
    UniqueHandle nested_job; // Closing the last job handle terminates this child's process tree.
    StopEvents stop;
};

// Owns the returned process/job, but only borrows output handles while starting.
// Duplicates only the requested standard handles into the child; null outputs go to NUL.
// A failed start terminates any suspended child and leaves data absent.
Result<HarnessChild> start_harness_child(std::wstring command_line, HANDLE stdout_handle,
                                        HANDLE stderr_handle, StopEvents stop = {});

enum class HarnessChildEnd { Exited, TimedOut, Interrupted };
struct HarnessChildWait {
    HarnessChildEnd end;
    std::optional<DWORD> exit_code; // Present only for Exited; forced termination has no fabricated exit code.
};
// Waits for the child, its bound stop events or the optional timeout. All outcomes end
// residual descendants before returning, including when the direct child exited normally.
HarnessChildWait wait_harness_child(const HarnessChild& child,
                                   std::optional<std::uint32_t> timeout_seconds);

struct HarnessChildRun {
    HarnessChildEnd end;
    std::optional<DWORD> exit_code;
    std::string stdout_bytes;
    std::string stderr_bytes;
};
// Captures raw bytes concurrently from both streams; does not decode them.
// Timeout/interruption retain bytes already read; start/read failure leaves data absent.
Result<HarnessChildRun> run_harness_child(std::wstring command_line,
    std::optional<std::uint32_t> timeout_seconds, StopEvents stop = {});

} // namespace investigator
