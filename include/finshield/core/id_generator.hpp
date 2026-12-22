#pragma once

// Server-generated IDs: milliseconds since the epoch shifted left 10 bits,
// plus a per-millisecond sequence. IDs are unique within the process and
// sort by creation time, like a "snowflake" ID. Used for payment
// transactions (Milestone 31) and exchange orders and trades (Milestone 34).

#include <chrono>
#include <cstdint>
#include <mutex>

namespace finshield {

class IdGenerator {
public:
    std::uint64_t next() {
        std::lock_guard<std::mutex> lock(mutex_);

        std::uint64_t now = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count()
        );

        if (now <= lastMillisecond_) {
            now = lastMillisecond_;
            if (++sequence_ >= 1024) {
                // Sequence exhausted: borrow the next millisecond.
                ++now;
                sequence_ = 0;
            }
        }
        else {
            sequence_ = 0;
        }

        lastMillisecond_ = now;
        return (now << 10) | sequence_;
    }

private:
    std::mutex mutex_;
    std::uint64_t lastMillisecond_ = 0;
    std::uint64_t sequence_ = 0;
};

} // namespace finshield
