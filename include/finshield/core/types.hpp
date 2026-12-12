#ifndef FINSHIELD_CORE_TYPES_HPP
#define FINSHIELD_CORE_TYPES_HPP

#include <cstdint>
#include <string>
#include <chrono>

namespace finshield {

using AccountId = std::uint64_t;
using TxnId = std::uint64_t;
using Paise = std::int64_t;

using Timestamp =
    std::chrono::time_point<std::chrono::system_clock,
                            std::chrono::milliseconds>;

enum class TxnStatus {
    Pending,
    Success,
    Failed,
    Reversed
};

struct Account {
    AccountId id{};
    std::string upiId;
    std::string name;
    std::string phone;
    std::string deviceId;
    Paise balance = 0;
};

struct Transaction {
    TxnId id{};
    std::string idempotencyKey;

    AccountId senderId{};
    AccountId receiverId{};

    Paise amount = 0;
    Timestamp timestamp{};

    TxnStatus status = TxnStatus::Pending;
};

}

#endif