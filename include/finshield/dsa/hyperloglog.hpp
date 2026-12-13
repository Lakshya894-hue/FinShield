#pragma once

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace finshield::dsa {

template <
    typename T,
    typename Hash = std::hash<T>
>
class HyperLogLog {
public:
    // Precision must be between 4 and 16.
    // Default precision = 10 (1024 registers).
    explicit HyperLogLog(
        std::size_t precision = 10,
        Hash hash = Hash{}
    )
        : precision_(precision),
          hash_(std::move(hash)) {

        if (precision_ < 4 || precision_ > 16) {
            throw std::invalid_argument(
                "HyperLogLog precision must be between 4 and 16."
            );
        }

        registerCount_ =
            std::size_t{1} << precision_;

        registers_.assign(registerCount_, 0);
    }

    // Add an item to the sketch.
    void add(const T& item) {
        std::uint64_t hashValue =
            static_cast<std::uint64_t>(hash_(item));

        hashValue = mix64(hashValue);

        // Use the first 'precision' bits to select a register.
        const std::size_t index =
            static_cast<std::size_t>(
                hashValue >> (64 - precision_)
            );

        // Remaining bits determine the rank.
        const std::uint64_t remaining =
            hashValue << precision_;

        std::size_t rank;

        if (remaining == 0) {
            rank = 64 - precision_ + 1;
        }
        else {
            rank =
                static_cast<std::size_t>(
                    std::countl_zero(remaining)
                ) + 1;
        }

        registers_[index] = std::max(
            registers_[index],
            static_cast<std::uint8_t>(rank)
        );
    }

    // Estimate the number of distinct elements.
    double estimate() const {
        const double m =
            static_cast<double>(registerCount_);

        double inverseSum = 0.0;
        std::size_t zeroRegisters = 0;

        for (std::uint8_t value : registers_) {
            inverseSum += std::ldexp(
                1.0,
                -static_cast<int>(value)
            );

            if (value == 0) {
                ++zeroRegisters;
            }
        }

        const double alpha = alphaConstant();

        double result =
            alpha * m * m / inverseSum;

        // Small-range correction using linear counting.
        if (result <= 2.5 * m &&
            zeroRegisters > 0) {

            result =
                m * std::log(
                    m / static_cast<double>(zeroRegisters)
                );
        }

        return result;
    }

    // Number of registers used.
    std::size_t registerCount() const {
        return registerCount_;
    }

    // Configured precision.
    std::size_t precision() const {
        return precision_;
    }

    // Approximate relative standard error.
    double relativeError() const {
        return 1.04 /
            std::sqrt(
                static_cast<double>(registerCount_)
            );
    }

    bool empty() const {
        return std::all_of(
            registers_.begin(),
            registers_.end(),
            [](std::uint8_t value) {
                return value == 0;
            }
        );
    }

    // Reset all registers.
    void clear() {
        std::fill(
            registers_.begin(),
            registers_.end(),
            0
        );
    }

private:
    std::size_t precision_;
    std::size_t registerCount_ = 0;

    Hash hash_;

    std::vector<std::uint8_t> registers_;

    // SplitMix64 finalizer.
    // Helps distribute hash bits across registers.
    static std::uint64_t mix64(std::uint64_t value) {
        value += 0x9e3779b97f4a7c15ULL;

        value = (value ^ (value >> 30)) *
                0xbf58476d1ce4e5b9ULL;

        value = (value ^ (value >> 27)) *
                0x94d049bb133111ebULL;

        return value ^ (value >> 31);
    }

    // Bias-correction constant.
    double alphaConstant() const {
        switch (registerCount_) {
            case 16:
                return 0.673;

            case 32:
                return 0.697;

            case 64:
                return 0.709;

            default:
                return 0.7213 /
                    (1.0 + 1.079 /
                     static_cast<double>(registerCount_));
        }
    }
};

} // namespace finshield::dsa