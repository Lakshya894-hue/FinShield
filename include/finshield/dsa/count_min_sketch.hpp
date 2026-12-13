#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

namespace finshield::dsa {

template <
    typename T,
    typename Hash = std::hash<T>
>
class CountMinSketch {
public:
    explicit CountMinSketch(
        double epsilon = 0.01,
        double confidence = 0.99,
        Hash hash = Hash{}
    )
        : epsilon_(epsilon),
          confidence_(confidence),
          hash_(std::move(hash)) {

        if (!std::isfinite(epsilon_) ||
            epsilon_ <= 0.0 ||
            epsilon_ >= 1.0) {
            throw std::invalid_argument(
                "Epsilon must be between 0 and 1."
            );
        }

        if (!std::isfinite(confidence_) ||
            confidence_ <= 0.0 ||
            confidence_ >= 1.0) {
            throw std::invalid_argument(
                "Confidence must be between 0 and 1."
            );
        }

        // Standard Count-Min Sketch dimensions:
        // width = ceil(e / epsilon)
        // depth = ceil(ln(1 / (1 - confidence)))

        const long double calculatedWidth =
            std::ceil(std::exp(1.0L) / epsilon_);

        const long double calculatedDepth =
            std::ceil(
                std::log(1.0L / (1.0L - confidence_))
            );

        const long double maximumSize =
            static_cast<long double>(
                std::numeric_limits<std::size_t>::max()
            );

        if (calculatedWidth > maximumSize ||
            calculatedDepth > maximumSize) {
            throw std::length_error(
                "Count-Min Sketch dimensions are too large."
            );
        }

        width_ = std::max<std::size_t>(
            1,
            static_cast<std::size_t>(calculatedWidth)
        );

        depth_ = std::max<std::size_t>(
            1,
            static_cast<std::size_t>(calculatedDepth)
        );

        counters_.assign(
            depth_,
            std::vector<std::uint64_t>(width_, 0)
        );
    }

    // Add an item to the sketch.
    // The count parameter supports weighted updates.
    void add(
        const T& item,
        std::uint64_t count = 1
    ) {
        if (count == 0) {
            return;
        }

        for (std::size_t row = 0; row < depth_; ++row) {
            const std::size_t column =
                indexFor(item, row);

            counters_[row][column] =
                saturatingAdd(
                    counters_[row][column],
                    count
                );
        }

        totalCount_ = saturatingAdd(
            totalCount_,
            count
        );
    }

    // Estimate how frequently an item occurs.
    // Returns the minimum counter across all rows.
    std::uint64_t estimate(const T& item) const {
        std::uint64_t minimum =
            std::numeric_limits<std::uint64_t>::max();

        for (std::size_t row = 0; row < depth_; ++row) {
            const std::size_t column =
                indexFor(item, row);

            minimum = std::min(
                minimum,
                counters_[row][column]
            );
        }

        return minimum;
    }

    std::size_t width() const {
        return width_;
    }

    std::size_t depth() const {
        return depth_;
    }

    std::uint64_t totalCount() const {
        return totalCount_;
    }

    double epsilon() const {
        return epsilon_;
    }

    double confidence() const {
        return confidence_;
    }

    bool empty() const {
        return totalCount_ == 0;
    }

    // Reset all counters.
    void clear() {
        for (auto& row : counters_) {
            std::fill(row.begin(), row.end(), 0);
        }

        totalCount_ = 0;
    }

private:
    double epsilon_;
    double confidence_;

    std::size_t width_ = 0;
    std::size_t depth_ = 0;

    std::uint64_t totalCount_ = 0;

    Hash hash_;

    std::vector<std::vector<std::uint64_t>> counters_;

    // SplitMix64-style mixing to produce different
    // hash positions for different rows.
    static std::uint64_t mix64(std::uint64_t value) {
        value += 0x9e3779b97f4a7c15ULL;

        value = (value ^ (value >> 30)) *
                0xbf58476d1ce4e5b9ULL;

        value = (value ^ (value >> 27)) *
                0x94d049bb133111ebULL;

        return value ^ (value >> 31);
    }

    std::size_t indexFor(
        const T& item,
        std::size_t row
    ) const {
        const std::uint64_t baseHash =
            static_cast<std::uint64_t>(hash_(item));

        const std::uint64_t rowSeed =
            0x9e3779b97f4a7c15ULL *
            (static_cast<std::uint64_t>(row) + 1);

        const std::uint64_t mixedHash =
            mix64(baseHash ^ rowSeed);

        return static_cast<std::size_t>(
            mixedHash % width_
        );
    }

    static std::uint64_t saturatingAdd(
        std::uint64_t first,
        std::uint64_t second
    ) {
        const auto maximum =
            std::numeric_limits<std::uint64_t>::max();

        if (second > maximum - first) {
            return maximum;
        }

        return first + second;
    }
};

} // namespace finshield::dsa