#ifndef FINSHIELD_DSA_BLOOM_FILTER_HPP
#define FINSHIELD_DSA_BLOOM_FILTER_HPP

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <utility>
#include <vector>

namespace finshield {

template <typename Key, typename Hash = std::hash<Key>>
class BloomFilter {

private:

    // Stores 64 bits in each integer.
    std::vector<std::uint64_t> bitArray;

    std::size_t bitCount = 0;
    std::size_t hashCount = 0;
    std::size_t insertionCount = 0;

    Hash hasher;

    // Calculate optimal filter configuration.
    static std::pair<std::size_t, std::size_t>
    calculateParameters(
        std::size_t expectedElements,
        double falsePositiveProbability
    ) {

        if (expectedElements == 0) {
            throw std::invalid_argument(
                "BloomFilter: Expected element count must be positive."
            );
        }

        if (!std::isfinite(falsePositiveProbability) ||
            falsePositiveProbability <= 0.0 ||
            falsePositiveProbability >= 1.0) {

            throw std::invalid_argument(
                "BloomFilter: False-positive probability must be between 0 and 1."
            );
        }

        constexpr long double LN2 =
            0.693147180559945309417232121458176568L;

        long double n =
            static_cast<long double>(expectedElements);

        long double p =
            static_cast<long double>(falsePositiveProbability);

        // Optimal number of bits.
        long double rawBits =
            -(n * std::log(p)) / (LN2 * LN2);

        long double maximumSize =
            static_cast<long double>(
                std::numeric_limits<std::size_t>::max()
            );

        if (!std::isfinite(rawBits) ||
            rawBits > maximumSize ||
            rawBits < 1.0L) {

            throw std::length_error(
                "BloomFilter: Requested bit array is too large."
            );
        }

        std::size_t m = static_cast<std::size_t>(
            std::ceil(rawBits)
        );

        // Optimal number of hash functions.
        long double rawHashes =
            (rawBits / n) * LN2;

        if (!std::isfinite(rawHashes) ||
            rawHashes > maximumSize) {

            throw std::length_error(
                "BloomFilter: Too many hash functions requested."
            );
        }

        std::size_t k = static_cast<std::size_t>(
            std::floor(rawHashes + 0.5L)
        );

        if (k == 0) {
            k = 1;
        }

        return {m, k};
    }

    // Mix a hash value to generate a second hash.
    static std::size_t mixHash(std::size_t value) noexcept {

        std::uint64_t x =
            static_cast<std::uint64_t>(value);

        x += 0x9e3779b97f4a7c15ULL;

        x = (x ^ (x >> 30)) *
            0xbf58476d1ce4e5b9ULL;

        x = (x ^ (x >> 27)) *
            0x94d049bb133111ebULL;

        x ^= (x >> 31);

        return static_cast<std::size_t>(x);
    }

    // Calculate the two hash values used for double hashing.
    std::pair<std::size_t, std::size_t>
    calculateHashes(const Key& key) const {

        std::size_t firstHash = hasher(key);

        std::size_t first = firstHash % bitCount;

        std::size_t second =
            mixHash(firstHash) % bitCount;

        if (bitCount == 1) {
            return {first, 0};
        }

        // Ensure the second hash step is non-zero
        // and relatively prime to the bit-array size.
        if (second == 0) {
            second = 1;
        }

        while (std::gcd(second, bitCount) != 1) {

            ++second;

            if (second >= bitCount) {
                second = 1;
            }
        }

        return {first, second};
    }

    // Set a particular bit.
    void setBit(std::size_t index) noexcept {

        std::size_t wordIndex = index / 64;
        std::size_t bitPosition = index % 64;

        bitArray[wordIndex] |=
            (std::uint64_t{1} << bitPosition);
    }

    // Check whether a bit is set.
    bool isBitSet(std::size_t index) const noexcept {

        std::size_t wordIndex = index / 64;
        std::size_t bitPosition = index % 64;

        return (
            bitArray[wordIndex] &
            (std::uint64_t{1} << bitPosition)
        ) != 0;
    }

    // Visit each generated bit position.
    template <typename Function>
    void forEachBitIndex(
        const Key& key,
        Function&& function
    ) const {

        auto [index, step] = calculateHashes(key);

        for (std::size_t i = 0; i < hashCount; ++i) {

            function(index);

            // Use overflow-safe modular addition.
            if (step != 0) {

                if (index >= bitCount - step) {
                    index -= (bitCount - step);
                }
                else {
                    index += step;
                }
            }
        }
    }

public:

    // Constructor.
    explicit BloomFilter(
        std::size_t expectedElements,
        double falsePositiveProbability = 0.01,
        Hash hash = Hash{}
    )
        : hasher(std::move(hash)) {

        auto parameters = calculateParameters(
            expectedElements,
            falsePositiveProbability
        );

        bitCount = parameters.first;
        hashCount = parameters.second;

        // Calculate the required number of 64-bit words
        // without using bitCount + 63, which can overflow.
        std::size_t wordCount =
            bitCount / 64 + (bitCount % 64 != 0);

        if (wordCount > bitArray.max_size()) {
            throw std::length_error(
                "BloomFilter: Bit array exceeds vector capacity."
            );
        }

        bitArray.assign(wordCount, 0);
    }

    // Insert an element.
    // Duplicate insertions are allowed.
    void insert(const Key& key) {

        if (insertionCount ==
            std::numeric_limits<std::size_t>::max()) {

            throw std::overflow_error(
                "BloomFilter: Insertion counter overflow."
            );
        }

        forEachBitIndex(
            key,
            [this](std::size_t index) {
                setBit(index);
            }
        );

        ++insertionCount;
    }

    // Check whether an element may exist.
    bool possiblyContains(const Key& key) const {

        bool allBitsSet = true;

        forEachBitIndex(
            key,
            [this, &allBitsSet](std::size_t index) {

                if (!isBitSet(index)) {
                    allBitsSet = false;
                }
            }
        );

        return allBitsSet;
    }

    // Number of bits in the filter.
    std::size_t bitSize() const noexcept {
        return bitCount;
    }

    // Number of hash functions.
    std::size_t hashFunctionCount() const noexcept {
        return hashCount;
    }

    // Number of insert calls, including duplicates.
    std::size_t insertions() const noexcept {
        return insertionCount;
    }

    // Check whether no elements have been inserted.
    bool empty() const noexcept {
        return insertionCount == 0;
    }

    // Estimate false-positive probability based on
    // the number of insertion calls.
    double estimatedFalsePositiveProbability() const noexcept {

        if (insertionCount == 0) {
            return 0.0;
        }

        long double exponent =
            -(static_cast<long double>(hashCount) *
              static_cast<long double>(insertionCount)) /
            static_cast<long double>(bitCount);

        long double probability =
            std::pow(
                1.0L - std::exp(exponent),
                static_cast<long double>(hashCount)
            );

        return static_cast<double>(probability);
    }

    // Reset the filter.
    void clear() noexcept {

        std::fill(bitArray.begin(), bitArray.end(), 0);

        insertionCount = 0;
    }
};

} // namespace finshield

#endif
