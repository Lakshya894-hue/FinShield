#pragma once

#include "finshield/dsa/priority_queue.hpp"

#include <cmath>
#include <cstddef>
#include <functional>
#include <optional>
#include <stdexcept>
#include <type_traits>

namespace finshield {

template <typename T>
class RunningMedian {

    static_assert(
        std::is_arithmetic_v<T>,
        "RunningMedian requires a numeric type."
    );

public:

    // Insert a new value into the data stream.
    void add(const T& value) {

        // NaN values cannot be reliably ordered.
        if constexpr (std::is_floating_point_v<T>) {
            if (!std::isfinite(value)) {
                throw std::invalid_argument(
                    "RunningMedian does not accept NaN or infinity."
                );
            }
        }

        // Lower heap is a Max-Heap.
        // Upper heap is a Min-Heap.
        const T* lowerTop = lowerHeap_.top();

        if (lowerTop == nullptr || value <= *lowerTop) {
            lowerHeap_.push(value);
        }
        else {
            upperHeap_.push(value);
        }

        rebalance();
    }

    // Returns the current median.
    // Returns nullopt when the structure is empty.
    std::optional<long double> median() const {

        if (empty()) {
            return std::nullopt;
        }

        const T* lowerTop = lowerHeap_.top();
        const T* upperTop = upperHeap_.top();

        // Odd number of elements:
        // The lower Max-Heap contains the median.
        if (lowerHeap_.size() > upperHeap_.size()) {
            return static_cast<long double>(*lowerTop);
        }

        // Even number of elements:
        // The median is the average of both heap roots.
        return (
            static_cast<long double>(*lowerTop) / 2.0L +
            static_cast<long double>(*upperTop) / 2.0L
        );
    }

    std::size_t size() const {
        return lowerHeap_.size() + upperHeap_.size();
    }

    bool empty() const {
        return lowerHeap_.empty() && upperHeap_.empty();
    }

    // Number of elements in the lower Max-Heap.
    std::size_t lowerSize() const {
        return lowerHeap_.size();
    }

    // Number of elements in the upper Min-Heap.
    std::size_t upperSize() const {
        return upperHeap_.size();
    }

    // Remove all elements.
    void clear() {
        lowerHeap_.clear();
        upperHeap_.clear();
    }

private:

    // Stores the smaller half of the values.
    PriorityQueue<T> lowerHeap_;

    // Stores the larger half of the values.
    PriorityQueue<T, std::greater<T>> upperHeap_;

    // Maintains the heap-size and ordering properties.
    void rebalance() {

        // The lower heap can contain at most one
        // more element than the upper heap.
        if (lowerHeap_.size() > upperHeap_.size() + 1) {

            auto value = lowerHeap_.pop();

            upperHeap_.push(*value);
        }
        else if (upperHeap_.size() > lowerHeap_.size()) {

            auto value = upperHeap_.pop();

            lowerHeap_.push(*value);
        }
    }
};

} // namespace finshield