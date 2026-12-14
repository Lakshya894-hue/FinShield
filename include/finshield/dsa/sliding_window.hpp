#ifndef FINSHIELD_DSA_SLIDING_WINDOW_HPP
#define FINSHIELD_DSA_SLIDING_WINDOW_HPP

#include <cstddef>
#include <optional>
#include <type_traits>
#include <vector>
#include <stdexcept>

#include "finshield/dsa/doubly_linked_list.hpp"

namespace finshield {

template <typename T>
class SlidingWindow {

    static_assert(
        std::is_arithmetic_v<T> &&
        !std::is_same_v<T, bool>,
        "SlidingWindow requires a numeric type other than bool."
    );

private:

    // Each entry stores a sequence number and its value.
    struct Entry {
        std::size_t index;
        T value;
    };

    // Main window containing all active entries.
    DoublyLinkedList<Entry> window;

    // Monotonic deque for minimum values.
    DoublyLinkedList<Entry> minDeque;

    // Monotonic deque for maximum values.
    DoublyLinkedList<Entry> maxDeque;

    std::size_t maxCapacity;
    std::size_t nextIndex = 0;

    // Running sum of the active window.
    T runningSum{};

public:

    // Constructor.
    explicit SlidingWindow(std::size_t capacity)
        : maxCapacity(capacity) {

        if (capacity == 0) {
            throw std::invalid_argument(
                "SlidingWindow capacity must be greater than zero."
            );
        }
    }

    // Prevent accidental shallow copying.
    SlidingWindow(const SlidingWindow&) = delete;
    SlidingWindow& operator=(const SlidingWindow&) = delete;

    // Insert a new value.
    // Returns the evicted value, if the window was full.
    std::optional<T> push(const T& value) {

        std::optional<T> evicted;

        // Remove oldest element when capacity is reached.
        if (full()) {

            auto removed = window.popFront();

            if (removed.has_value()) {

                evicted = removed->value;

                runningSum -= removed->value;

                // Remove expired minimum candidate.
                if (!minDeque.empty() &&
                    minDeque.frontNode()->data.index ==
                    removed->index) {

                    minDeque.popFront();
                }

                // Remove expired maximum candidate.
                if (!maxDeque.empty() &&
                    maxDeque.frontNode()->data.index ==
                    removed->index) {

                    maxDeque.popFront();
                }
            }
        }

        Entry newEntry{nextIndex++, value};

        // Add to the main window.
        window.pushBack(newEntry);

        runningSum += value;

        // Maintain increasing order in minimum deque.
        while (!minDeque.empty() &&
               minDeque.backNode()->data.value > value) {

            minDeque.popBack();
        }

        minDeque.pushBack(newEntry);

        // Maintain decreasing order in maximum deque.
        while (!maxDeque.empty() &&
               maxDeque.backNode()->data.value < value) {

            maxDeque.popBack();
        }

        maxDeque.pushBack(newEntry);

        return evicted;
    }

    // Return the current window sum.
    T sum() const noexcept {
        return runningSum;
    }

    // Return the current average.
    std::optional<long double> average() const noexcept {

        if (empty()) {
            return std::nullopt;
        }

        return static_cast<long double>(runningSum) /
               static_cast<long double>(size());
    }

    // Return the current minimum value.
    std::optional<T> minimum() const {

        if (minDeque.empty()) {
            return std::nullopt;
        }

        return minDeque.frontNode()->data.value;
    }

    // Return the current maximum value.
    std::optional<T> maximum() const {

        if (maxDeque.empty()) {
            return std::nullopt;
        }

        return maxDeque.frontNode()->data.value;
    }

    // Return all active values in arrival order.
    std::vector<T> values() const {

        std::vector<T> result;

        result.reserve(size());

        const auto* current = window.frontNode();

        while (current != nullptr) {

            result.push_back(current->data.value);

            current = current->next;
        }

        return result;
    }

    // Return the oldest value in the active window.
    std::optional<T> oldest() const {

    if (window.empty()) {
        return std::nullopt;
    }

        return window.frontNode()->data.value;
    }

    // Number of currently stored values.
    std::size_t size() const noexcept {
        return window.size();
    }

    // Maximum number of stored values.
    std::size_t capacity() const noexcept {
        return maxCapacity;
    }

    // Check whether the window is full.
    bool full() const noexcept {
        return size() == maxCapacity;
    }

    // Check whether the window is empty.
    bool empty() const noexcept {
        return window.empty();
    }

    // Remove all entries and reset the window.
    void clear() noexcept {

        window.clear();
        minDeque.clear();
        maxDeque.clear();

        runningSum = T{};
        nextIndex = 0;
    }
};

} // namespace finshield

#endif
