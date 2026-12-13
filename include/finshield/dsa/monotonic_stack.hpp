#ifndef FINSHIELD_DSA_MONOTONIC_STACK_HPP
#define FINSHIELD_DSA_MONOTONIC_STACK_HPP

#include <cstddef>
#include <functional>
#include <optional>
#include <vector>

#include "finshield/dsa/stack.hpp"

namespace finshield {

// A monotonic stack adaptor.
//
// Default std::less<T> maintains increasing order
// from bottom to top.
//
// Use std::greater<T> for decreasing order.

template <typename T, typename Compare = std::less<T>>
class MonotonicStack {

private:

    Stack<T> elements;
    Compare compare;

public:

    explicit MonotonicStack(Compare comparator = Compare{})
        : compare(comparator) {}

    // Insert an element while maintaining monotonic order.
    void push(const T& value) {

        // Remove elements that violate the ordering.
        while (!elements.empty() &&
               compare(value, *elements.top())) {

            elements.pop();
        }

        elements.push(value);
    }

    // Remove and return the top element.
    std::optional<T> pop() {
        return elements.pop();
    }

    // Access the top element.
    T* top() noexcept {
        return elements.top();
    }

    const T* top() const noexcept {
        return elements.top();
    }

    // Return number of retained elements.
    std::size_t size() const noexcept {
        return elements.size();
    }

    // Check whether empty.
    bool empty() const noexcept {
        return elements.empty();
    }

    // Remove all elements.
    void clear() noexcept {
        elements.clear();
    }
};

namespace monotonic {

// Next Greater Element.
// Returns the next strictly greater value for each position.
template <typename T>
std::vector<std::optional<T>> nextGreaterElements(
    const std::vector<T>& values
) {

    std::size_t n = values.size();

    std::vector<std::optional<T>> result(n);

    Stack<std::size_t> pending;

    for (std::size_t i = 0; i < n; ++i) {

        while (!pending.empty() &&
               values[i] > values[*pending.top()]) {

            std::size_t index = *pending.pop();

            result[index] = values[i];
        }

        pending.push(i);
    }

    return result;
}

// Next Smaller Element.
// Returns the next strictly smaller value.
template <typename T>
std::vector<std::optional<T>> nextSmallerElements(
    const std::vector<T>& values
) {

    std::size_t n = values.size();

    std::vector<std::optional<T>> result(n);

    Stack<std::size_t> pending;

    for (std::size_t i = 0; i < n; ++i) {

        while (!pending.empty() &&
               values[i] < values[*pending.top()]) {

            std::size_t index = *pending.pop();

            result[index] = values[i];
        }

        pending.push(i);
    }

    return result;
}

// Previous Greater Element.
// Returns the previous strictly greater value.
template <typename T>
std::vector<std::optional<T>> previousGreaterElements(
    const std::vector<T>& values
) {

    std::size_t n = values.size();

    std::vector<std::optional<T>> result(n);

    Stack<std::size_t> pending;

    for (std::size_t i = 0; i < n; ++i) {

        while (!pending.empty() &&
               values[*pending.top()] <= values[i]) {

            pending.pop();
        }

        if (!pending.empty()) {
            result[i] = values[*pending.top()];
        }

        pending.push(i);
    }

    return result;
}

// Previous Smaller Element.
// Returns the previous strictly smaller value.
template <typename T>
std::vector<std::optional<T>> previousSmallerElements(
    const std::vector<T>& values
) {

    std::size_t n = values.size();

    std::vector<std::optional<T>> result(n);

    Stack<std::size_t> pending;

    for (std::size_t i = 0; i < n; ++i) {

        while (!pending.empty() &&
               values[*pending.top()] >= values[i]) {

            pending.pop();
        }

        if (!pending.empty()) {
            result[i] = values[*pending.top()];
        }

        pending.push(i);
    }

    return result;
}

// Stock Span Problem.
//
// Span = number of consecutive previous days
// whose prices are less than or equal to today's price.
//
// Uses previous strictly greater element.
template <typename T>
std::vector<std::size_t> stockSpan(
    const std::vector<T>& prices
) {

    std::size_t n = prices.size();

    std::vector<std::size_t> result(n);

    Stack<std::size_t> pending;

    for (std::size_t i = 0; i < n; ++i) {

        while (!pending.empty() &&
               prices[*pending.top()] <= prices[i]) {

            pending.pop();
        }

        if (pending.empty()) {
            result[i] = i + 1;
        }
        else {
            result[i] = i - *pending.top();
        }

        pending.push(i);
    }

    return result;
}

// Daily Temperatures.
//
// Returns the number of days until a strictly warmer day.
// Returns zero when no warmer day exists.
template <typename T>
std::vector<std::size_t> dailyTemperatures(
    const std::vector<T>& temperatures
) {

    std::size_t n = temperatures.size();

    std::vector<std::size_t> result(n, 0);

    Stack<std::size_t> pending;

    for (std::size_t i = 0; i < n; ++i) {

        while (!pending.empty() &&
               temperatures[i] > temperatures[*pending.top()]) {

            std::size_t previous = *pending.pop();

            result[previous] = i - previous;
        }

        pending.push(i);
    }

    return result;
}

} // namespace monotonic

} // namespace finshield

#endif
