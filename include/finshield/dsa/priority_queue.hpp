
#ifndef FINSHIELD_DSA_PRIORITY_QUEUE_HPP
#define FINSHIELD_DSA_PRIORITY_QUEUE_HPP

#include <cstddef>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

namespace finshield {

template <typename T, typename Compare = std::less<T>>
class PriorityQueue {

private:

    std::vector<T> heap;
    Compare compare;

    // Move an element upwards to restore heap property.
    void siftUp(std::size_t index) {

        while (index > 0) {

            std::size_t parent = (index - 1) / 2;

            // Parent has lower priority than child.
            if (!compare(heap[parent], heap[index])) {
                break;
            }

            std::swap(heap[parent], heap[index]);

            index = parent;
        }
    }

    // Move an element downwards to restore heap property.
    void siftDown(std::size_t index) {

        std::size_t n = heap.size();

        while (true) {

            std::size_t highest = index;

            std::size_t left = 2 * index + 1;
            std::size_t right = 2 * index + 2;

            // Check left child.
            if (left < n &&
                compare(heap[highest], heap[left])) {

                highest = left;
            }

            // Check right child.
            if (right < n &&
                compare(heap[highest], heap[right])) {

                highest = right;
            }

            // Heap property is restored.
            if (highest == index) {
                break;
            }

            std::swap(heap[index], heap[highest]);

            index = highest;
        }
    }

public:

    // Constructor
    explicit PriorityQueue(Compare comparator = Compare{})
        : compare(std::move(comparator)) {}

    // Insert an element.
    void push(const T& value) {

        heap.push_back(value);

        siftUp(heap.size() - 1);
    }

    // Insert an element using move semantics.
    void push(T&& value) {

        heap.push_back(std::move(value));

        siftUp(heap.size() - 1);
    }

    // Return the highest-priority element.
    T* top() noexcept {

        if (heap.empty()) {
            return nullptr;
        }

        return &heap.front();
    }

    const T* top() const noexcept {

        if (heap.empty()) {
            return nullptr;
        }

        return &heap.front();
    }

    // Remove and return the highest-priority element.
    std::optional<T> pop() {

        if (heap.empty()) {
            return std::nullopt;
        }

        std::optional<T> result(std::move(heap.front()));

        if (heap.size() == 1) {

            heap.pop_back();

            return result;
        }

        // Move the last element to the root.
        heap.front() = std::move(heap.back());

        heap.pop_back();

        // Restore heap property.
        siftDown(0);

        return result;
    }

    // Return the number of elements.
    std::size_t size() const noexcept {
        return heap.size();
    }

    // Check whether the queue is empty.
    bool empty() const noexcept {
        return heap.empty();
    }

    // Remove all elements.
    void clear() noexcept {
        heap.clear();
    }
};

} // namespace finshield

#endif
