#ifndef FINSHIELD_DSA_QUEUE_HPP
#define FINSHIELD_DSA_QUEUE_HPP

#include <cstddef>
#include <optional>

#include "finshield/dsa/doubly_linked_list.hpp"

namespace finshield {

template <typename T>
class Queue {

private:

    DoublyLinkedList<T> elements;

public:

    // Insert an element at the back.
    void enqueue(const T& value) {
        elements.pushBack(value);
    }

    // Remove and return the front element.
    std::optional<T> dequeue() {
        return elements.popFront();
    }

    // Access the front element.
    T* front() noexcept {

        auto* node = elements.frontNode();

        return node != nullptr ? &node->data : nullptr;
    }

    const T* front() const noexcept {

        const auto* node = elements.frontNode();

        return node != nullptr ? &node->data : nullptr;
    }

    // Access the last element.
    T* back() noexcept {

        auto* node = elements.backNode();

        return node != nullptr ? &node->data : nullptr;
    }

    const T* back() const noexcept {

        const auto* node = elements.backNode();

        return node != nullptr ? &node->data : nullptr;
    }

    // Return the number of elements.
    std::size_t size() const noexcept {
        return elements.size();
    }

    // Check whether the queue is empty.
    bool empty() const noexcept {
        return elements.empty();
    }

    // Remove all elements.
    void clear() noexcept {
        elements.clear();
    }
};

} // namespace finshield

#endif
