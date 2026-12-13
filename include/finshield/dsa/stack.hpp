#ifndef FINSHIELD_DSA_STACK_HPP
#define FINSHIELD_DSA_STACK_HPP

#include <cstddef>
#include <optional>

#include "finshield/dsa/doubly_linked_list.hpp"

namespace finshield {

template <typename T>
class Stack {

private:

    DoublyLinkedList<T> elements;

public:

    // Insert an element at the top.
    void push(const T& value) {
        elements.pushFront(value);
    }

    // Remove and return the top element.
    std::optional<T> pop() {
        return elements.popFront();
    }

    // Access the top element without removing it.
    T* top() noexcept {

        auto* node = elements.frontNode();

        return node != nullptr ? &node->data : nullptr;
    }

    const T* top() const noexcept {

        const auto* node = elements.frontNode();

        return node != nullptr ? &node->data : nullptr;
    }

    // Return the number of elements.
    std::size_t size() const noexcept {
        return elements.size();
    }

    // Check whether the stack is empty.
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
