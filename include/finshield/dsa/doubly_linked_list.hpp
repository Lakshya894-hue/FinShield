
#ifndef FINSHIELD_DSA_DOUBLY_LINKED_LIST_HPP
#define FINSHIELD_DSA_DOUBLY_LINKED_LIST_HPP

#include <cstddef>
#include <optional>
#include <utility>

namespace finshield {

template <typename T>
class DoublyLinkedList {

public:

    // Node structure
    struct Node {
        T data;
        Node* prev;
        Node* next;

    private:
        const DoublyLinkedList* owner;

        explicit Node(const T& value)
            : data(value), prev(nullptr),
              next(nullptr), owner(nullptr) {}

        friend class DoublyLinkedList<T>;
    };

private:

    Node* head;
    Node* tail;
    std::size_t currentSize;

    // Detach a node without deleting it.
    void detach(Node* node) noexcept {

        if (node->prev != nullptr) {
            node->prev->next = node->next;
        }
        else {
            head = node->next;
        }

        if (node->next != nullptr) {
            node->next->prev = node->prev;
        }
        else {
            tail = node->prev;
        }

        node->prev = nullptr;
        node->next = nullptr;
    }

public:

    // Constructor
    DoublyLinkedList()
        : head(nullptr), tail(nullptr), currentSize(0) {}

    // Destructor
    ~DoublyLinkedList() {
        clear();
    }

    // Prevent shallow copying.
    DoublyLinkedList(const DoublyLinkedList&) = delete;
    DoublyLinkedList& operator=(const DoublyLinkedList&) = delete;

    // Insert a node at the beginning.
    // Returns the address of the newly created node.
    Node* pushFront(const T& value) {

        Node* newNode = new Node(value);
        newNode->owner = this;

        newNode->next = head;

        if (head != nullptr) {
            head->prev = newNode;
        }
        else {
            tail = newNode;
        }

        head = newNode;
        ++currentSize;

        return newNode;
    }

    // Insert a node at the end.
    Node* pushBack(const T& value) {

        Node* newNode = new Node(value);
        newNode->owner = this;

        newNode->prev = tail;

        if (tail != nullptr) {
            tail->next = newNode;
        }
        else {
            head = newNode;
        }

        tail = newNode;
        ++currentSize;

        return newNode;
    }

    // Remove a node using its address.
    bool remove(Node* node) noexcept {

        if (node == nullptr || node->owner != this) {
            return false;
        }

        detach(node);

        node->owner = nullptr;
        delete node;

        --currentSize;

        return true;
    }

    // Move an existing node to the beginning.
    bool moveToFront(Node* node) noexcept {

        if (node == nullptr || node->owner != this) {
            return false;
        }

        if (node == head) {
            return true;
        }

        detach(node);

        node->next = head;
        head->prev = node;
        head = node;

        return true;
    }

    // Remove and return the first element.
    std::optional<T> popFront() {

        if (head == nullptr) {
            return std::nullopt;
        }

        std::optional<T> result(std::move(head->data));

        remove(head);

        return result;
    }

    // Remove and return the last element.
    std::optional<T> popBack() {

        if (tail == nullptr) {
            return std::nullopt;
        }

        std::optional<T> result(std::move(tail->data));

        remove(tail);

        return result;
    }

    // Remove the first matching value.
    bool removeValue(const T& value) {

        Node* current = head;

        while (current != nullptr) {

            if (current->data == value) {
                return remove(current);
            }

            current = current->next;
        }

        return false;
    }

    // Return the first node.
    Node* frontNode() noexcept {
        return head;
    }

    const Node* frontNode() const noexcept {
        return head;
    }

    // Return the last node.
    Node* backNode() noexcept {
        return tail;
    }

    const Node* backNode() const noexcept {
        return tail;
    }

    // Return the number of elements.
    std::size_t size() const noexcept {
        return currentSize;
    }

    // Check whether the list is empty.
    bool empty() const noexcept {
        return currentSize == 0;
    }

    // Delete all nodes.
    void clear() noexcept {

        Node* current = head;

        while (current != nullptr) {

            Node* nextNode = current->next;

            current->owner = nullptr;
            delete current;

            current = nextNode;
        }

        head = nullptr;
        tail = nullptr;
        currentSize = 0;
    }
};

} // namespace finshield

#endif
