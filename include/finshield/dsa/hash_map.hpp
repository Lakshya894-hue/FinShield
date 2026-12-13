#ifndef FINSHIELD_DSA_HASH_MAP_HPP
#define FINSHIELD_DSA_HASH_MAP_HPP

#include <vector>
#include <functional>
#include <cstddef>
#include <utility>

namespace finshield {

template <typename Key, typename Value,
          typename Hash = std::hash<Key>>
class HashMap {

private:

    // Node of our linked list
    struct Node {
        Key key;
        Value value;
        Node* next;

        Node(const Key& k, const Value& v)
            : key(k), value(v), next(nullptr) {}
    };

    std::vector<Node*> buckets;

    std::size_t currentSize;
    Hash hasher;

    static constexpr double MAX_LOAD_FACTOR = 0.75;

    // Calculate bucket index
    std::size_t getIndex(const Key& key) const {
        return hasher(key) % buckets.size();
    }

    // Rehash the table when load factor exceeds limit
    void rehash(std::size_t newCapacity) {

        std::vector<Node*> newBuckets(newCapacity, nullptr);

        for (Node* head : buckets) {

            Node* current = head;

            while (current != nullptr) {

                Node* nextNode = current->next;

                std::size_t index =
                    hasher(current->key) % newCapacity;

                current->next = newBuckets[index];
                newBuckets[index] = current;

                current = nextNode;
            }
        }

        buckets.swap(newBuckets);
    }

    // Release all allocated nodes
    void clearNodes() {

        for (Node*& head : buckets) {

            while (head != nullptr) {

                Node* temp = head;
                head = head->next;

                delete temp;
            }
        }

        currentSize = 0;
    }

public:

    // Constructor
    explicit HashMap(std::size_t capacity = 8)
        : buckets(capacity == 0 ? 8 : capacity, nullptr),
          currentSize(0) {}

    // Destructor
    ~HashMap() {
        clearNodes();
    }

    // Prevent accidental shallow copying
    HashMap(const HashMap&) = delete;
    HashMap& operator=(const HashMap&) = delete;

    // Insert a key-value pair
    // Returns true if inserted, false if updated
    bool insert(const Key& key, const Value& value) {

        std::size_t index = getIndex(key);

        Node* current = buckets[index];

        // Check whether key already exists
        while (current != nullptr) {

            if (current->key == key) {
                current->value = value;
                return false;
            }

            current = current->next;
        }

        // Check load factor before inserting
        if (static_cast<double>(currentSize + 1) /
            buckets.size() > MAX_LOAD_FACTOR) {

            rehash(buckets.size() * 2);

            index = getIndex(key);
        }

        // Create new node at beginning of chain
        Node* newNode = new Node(key, value);

        newNode->next = buckets[index];
        buckets[index] = newNode;

        ++currentSize;

        return true;
    }

    // Search for a key
    // Returns pointer to value, or nullptr
    Value* get(const Key& key) {

        std::size_t index = getIndex(key);

        Node* current = buckets[index];

        while (current != nullptr) {

            if (current->key == key) {
                return &current->value;
            }

            current = current->next;
        }

        return nullptr;
    }

    // Constant version of search
    const Value* get(const Key& key) const {

        std::size_t index = getIndex(key);

        Node* current = buckets[index];

        while (current != nullptr) {

            if (current->key == key) {
                return &current->value;
            }

            current = current->next;
        }

        return nullptr;
    }

    // Check whether key exists
    bool contains(const Key& key) const {
        return get(key) != nullptr;
    }

    // Delete a key-value pair
    bool erase(const Key& key) {

        std::size_t index = getIndex(key);

        Node* current = buckets[index];
        Node* previous = nullptr;

        while (current != nullptr) {

            if (current->key == key) {

                if (previous == nullptr) {
                    buckets[index] = current->next;
                }
                else {
                    previous->next = current->next;
                }

                delete current;

                --currentSize;

                return true;
            }

            previous = current;
            current = current->next;
        }

        return false;
    }

    // Number of stored elements
    std::size_t size() const {
        return currentSize;
    }

    // Check whether map is empty
    bool empty() const {
        return currentSize == 0;
    }

    // Current load factor
    double loadFactor() const {
        return static_cast<double>(currentSize) /
               buckets.size();
    }

    // Number of buckets
    std::size_t capacity() const {
        return buckets.size();
    }

    // Remove all key-value pairs.
    void clear() noexcept {
        clearNodes();
    }
};

} // namespace finshield

#endif
