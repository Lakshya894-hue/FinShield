
#ifndef FINSHIELD_DSA_LRU_CACHE_HPP
#define FINSHIELD_DSA_LRU_CACHE_HPP

#include <cstddef>
#include <functional>

#include "finshield/dsa/hash_map.hpp"
#include "finshield/dsa/doubly_linked_list.hpp"

namespace finshield {

template <typename Key, typename Value,
          typename Hash = std::hash<Key>>
class LRUCache {

private:

    // Each cache entry stores a key and its value.
    struct Entry {
        Key key;
        Value value;
    };

    using List = DoublyLinkedList<Entry>;
    using Node = typename List::Node;

    // Maintains usage order.
    List items;

    // Maps each key to its corresponding list node.
    HashMap<Key, Node*, Hash> index;

    std::size_t maxCapacity;

    // Remove the least recently used entry.
    void evictLeastRecentlyUsed() {

        Node* lruNode = items.backNode();

        if (lruNode == nullptr) {
            return;
        }

        // Remove the entry from the Hash Map.
        index.erase(lruNode->data.key);

        // Delete the corresponding list node.
        items.remove(lruNode);
    }

public:

    // Constructor
    explicit LRUCache(std::size_t capacity)
        : items(),
          index(capacity),
          maxCapacity(capacity) {}

    // Prevent accidental shallow copying.
    LRUCache(const LRUCache&) = delete;
    LRUCache& operator=(const LRUCache&) = delete;

    // Insert or update a cache entry.
    void put(const Key& key, const Value& value) {

        // A zero-capacity cache cannot store entries.
        if (maxCapacity == 0) {
            return;
        }

        // Check whether the key already exists.
        Node** existingNode = index.get(key);

        if (existingNode != nullptr) {

            Node* node = *existingNode;

            // Update the value.
            node->data.value = value;

            // Mark it as most recently used.
            items.moveToFront(node);

            return;
        }

        // Insert a new entry at the front.
        Node* newNode = items.pushFront(Entry{key, value});

        // Register the node in the Hash Map.
        try {
            index.insert(key, newNode);
        }
        catch (...) {
            items.remove(newNode);
            throw;
        }

        // Evict the oldest entry if capacity is exceeded.
        if (items.size() > maxCapacity) {
            evictLeastRecentlyUsed();
        }
    }

    // Retrieve a value and mark it as recently used.
    // Returns nullptr if the key is not present.
    Value* get(const Key& key) {

        Node** foundNode = index.get(key);

        if (foundNode == nullptr) {
            return nullptr;
        }

        Node* node = *foundNode;

        // Move accessed entry to the front.
        items.moveToFront(node);

        return &node->data.value;
    }

    // Read a value without changing its recency.
    const Value* peek(const Key& key) const {

        Node* const* foundNode = index.get(key);

        if (foundNode == nullptr) {
            return nullptr;
        }

        return &(*foundNode)->data.value;
    }

    // Check whether a key exists.
    bool contains(const Key& key) const {
        return index.contains(key);
    }

    // Remove an entry by key.
    bool erase(const Key& key) {

        Node** foundNode = index.get(key);

        if (foundNode == nullptr) {
            return false;
        }

        Node* node = *foundNode;

        index.erase(key);
        items.remove(node);

        return true;
    }

    // Remove all entries.
    void clear() {

        while (!items.empty()) {
            evictLeastRecentlyUsed();
        }
    }

    // Return the current number of entries.
    std::size_t size() const {
        return items.size();
    }

    // Return the maximum capacity.
    std::size_t capacity() const {
        return maxCapacity;
    }

    // Check whether the cache is empty.
    bool empty() const {
        return items.empty();
    }
};

} // namespace finshield

#endif
