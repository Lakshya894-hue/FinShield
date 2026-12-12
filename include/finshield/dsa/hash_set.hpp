
#ifndef FINSHIELD_DSA_HASH_SET_HPP
#define FINSHIELD_DSA_HASH_SET_HPP

#include <cstddef>
#include <functional>

#include "finshield/dsa/hash_map.hpp"

namespace finshield {

template <typename Key, typename Hash = std::hash<Key>>
class HashSet {

private:

    // HashMap stores each unique key with a dummy bool value.
    HashMap<Key, bool, Hash> elements;

public:

    // Constructor
    explicit HashSet(std::size_t capacity = 8)
        : elements(capacity) {}

    // Insert an element.
    // Returns true if newly inserted, false if already present.
    bool insert(const Key& key) {
        return elements.insert(key, true);
    }

    // Check whether an element exists.
    bool contains(const Key& key) const {
        return elements.contains(key);
    }

    // Remove an element.
    // Returns true if removed, false if not found.
    bool erase(const Key& key) {
        return elements.erase(key);
    }

    // Return the number of elements.
    std::size_t size() const {
        return elements.size();
    }

    // Check whether the set is empty.
    bool empty() const {
        return elements.empty();
    }
};

} // namespace finshield

#endif
