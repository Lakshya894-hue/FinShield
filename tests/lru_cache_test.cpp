
#include <iostream>
#include <string>

#include "finshield/dsa/lru_cache.hpp"

using namespace finshield;

#define CHECK(...)                                          \
    do {                                                    \
        if (!(__VA_ARGS__)) {                               \
            std::cerr << "Test failed: " << #__VA_ARGS__    \
                      << "\nFile: " << __FILE__             \
                      << "\nLine: " << __LINE__ << '\n';    \
            return 1;                                       \
        }                                                   \
    } while (false)

int main() {

    // Test 1: Empty cache
    LRUCache<int, std::string> cache(3);

    CHECK(cache.empty());
    CHECK(cache.size() == 0);
    CHECK(cache.capacity() == 3);

    // Test 2: Insert entries
    cache.put(1, "Payment A");
    cache.put(2, "Payment B");
    cache.put(3, "Payment C");

    CHECK(cache.size() == 3);

    // Test 3: Retrieve existing entries
    CHECK(cache.get(1) != nullptr);
    CHECK(*cache.get(1) == "Payment A");

    // Test 4: Missing key
    CHECK(cache.get(99) == nullptr);

    // Test 5: LRU eviction
    // Access 1, making it most recently used.
    cache.get(1);

    // Insert 4. Entry 2 should be evicted.
    cache.put(4, "Payment D");

    CHECK(cache.size() == 3);
    CHECK(cache.contains(1));
    CHECK(!cache.contains(2));
    CHECK(cache.contains(3));
    CHECK(cache.contains(4));

    // Test 6: Updating an existing key
    cache.put(1, "Updated Payment A");

    CHECK(cache.size() == 3);
    CHECK(*cache.get(1) == "Updated Payment A");

    // Updating should also make key 1 most recently used.
    cache.put(5, "Payment E");

    CHECK(cache.contains(1));
    CHECK(!cache.contains(3));
    CHECK(cache.contains(4));
    CHECK(cache.contains(5));

    // Test 7: Peek without changing recency
    LRUCache<int, int> peekCache(2);

    peekCache.put(10, 100);
    peekCache.put(20, 200);

    CHECK(peekCache.peek(10) != nullptr);
    CHECK(*peekCache.peek(10) == 100);

    // Peeking at 10 should not protect it from eviction.
    peekCache.put(30, 300);

    CHECK(!peekCache.contains(10));
    CHECK(peekCache.contains(20));
    CHECK(peekCache.contains(30));

    // Test 8: Delete an entry
    CHECK(cache.erase(4));
    CHECK(!cache.erase(4));
    CHECK(!cache.contains(4));

    // Test 9: Single-entry cache
    LRUCache<int, int> singleCache(1);

    singleCache.put(1, 10);
    singleCache.put(2, 20);

    CHECK(!singleCache.contains(1));
    CHECK(singleCache.contains(2));
    CHECK(singleCache.size() == 1);

    // Test 10: Zero-capacity cache
    LRUCache<int, int> zeroCache(0);

    zeroCache.put(1, 100);

    CHECK(zeroCache.empty());
    CHECK(zeroCache.size() == 0);
    CHECK(zeroCache.get(1) == nullptr);

    // Test 11: Clear the cache
    cache.clear();

    CHECK(cache.empty());
    CHECK(cache.size() == 0);
    CHECK(cache.peek(1) == nullptr);

    // Test 12: Repeated insertions
    LRUCache<int, int> largeCache(50);

    for (int i = 0; i < 100; ++i) {
        largeCache.put(i, i * 10);
    }

    CHECK(largeCache.size() == 50);

    for (int i = 0; i < 50; ++i) {
        CHECK(!largeCache.contains(i));
    }

    for (int i = 50; i < 100; ++i) {
        CHECK(largeCache.contains(i));
        CHECK(*largeCache.peek(i) == i * 10);
    }

    std::cout << "All LRUCache tests passed successfully!\n";

    return 0;
}
