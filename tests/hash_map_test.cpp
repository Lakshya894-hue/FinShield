
#include <iostream>
#include <string>
#include <cstddef>

#include "finshield/dsa/hash_map.hpp"

using namespace finshield;

// Hash function that deliberately creates collisions.
struct ConstantHash {
    std::size_t operator()(const int&) const {
        return 1;
    }
};

// Test macro that works in both Debug and Release builds.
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

    // Test 1: Insertion
    HashMap<std::string, int> accounts;

    CHECK(accounts.insert("lakshya@upi", 101));
    CHECK(accounts.insert("rahul@upi", 102));

    // Test 2: Searching
    CHECK(accounts.get("lakshya@upi") != nullptr);
    CHECK(*accounts.get("lakshya@upi") == 101);

    // Test 3: Updating an existing key
    CHECK(!accounts.insert("lakshya@upi", 999));
    CHECK(*accounts.get("lakshya@upi") == 999);

    // Test 4: Searching for a missing key
    CHECK(accounts.get("unknown@upi") == nullptr);

    // Test 5: Deletion
    CHECK(accounts.erase("rahul@upi"));
    CHECK(!accounts.contains("rahul@upi"));

    // Test 6: Collision handling
    HashMap<int, std::string, ConstantHash> collisionMap;

    CHECK(collisionMap.insert(10, "A"));
    CHECK(collisionMap.insert(20, "B"));
    CHECK(collisionMap.insert(30, "C"));

    CHECK(collisionMap.get(10) != nullptr);
    CHECK(*collisionMap.get(10) == "A");

    CHECK(collisionMap.get(20) != nullptr);
    CHECK(*collisionMap.get(20) == "B");

    CHECK(collisionMap.get(30) != nullptr);
    CHECK(*collisionMap.get(30) == "C");

    // Test 7: Rehashing
    HashMap<int, int> resizeMap(2);

    for (int i = 0; i < 100; i++) {
        CHECK(resizeMap.insert(i, i * 10));
    }

    CHECK(resizeMap.size() == 100);
    CHECK(resizeMap.capacity() >= 100);

    for (int i = 0; i < 100; i++) {

        CHECK(resizeMap.get(i) != nullptr);
        CHECK(*resizeMap.get(i) == i * 10);
    }

    // Test clearing and reusing the map
    resizeMap.clear();

    CHECK(resizeMap.empty());
    CHECK(resizeMap.size() == 0);
    CHECK(resizeMap.get(10) == nullptr);

    CHECK(resizeMap.insert(10, 100));
    CHECK(*resizeMap.get(10) == 100);

    std::cout << "All HashMap tests passed successfully!\n";

    return 0;
}
