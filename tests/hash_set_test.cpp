
#include <iostream>
#include <string>

#include "finshield/dsa/hash_set.hpp"

using namespace finshield;

// Custom hasher to deliberately create collisions.
struct ConstantHash {
    std::size_t operator()(int) const {
        return 1;
    }
};

// Test macro that works in both Debug and Release builds.
#define CHECK(condition)                                      \
    do {                                                      \
        if (!(condition)) {                                   \
            std::cerr << "Test failed: " << #condition        \
                      << "\nFile: " << __FILE__               \
                      << "\nLine: " << __LINE__ << '\n';      \
            return 1;                                         \
        }                                                     \
    } while (false)

int main() {

    // Test 1: Empty set
    HashSet<int> numbers;

    CHECK(numbers.empty());
    CHECK(numbers.size() == 0);

    // Test 2: Insert elements
    CHECK(numbers.insert(10));
    CHECK(numbers.insert(20));
    CHECK(numbers.insert(30));

    CHECK(numbers.size() == 3);

    // Test 3: Duplicate insertion
    CHECK(!numbers.insert(10));
    CHECK(numbers.size() == 3);

    // Test 4: Search elements
    CHECK(numbers.contains(10));
    CHECK(numbers.contains(20));
    CHECK(!numbers.contains(40));

    // Test 5: Delete elements
    CHECK(numbers.erase(20));
    CHECK(!numbers.erase(20));

    CHECK(!numbers.contains(20));
    CHECK(numbers.size() == 2);

    // Test 6: String keys
    HashSet<std::string> names;

    CHECK(names.insert("Lakshya"));
    CHECK(names.insert("FinShield"));
    CHECK(!names.insert("Lakshya"));

    CHECK(names.contains("Lakshya"));
    CHECK(names.size() == 2);

    // Test 7: Collision handling
    HashSet<int, ConstantHash> collisionSet;

    CHECK(collisionSet.insert(1));
    CHECK(collisionSet.insert(2));
    CHECK(collisionSet.insert(3));

    CHECK(collisionSet.contains(1));
    CHECK(collisionSet.contains(2));
    CHECK(collisionSet.contains(3));

    // Remove an element from the collision chain.
    CHECK(collisionSet.erase(2));

    CHECK(!collisionSet.contains(2));
    CHECK(collisionSet.contains(1));
    CHECK(collisionSet.contains(3));

    // Test 8: Rehashing
    HashSet<int> largeSet;

    for (int i = 0; i < 100; ++i) {
        CHECK(largeSet.insert(i));
    }

    CHECK(largeSet.size() == 100);

    for (int i = 0; i < 100; ++i) {
        CHECK(largeSet.contains(i));
    }

    std::cout << "All HashSet tests passed successfully!\n";

    return 0;
}
