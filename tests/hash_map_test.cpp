
#include <iostream>
#include <cassert>
#include <string>

#include "finshield/dsa/hash_map.hpp"

using namespace finshield;

// Hash function that deliberately creates collisions
struct ConstantHash {
    std::size_t operator()(const int&) const {
        return 1;
    }
};

int main() {

    HashMap<std::string, int> accounts;

    // Test insertion
    assert(accounts.insert("lakshya@upi", 101));
    assert(accounts.insert("rahul@upi", 102));

    // Test searching
    assert(accounts.get("lakshya@upi") != nullptr);
    assert(*accounts.get("lakshya@upi") == 101);

    // Test updating existing key
    assert(!accounts.insert("lakshya@upi", 999));
    assert(*accounts.get("lakshya@upi") == 999);

    // Test missing key
    assert(accounts.get("unknown@upi") == nullptr);

    // Test deletion
    assert(accounts.erase("rahul@upi"));
    assert(!accounts.contains("rahul@upi"));

    // Test collision handling
    HashMap<int, std::string, ConstantHash> collisionMap;

    collisionMap.insert(10, "A");
    collisionMap.insert(20, "B");
    collisionMap.insert(30, "C");

    assert(*collisionMap.get(10) == "A");
    assert(*collisionMap.get(20) == "B");
    assert(*collisionMap.get(30) == "C");

    // Test rehashing
    HashMap<int, int> resizeMap(2);

    for (int i = 0; i < 100; i++) {
        resizeMap.insert(i, i * 10);
    }

    assert(resizeMap.size() == 100);
    assert(resizeMap.capacity() >= 100);

    for (int i = 0; i < 100; i++) {
        assert(resizeMap.get(i) != nullptr);
        assert(*resizeMap.get(i) == i * 10);
    }

    std::cout << "All HashMap tests passed successfully!\n";

    return 0;
}
