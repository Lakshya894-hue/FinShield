#include <iostream>
#include <stdexcept>
#include <vector>

#include "finshield/dsa/disjoint_set_union.hpp"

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

    // Test 1: Empty DSU
    DisjointSetUnion emptyDSU;

    CHECK(emptyDSU.empty());
    CHECK(emptyDSU.size() == 0);
    CHECK(emptyDSU.setCount() == 0);

    // Test 2: Constructor initialization
    DisjointSetUnion dsu(5);

    CHECK(dsu.size() == 5);
    CHECK(dsu.setCount() == 5);
    CHECK(!dsu.empty());

    // Every element initially belongs to its own set.
    for (std::size_t i = 0; i < 5; ++i) {

        CHECK(dsu.find(i) == i);
        CHECK(dsu.componentSize(i) == 1);
    }

    // Test 3: Initially disconnected elements
    CHECK(!dsu.connected(0, 1));
    CHECK(!dsu.connected(1, 2));

    // Test 4: Union two elements
    CHECK(dsu.unite(0, 1));

    CHECK(dsu.connected(0, 1));
    CHECK(dsu.componentSize(0) == 2);
    CHECK(dsu.setCount() == 4);

    // Test 5: Repeated union
    CHECK(!dsu.unite(0, 1));
    CHECK(dsu.setCount() == 4);

    // Test 6: Merge two additional sets
    CHECK(dsu.unite(2, 3));

    CHECK(dsu.connected(2, 3));
    CHECK(dsu.componentSize(2) == 2);

    // Test 7: Merge two larger components
    CHECK(dsu.unite(1, 2));

    CHECK(dsu.connected(0, 3));
    CHECK(dsu.componentSize(0) == 4);
    CHECK(dsu.setCount() == 2);

    // Element 4 remains independent.
    CHECK(!dsu.connected(0, 4));
    CHECK(dsu.componentSize(4) == 1);

    // Test 8: Verify all elements have same representative.
    std::size_t representative = dsu.find(0);

    CHECK(dsu.find(1) == representative);
    CHECK(dsu.find(2) == representative);
    CHECK(dsu.find(3) == representative);

    // Test 9: Dynamic set creation
    std::size_t newElement = dsu.makeSet();

    CHECK(newElement == 5);
    CHECK(dsu.size() == 6);
    CHECK(dsu.setCount() == 3);

    CHECK(dsu.find(newElement) == newElement);
    CHECK(dsu.componentSize(newElement) == 1);

    // Test 10: Join dynamically created element.
    CHECK(dsu.unite(4, 5));

    CHECK(dsu.connected(4, 5));
    CHECK(dsu.componentSize(4) == 2);

    // Test 11: Duplicate unions and connectivity
    CHECK(dsu.connected(0, 3));
    CHECK(dsu.connected(4, 5));
    CHECK(!dsu.connected(0, 5));

    CHECK(!dsu.unite(4, 5));

    // Test 12: Independent DSU instances
    DisjointSetUnion anotherDSU(3);

    CHECK(anotherDSU.setCount() == 3);
    CHECK(!anotherDSU.connected(0, 1));

    CHECK(anotherDSU.unite(0, 2));

    CHECK(anotherDSU.connected(0, 2));
    CHECK(!anotherDSU.connected(0, 1));

    // Test 13: Invalid index handling
    bool invalidFindCaught = false;

    try {
        dsu.find(100);
    }
    catch (const std::out_of_range&) {
        invalidFindCaught = true;
    }

    CHECK(invalidFindCaught);

    bool invalidUnionCaught = false;

    try {
        dsu.unite(0, 100);
    }
    catch (const std::out_of_range&) {
        invalidUnionCaught = true;
    }

    CHECK(invalidUnionCaught);

    // Test 14: Large dataset
    DisjointSetUnion largeDSU(10000);

    CHECK(largeDSU.size() == 10000);
    CHECK(largeDSU.setCount() == 10000);

    // Merge all elements into one component.
    for (std::size_t i = 1; i < 10000; ++i) {

        CHECK(largeDSU.unite(0, i));
    }

    CHECK(largeDSU.setCount() == 1);
    CHECK(largeDSU.componentSize(0) == 10000);

    for (std::size_t i = 0; i < 10000; ++i) {
        CHECK(largeDSU.connected(0, i));
    }

    // Test 15: Clear
    largeDSU.clear();

    CHECK(largeDSU.empty());
    CHECK(largeDSU.size() == 0);
    CHECK(largeDSU.setCount() == 0);

    // Test 16: Reuse after clear
    std::size_t first = largeDSU.makeSet();
    std::size_t second = largeDSU.makeSet();

    CHECK(first == 0);
    CHECK(second == 1);

    CHECK(largeDSU.unite(first, second));
    CHECK(largeDSU.connected(first, second));

    std::cout << "All DisjointSetUnion tests passed successfully!\n";

    return 0;
}
