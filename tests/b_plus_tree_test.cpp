#include "finshield/dsa/b_plus_tree.hpp"

#include <iostream>
#include <string>
#include <vector>

using finshield::dsa::BPlusTree;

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
    // Test 1: Empty tree
    BPlusTree<int, std::string, 2> tree;

    CHECK(tree.empty());
    CHECK(tree.size() == 0);
    CHECK(tree.height() == 0);
    CHECK(tree.leafCount() == 0);
    CHECK(tree.find(10) == nullptr);

    // Test 2: Insert records
    std::vector<int> keys = {
        40, 10, 70, 20, 60,
        30, 50, 80, 90, 0
    };

    for (int key : keys) {
        CHECK(tree.insert(key, std::to_string(key)));
    }

    CHECK(tree.size() == 10);
    CHECK(!tree.empty());
    CHECK(tree.height() > 1);
    CHECK(tree.leafCount() > 1);

    // Test 3: Search existing records
    for (int key : keys) {
        const std::string* value = tree.find(key);

        CHECK(value != nullptr);
        CHECK(*value == std::to_string(key));
    }

    // Test 4: Search missing records
    CHECK(tree.find(100) == nullptr);
    CHECK(!tree.contains(100));
    CHECK(tree.contains(40));

    // Test 5: Duplicate key updates existing value
    CHECK(!tree.insert(40, "Updated"));
    CHECK(tree.size() == 10);

    const std::string* updated = tree.find(40);

    CHECK(updated != nullptr);
    CHECK(*updated == "Updated");

    // Test 6: Inclusive range query
    auto range = tree.rangeQuery(20, 70);

    std::vector<int> expectedKeys = {
        20, 30, 40, 50, 60, 70
    };

    CHECK(range.size() == expectedKeys.size());

    for (std::size_t i = 0; i < range.size(); ++i) {
        CHECK(range[i].first == expectedKeys[i]);
    }

    CHECK(range[2].second == "Updated");

    // Test 7: Range with no matching records
    CHECK(tree.rangeQuery(95, 100).empty());

    // Test 8: Invalid range
    CHECK(tree.rangeQuery(70, 20).empty());

    // Test 9: Single-key range
    auto single = tree.rangeQuery(50, 50);

    CHECK(single.size() == 1);
    CHECK(single[0].first == 50);
    CHECK(single[0].second == "50");

    // Test 10: Descending insertion order
    BPlusTree<int, int, 2> descending;

    for (int i = 500; i >= 0; --i) {
        CHECK(descending.insert(i, i * 10));
    }

    CHECK(descending.size() == 501);

    for (int i = 0; i <= 500; ++i) {
        const int* value = descending.find(i);

        CHECK(value != nullptr);
        CHECK(*value == i * 10);
    }

    // Test 11: Large ascending insertion
    BPlusTree<int, int, 3> largeTree;

    for (int i = 0; i < 5000; ++i) {
        CHECK(largeTree.insert(i, i * 10));
    }

    CHECK(largeTree.size() == 5000);
    CHECK(largeTree.height() > 1);
    CHECK(largeTree.leafCount() > 1);

    // Test 12: Large-tree search
    for (int i = 0; i < 5000; ++i) {
        const int* value = largeTree.find(i);

        CHECK(value != nullptr);
        CHECK(*value == i * 10);
    }

    // Test 13: Large-tree range query
    auto largeRange = largeTree.rangeQuery(2495, 2505);

    CHECK(largeRange.size() == 11);

    for (std::size_t i = 0; i < largeRange.size(); ++i) {
        CHECK(largeRange[i].first == 2495 + static_cast<int>(i));
        CHECK(largeRange[i].second ==
              (2495 + static_cast<int>(i)) * 10);
    }

    // Test 14: Clear the tree
    largeTree.clear();

    CHECK(largeTree.empty());
    CHECK(largeTree.size() == 0);
    CHECK(largeTree.height() == 0);
    CHECK(largeTree.leafCount() == 0);
    CHECK(largeTree.find(100) == nullptr);

    // Test 15: Insert after clearing
    CHECK(largeTree.insert(25, 250));
    CHECK(largeTree.size() == 1);

    const int* value = largeTree.find(25);

    CHECK(value != nullptr);
    CHECK(*value == 250);

    std::cout << "All B+ Tree tests passed successfully!\n";

    return 0;
}