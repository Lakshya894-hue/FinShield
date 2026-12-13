#include <iostream>
#include <vector>
#include <stdexcept>

#include "finshield/dsa/fenwick_tree.hpp"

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

    // Test 1: Empty Fenwick Tree
    FenwickTree<int> emptyTree;

    CHECK(emptyTree.empty());
    CHECK(emptyTree.size() == 0);

    // Test 2: Build from an array
    std::vector<int> values = {
        2, 4, 1, 7, 3, 8, 5, 6
    };

    FenwickTree<int> tree(values);

    CHECK(!tree.empty());
    CHECK(tree.size() == 8);

    // Test 3: Prefix sum
    CHECK(tree.prefixSum(0) == 2);
    CHECK(tree.prefixSum(2) == 7);
    CHECK(tree.prefixSum(3) == 14);
    CHECK(tree.prefixSum(7) == 36);

    // Test 4: Range sum
    CHECK(tree.rangeSum(0, 7) == 36);
    CHECK(tree.rangeSum(1, 4) == 15);
    CHECK(tree.rangeSum(0, 3) == 14);
    CHECK(tree.rangeSum(3, 3) == 7);

    // Test 5: Get individual values
    for (std::size_t i = 0; i < values.size(); ++i) {
        CHECK(tree.get(i) == values[i]);
    }

    // Test 6: Incremental update
    tree.add(2, 9);

    CHECK(tree.get(2) == 10);
    CHECK(tree.rangeSum(0, 7) == 45);
    CHECK(tree.prefixSum(3) == 23);

    // Test 7: Negative incremental update
    tree.add(2, -4);

    CHECK(tree.get(2) == 6);
    CHECK(tree.rangeSum(0, 7) == 41);

    // Test 8: Absolute update
    tree.update(0, -5);

    CHECK(tree.get(0) == -5);
    CHECK(tree.rangeSum(0, 7) == 34);

    // Test 9: Update another element
    tree.update(7, 0);

    CHECK(tree.get(7) == 0);
    CHECK(tree.rangeSum(0, 7) == 28);

    // Test 10: Negative values
    FenwickTree<int> negativeTree(
        std::vector<int>{-8, -3, -12, -1}
    );

    CHECK(negativeTree.prefixSum(2) == -23);
    CHECK(negativeTree.rangeSum(1, 3) == -16);
    CHECK(negativeTree.rangeSum(0, 3) == -24);

    // Test 11: Floating-point values
    FenwickTree<double> priceTree(
        std::vector<double>{10.5, 20.5, 5.0, 15.0}
    );

    CHECK(priceTree.rangeSum(0, 3) == 51.0);
    CHECK(priceTree.rangeSum(1, 2) == 25.5);

    priceTree.add(2, 2.5);

    CHECK(priceTree.get(2) == 7.5);
    CHECK(priceTree.rangeSum(0, 3) == 53.5);

    // Test 12: Build and rebuild
    FenwickTree<int> rebuildTree;

    rebuildTree.build({1, 2, 3});

    CHECK(rebuildTree.rangeSum(0, 2) == 6);

    rebuildTree.build({10, 20, 30, 40});

    CHECK(rebuildTree.size() == 4);
    CHECK(rebuildTree.prefixSum(3) == 100);

    // Test 13: Invalid update
    bool invalidUpdateCaught = false;

    try {
        tree.update(100, 50);
    }
    catch (const std::out_of_range&) {
        invalidUpdateCaught = true;
    }

    CHECK(invalidUpdateCaught);

    // Test 14: Invalid prefix query
    bool invalidPrefixCaught = false;

    try {
        tree.prefixSum(100);
    }
    catch (const std::out_of_range&) {
        invalidPrefixCaught = true;
    }

    CHECK(invalidPrefixCaught);

    // Test 15: Invalid range
    bool invalidRangeCaught = false;

    try {
        tree.rangeSum(5, 2);
    }
    catch (const std::invalid_argument&) {
        invalidRangeCaught = true;
    }

    CHECK(invalidRangeCaught);

    // Test 16: Out-of-bounds range
    bool outOfBoundsCaught = false;

    try {
        tree.rangeSum(0, 100);
    }
    catch (const std::out_of_range&) {
        outOfBoundsCaught = true;
    }

    CHECK(outOfBoundsCaught);

    // Test 17: Query on empty tree
    bool emptyQueryCaught = false;

    try {
        emptyTree.prefixSum(0);
    }
    catch (const std::out_of_range&) {
        emptyQueryCaught = true;
    }

    CHECK(emptyQueryCaught);

    // Test 18: Single element
    FenwickTree<int> singleTree(
        std::vector<int>{42}
    );

    CHECK(singleTree.prefixSum(0) == 42);
    CHECK(singleTree.rangeSum(0, 0) == 42);

    singleTree.update(0, 100);

    CHECK(singleTree.get(0) == 100);

    // Test 19: Large dataset
    std::vector<int> largeValues;

    for (int i = 1; i <= 1000; ++i) {
        largeValues.push_back(i);
    }

    FenwickTree<int> largeTree(largeValues);

    CHECK(largeTree.size() == 1000);
    CHECK(largeTree.prefixSum(999) == 500500);

    CHECK(largeTree.rangeSum(99, 199) == 15150);

    // Test 20: Point update on large dataset
    largeTree.update(499, -100);

    CHECK(largeTree.get(499) == -100);
    CHECK(largeTree.prefixSum(999) == 499900);

    CHECK(largeTree.rangeSum(499, 500) == 401);

    // Test 21: Clear and reuse
    largeTree.clear();

    CHECK(largeTree.empty());
    CHECK(largeTree.size() == 0);

    largeTree.build({7, 8, 9});

    CHECK(largeTree.prefixSum(2) == 24);
    CHECK(largeTree.rangeSum(1, 2) == 17);

    std::cout << "All FenwickTree tests passed successfully!\n";

    return 0;
}
