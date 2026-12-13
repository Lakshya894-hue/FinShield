
#include <iostream>
#include <vector>
#include <stdexcept>

#include "finshield/dsa/segment_tree.hpp"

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

    // Test 1: Empty Segment Tree
    SegmentTree<int> emptyTree;

    CHECK(emptyTree.empty());
    CHECK(emptyTree.size() == 0);

    // Test 2: Build from an array
    std::vector<int> values = {
        2, 4, 1, 7, 3, 8, 5, 6
    };

    SegmentTree<int> tree(values);

    CHECK(!tree.empty());
    CHECK(tree.size() == 8);

    // Test 3: Whole-array query
    auto result = tree.query(0, 7);

    CHECK(result.sum == 36);
    CHECK(result.minimum == 1);
    CHECK(result.maximum == 8);

    // Test 4: Partial range query
    result = tree.query(1, 4);

    CHECK(result.sum == 15);
    CHECK(result.minimum == 1);
    CHECK(result.maximum == 7);

    // Test 5: Individual range operations
    CHECK(tree.rangeSum(0, 3) == 14);
    CHECK(tree.rangeMin(0, 3) == 1);
    CHECK(tree.rangeMax(0, 3) == 7);

    // Test 6: Single element query
    CHECK(tree.rangeSum(3, 3) == 7);
    CHECK(tree.rangeMin(3, 3) == 7);
    CHECK(tree.rangeMax(3, 3) == 7);

    // Test 7: Update a single element
    tree.update(2, 10);

    CHECK(tree.rangeSum(0, 7) == 45);
    CHECK(tree.rangeSum(1, 4) == 24);
    CHECK(tree.rangeMin(1, 4) == 3);
    CHECK(tree.rangeMax(1, 4) == 10);

    // Test 8: Update boundary elements
    tree.update(0, -5);
    tree.update(7, 0);

    result = tree.query(0, 7);

    CHECK(result.sum == 32);
    CHECK(result.minimum == -5);
    CHECK(result.maximum == 10);

    CHECK(tree.rangeSum(0, 2) == 9);

    // Test 9: Negative values
    SegmentTree<int> negativeTree(
        std::vector<int>{-8, -3, -12, -1}
    );

    CHECK(negativeTree.rangeSum(0, 3) == -24);
    CHECK(negativeTree.rangeMin(0, 3) == -12);
    CHECK(negativeTree.rangeMax(0, 3) == -1);

    // Test 10: Repeated values
    SegmentTree<int> duplicateTree(
        std::vector<int>{5, 5, 5, 5, 5}
    );

    CHECK(duplicateTree.rangeSum(0, 4) == 25);
    CHECK(duplicateTree.rangeMin(0, 4) == 5);
    CHECK(duplicateTree.rangeMax(0, 4) == 5);

    // Test 11: Floating-point values
    SegmentTree<double> priceTree(
        std::vector<double>{10.5, 20.5, 5.0, 15.0}
    );

    CHECK(priceTree.rangeSum(0, 3) == 51.0);
    CHECK(priceTree.rangeMin(0, 3) == 5.0);
    CHECK(priceTree.rangeMax(0, 3) == 20.5);

    // Test 12: Build and rebuild
    SegmentTree<int> rebuildTree;

    rebuildTree.build(std::vector<int>{1, 2, 3});

    CHECK(rebuildTree.rangeSum(0, 2) == 6);

    rebuildTree.build(std::vector<int>{10, 20});

    CHECK(rebuildTree.size() == 2);
    CHECK(rebuildTree.rangeSum(0, 1) == 30);

    // Test 13: Update invalid index
    bool invalidUpdateCaught = false;

    try {
        tree.update(100, 50);
    }
    catch (const std::out_of_range&) {
        invalidUpdateCaught = true;
    }

    CHECK(invalidUpdateCaught);

    // Test 14: Invalid query range
    bool invalidRangeCaught = false;

    try {
        tree.query(5, 2);
    }
    catch (const std::invalid_argument&) {
        invalidRangeCaught = true;
    }

    CHECK(invalidRangeCaught);

    // Test 15: Out-of-bounds query
    bool outOfBoundsCaught = false;

    try {
        tree.rangeSum(0, 100);
    }
    catch (const std::out_of_range&) {
        outOfBoundsCaught = true;
    }

    CHECK(outOfBoundsCaught);

    // Test 16: Query on empty tree
    bool emptyQueryCaught = false;

    try {
        emptyTree.query(0, 0);
    }
    catch (const std::out_of_range&) {
        emptyQueryCaught = true;
    }

    CHECK(emptyQueryCaught);

    // Test 17: Single-element tree
    SegmentTree<int> singleTree(
        std::vector<int>{42}
    );

    CHECK(singleTree.size() == 1);
    CHECK(singleTree.rangeSum(0, 0) == 42);
    CHECK(singleTree.rangeMin(0, 0) == 42);
    CHECK(singleTree.rangeMax(0, 0) == 42);

    // Test 18: Large dataset
    std::vector<int> largeValues;

    for (int i = 1; i <= 1000; ++i) {
        largeValues.push_back(i);
    }

    SegmentTree<int> largeTree(largeValues);

    CHECK(largeTree.size() == 1000);
    CHECK(largeTree.rangeSum(0, 999) == 500500);
    CHECK(largeTree.rangeMin(0, 999) == 1);
    CHECK(largeTree.rangeMax(0, 999) == 1000);

    // Test 19: Large dataset point update
    largeTree.update(499, -100);

    CHECK(largeTree.rangeSum(0, 999) == 499900);
    CHECK(largeTree.rangeMin(0, 999) == -100);
    CHECK(largeTree.rangeMax(0, 999) == 1000);

    CHECK(largeTree.rangeSum(499, 500) == 401);

    // Test 20: Clear and reuse
    largeTree.clear();

    CHECK(largeTree.empty());
    CHECK(largeTree.size() == 0);

    largeTree.build(std::vector<int>{7, 8, 9});

    CHECK(largeTree.rangeSum(0, 2) == 24);
    CHECK(largeTree.rangeMin(0, 2) == 7);
    CHECK(largeTree.rangeMax(0, 2) == 9);

    std::cout << "All SegmentTree tests passed successfully!\n";

    return 0;
}
