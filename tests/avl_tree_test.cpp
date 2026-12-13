#include <iostream>
#include <vector>
#include <string>

#include "finshield/dsa/avl_tree.hpp"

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

    // Test 1: Empty AVL Tree
    AVLTree<int> tree;

    CHECK(tree.empty());
    CHECK(tree.size() == 0);
    CHECK(tree.height() == 0);
    CHECK(tree.isBalanced());

    CHECK(tree.search(10) == nullptr);
    CHECK(tree.minimum() == nullptr);
    CHECK(tree.maximum() == nullptr);

    // Test 2: LL Rotation
    AVLTree<int> llTree;

    CHECK(llTree.insert(30));
    CHECK(llTree.insert(20));
    CHECK(llTree.insert(10));

    CHECK(llTree.isBalanced());
    CHECK(llTree.height() == 2);

    CHECK(llTree.preorderTraversal() ==
          std::vector<int>({20, 10, 30}));

    // Test 3: RR Rotation
    AVLTree<int> rrTree;

    CHECK(rrTree.insert(10));
    CHECK(rrTree.insert(20));
    CHECK(rrTree.insert(30));

    CHECK(rrTree.isBalanced());
    CHECK(rrTree.height() == 2);

    CHECK(rrTree.preorderTraversal() ==
          std::vector<int>({20, 10, 30}));

    // Test 4: LR Rotation
    AVLTree<int> lrTree;

    CHECK(lrTree.insert(30));
    CHECK(lrTree.insert(10));
    CHECK(lrTree.insert(20));

    CHECK(lrTree.isBalanced());
    CHECK(lrTree.height() == 2);

    CHECK(lrTree.preorderTraversal() ==
          std::vector<int>({20, 10, 30}));

    // Test 5: RL Rotation
    AVLTree<int> rlTree;

    CHECK(rlTree.insert(10));
    CHECK(rlTree.insert(30));
    CHECK(rlTree.insert(20));

    CHECK(rlTree.isBalanced());
    CHECK(rlTree.height() == 2);

    CHECK(rlTree.preorderTraversal() ==
          std::vector<int>({20, 10, 30}));

    // Test 6: General insertion
    AVLTree<int> values;

    int input[] = {50, 30, 70, 20, 40, 60, 80};

    for (int value : input) {
        CHECK(values.insert(value));
        CHECK(values.isBalanced());
    }

    CHECK(values.size() == 7);
    CHECK(values.height() == 3);

    // Test 7: Duplicate insertion
    CHECK(!values.insert(50));
    CHECK(!values.insert(30));
    CHECK(values.size() == 7);
    CHECK(values.isBalanced());

    // Test 8: Searching
    CHECK(values.contains(50));
    CHECK(values.contains(60));
    CHECK(!values.contains(999));

    CHECK(values.search(40) != nullptr);
    CHECK(*values.search(40) == 40);

    // Test 9: Minimum and maximum
    CHECK(values.minimum() != nullptr);
    CHECK(*values.minimum() == 20);

    CHECK(values.maximum() != nullptr);
    CHECK(*values.maximum() == 80);

    // Test 10: Traversals
    CHECK(values.inorderTraversal() ==
          std::vector<int>({20, 30, 40, 50, 60, 70, 80}));

    CHECK(values.preorderTraversal() ==
          std::vector<int>({50, 30, 20, 40, 70, 60, 80}));

    CHECK(values.postorderTraversal() ==
          std::vector<int>({20, 40, 30, 60, 80, 70, 50}));

    // Test 11: Delete a leaf node
    CHECK(values.erase(20));
    CHECK(!values.contains(20));
    CHECK(values.isBalanced());

    // Test 12: Delete a node with one child
    CHECK(values.erase(30));
    CHECK(!values.contains(30));
    CHECK(values.contains(40));
    CHECK(values.isBalanced());

    // Test 13: Delete a node with two children
    CHECK(values.erase(70));
    CHECK(!values.contains(70));
    CHECK(values.contains(60));
    CHECK(values.contains(80));
    CHECK(values.isBalanced());

    // Test 14: Delete the root
    CHECK(values.erase(50));
    CHECK(!values.contains(50));
    CHECK(values.size() == 3);
    CHECK(values.isBalanced());

    CHECK(values.inorderTraversal() ==
          std::vector<int>({40, 60, 80}));

    // Test 15: Delete a missing value
    CHECK(!values.erase(999));
    CHECK(values.size() == 3);
    CHECK(values.isBalanced());

    // Test 16: String values
    AVLTree<std::string> names;

    CHECK(names.insert("Rahul"));
    CHECK(names.insert("Lakshya"));
    CHECK(names.insert("Aman"));

    CHECK(names.contains("Lakshya"));
    CHECK(names.isBalanced());

    CHECK(names.inorderTraversal() ==
          std::vector<std::string>(
              {"Aman", "Lakshya", "Rahul"}
          ));

    // Test 17: Large ascending insertion
    // An ordinary BST would become a long chain here.
    AVLTree<int> largeTree;

    for (int i = 1; i <= 1000; ++i) {
        CHECK(largeTree.insert(i));
    }

    CHECK(largeTree.size() == 1000);
    CHECK(largeTree.isBalanced());

    // The bound is deliberately generous.
    CHECK(largeTree.height() <= 20);

    for (int i = 1; i <= 1000; ++i) {
        CHECK(largeTree.contains(i));
    }

    // Test 18: Repeated deletion and rebalancing
    for (int i = 2; i <= 1000; i += 2) {

        CHECK(largeTree.erase(i));
        CHECK(largeTree.isBalanced());
    }

    CHECK(largeTree.size() == 500);

    // Test 19: Clear
    largeTree.clear();

    CHECK(largeTree.empty());
    CHECK(largeTree.size() == 0);
    CHECK(largeTree.height() == 0);
    CHECK(largeTree.isBalanced());

    std::cout << "All AVLTree tests passed successfully!\n";

    return 0;
}
