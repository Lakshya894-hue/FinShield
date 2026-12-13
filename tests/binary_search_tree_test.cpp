#include <iostream>
#include <vector>
#include <string>

#include "finshield/dsa/binary_search_tree.hpp"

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

    // Test 1: Empty BST
    BinarySearchTree<int> tree;

    CHECK(tree.empty());
    CHECK(tree.size() == 0);
    CHECK(tree.height() == 0);

    CHECK(tree.search(10) == nullptr);
    CHECK(tree.minimum() == nullptr);
    CHECK(tree.maximum() == nullptr);

    // Test 2: Insert values
    int values[] = {50, 30, 70, 20, 40, 60, 80};

    for (int value : values) {
        CHECK(tree.insert(value));
    }

    CHECK(tree.size() == 7);
    CHECK(!tree.empty());

    // Test 3: Duplicate insertion
    CHECK(!tree.insert(50));
    CHECK(!tree.insert(30));
    CHECK(tree.size() == 7);

    // Test 4: Searching
    CHECK(tree.search(50) != nullptr);
    CHECK(*tree.search(50) == 50);

    CHECK(tree.search(60) != nullptr);
    CHECK(*tree.search(60) == 60);

    CHECK(!tree.contains(100));
    CHECK(tree.search(100) == nullptr);

    // Test 5: Minimum and maximum
    CHECK(tree.minimum() != nullptr);
    CHECK(*tree.minimum() == 20);

    CHECK(tree.maximum() != nullptr);
    CHECK(*tree.maximum() == 80);

    // Test 6: Inorder traversal
    std::vector<int> expectedInorder =
        {20, 30, 40, 50, 60, 70, 80};

    CHECK(tree.inorderTraversal() == expectedInorder);

    // Test 7: Preorder traversal
    std::vector<int> expectedPreorder =
        {50, 30, 20, 40, 70, 60, 80};

    CHECK(tree.preorderTraversal() == expectedPreorder);

    // Test 8: Postorder traversal
    std::vector<int> expectedPostorder =
        {20, 40, 30, 60, 80, 70, 50};

    CHECK(tree.postorderTraversal() == expectedPostorder);

    // Test 9: Height
    CHECK(tree.height() == 3);

    // Test 10: Delete leaf node
    CHECK(tree.erase(20));
    CHECK(!tree.contains(20));
    CHECK(tree.size() == 6);

    // Test 11: Delete node with one child
    CHECK(tree.erase(30));
    CHECK(!tree.contains(30));
    CHECK(tree.contains(40));

    // Test 12: Delete node with two children
    CHECK(tree.erase(70));
    CHECK(!tree.contains(70));
    CHECK(tree.contains(60));
    CHECK(tree.contains(80));

    // Test 13: Delete root node
    CHECK(tree.erase(50));
    CHECK(!tree.contains(50));
    CHECK(tree.size() == 3);

    std::vector<int> finalValues = {40, 60, 80};

    CHECK(tree.inorderTraversal() == finalValues);

    // Test 14: Delete missing value
    CHECK(!tree.erase(999));

    // Test 15: Clear the tree
    tree.clear();

    CHECK(tree.empty());
    CHECK(tree.size() == 0);
    CHECK(tree.height() == 0);

    // Test 16: String values
    BinarySearchTree<std::string> names;

    CHECK(names.insert("Rahul"));
    CHECK(names.insert("Lakshya"));
    CHECK(names.insert("Aman"));

    CHECK(names.contains("Lakshya"));

    std::vector<std::string> expectedNames =
        {"Aman", "Lakshya", "Rahul"};

    CHECK(names.inorderTraversal() == expectedNames);

    // Test 17: Degenerate tree
    BinarySearchTree<int> linearTree;

    for (int i = 1; i <= 100; ++i) {
        CHECK(linearTree.insert(i));
    }

    CHECK(linearTree.size() == 100);
    CHECK(linearTree.height() == 100);

    for (int i = 1; i <= 100; ++i) {
        CHECK(linearTree.contains(i));
    }

    linearTree.clear();

    CHECK(linearTree.empty());

    std::cout << "All BinarySearchTree tests passed successfully!\n";

    return 0;
}
