#include "finshield/dsa/bk_tree.hpp"

#include <iostream>
#include <string>
#include <vector>

using finshield::dsa::BKTree;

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
    BKTree tree;

    CHECK(tree.empty());
    CHECK(tree.size() == 0);
    CHECK(tree.search("hello", 2).empty());

    // Test 2: Insert strings
    CHECK(tree.insert("cat"));
    CHECK(tree.insert("bat"));
    CHECK(tree.insert("bet"));
    CHECK(tree.insert("bed"));
    CHECK(tree.insert("at"));
    CHECK(tree.insert("dog"));

    CHECK(tree.size() == 6);
    CHECK(!tree.empty());

    // Test 3: Exact search
    CHECK(tree.contains("cat"));
    CHECK(tree.contains("dog"));
    CHECK(!tree.contains("hat"));

    // Test 4: Duplicate insertion
    CHECK(!tree.insert("cat"));
    CHECK(tree.size() == 6);

    // Test 5: Search within distance 1
    auto matches = tree.search("hat", 1);

    CHECK(matches.size() == 3);

    CHECK(matches[0].value == "at");
    CHECK(matches[1].value == "bat");
    CHECK(matches[2].value == "cat");

    for (const auto& match : matches) {
        CHECK(match.distance == 1);
    }

    // Test 6: Exact matching only
    auto exact = tree.search("cat", 0);

    CHECK(exact.size() == 1);
    CHECK(exact[0].value == "cat");
    CHECK(exact[0].distance == 0);

    // Test 7: No matching strings
    CHECK(tree.search("xyz", 0).empty());

    // Test 8: Search with larger distance
    auto broadMatches = tree.search("hat", 3);

    CHECK(broadMatches.size() == 6);

    // Test 9: Edit distance calculations
    CHECK(BKTree::editDistance("kitten", "sitting") == 3);
    CHECK(BKTree::editDistance("cat", "cat") == 0);
    CHECK(BKTree::editDistance("cat", "bat") == 1);
    CHECK(BKTree::editDistance("", "abc") == 3);

    // Test 10: Empty string
    BKTree emptyStringTree;

    CHECK(emptyStringTree.insert(""));
    CHECK(emptyStringTree.contains(""));
    CHECK(emptyStringTree.insert("a"));
    CHECK(emptyStringTree.search("", 0).size() == 1);

    // Test 11: FinShield UPI ID matching
    BKTree upiTree;

    CHECK(upiTree.insert("alice@upi"));
    CHECK(upiTree.insert("bob@upi"));
    CHECK(upiTree.insert("rahul@upi"));
    CHECK(upiTree.insert("sarah@upi"));
    CHECK(upiTree.insert("alice1@upi"));

    auto upiMatches = upiTree.search("alic@upi", 2);

    CHECK(upiMatches.size() == 2);

    CHECK(upiMatches[0].value == "alice@upi");
    CHECK(upiMatches[0].distance == 1);

    CHECK(upiMatches[1].value == "alice1@upi");
    CHECK(upiMatches[1].distance == 2);

    // Test 12: Clear
    tree.clear();

    CHECK(tree.empty());
    CHECK(tree.size() == 0);
    CHECK(tree.search("cat", 2).empty());

    // Test 13: Reuse after clear
    CHECK(tree.insert("finshield"));
    CHECK(tree.contains("finshield"));
    CHECK(tree.size() == 1);

    // Test 14: Larger collection
    BKTree largeTree;

    for (int i = 0; i < 500; ++i) {
        CHECK(largeTree.insert(
            "user" + std::to_string(i) + "@upi"
        ));
    }

    CHECK(largeTree.size() == 500);

    CHECK(largeTree.contains("user250@upi"));

    CHECK(
        largeTree.search("user250@upi", 0).size() == 1
    );

    std::cout << "All BK-Tree tests passed successfully!\n";

    return 0;
}