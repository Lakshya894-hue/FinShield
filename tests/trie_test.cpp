
#include <iostream>
#include <string>

#include "finshield/dsa/trie.hpp"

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

    // Test 1: Empty Trie
    Trie trie;

    CHECK(trie.empty());
    CHECK(trie.size() == 0);

    CHECK(!trie.search("apple"));
    CHECK(!trie.startsWith("app"));
    CHECK(trie.countWordsWithPrefix("app") == 0);

    // Test 2: Insert words
    CHECK(trie.insert("apple"));
    CHECK(trie.insert("application"));
    CHECK(trie.insert("app"));
    CHECK(trie.insert("apt"));
    CHECK(trie.insert("bat"));

    CHECK(trie.size() == 5);

    // Test 3: Exact search
    CHECK(trie.search("apple"));
    CHECK(trie.search("application"));
    CHECK(trie.search("app"));
    CHECK(trie.search("apt"));

    CHECK(!trie.search("ap"));
    CHECK(!trie.search("appl"));
    CHECK(!trie.search("unknown"));

    // Test 4: Prefix search
    CHECK(trie.startsWith("a"));
    CHECK(trie.startsWith("ap"));
    CHECK(trie.startsWith("app"));
    CHECK(trie.startsWith("appl"));

    CHECK(!trie.startsWith("xyz"));

    // Test 5: Count words by prefix
    CHECK(trie.countWordsWithPrefix("ap") == 4);
    CHECK(trie.countWordsWithPrefix("app") == 3);
    CHECK(trie.countWordsWithPrefix("appl") == 2);
    CHECK(trie.countWordsWithPrefix("bat") == 1);
    CHECK(trie.countWordsWithPrefix("xyz") == 0);
    CHECK(trie.countWordsWithPrefix("") == 5);

    // Test 6: Duplicate insertion
    CHECK(!trie.insert("apple"));
    CHECK(trie.size() == 5);
    CHECK(trie.countWordsWithPrefix("app") == 3);

    // Test 7: Delete a word with shared prefixes
    CHECK(trie.erase("app"));

    CHECK(!trie.search("app"));
    CHECK(trie.search("apple"));
    CHECK(trie.search("application"));

    CHECK(trie.countWordsWithPrefix("app") == 2);
    CHECK(trie.size() == 4);

    // Test 8: Delete another shared-prefix word
    CHECK(trie.erase("application"));

    CHECK(!trie.search("application"));
    CHECK(trie.search("apple"));

    CHECK(trie.countWordsWithPrefix("app") == 1);

    // Test 9: Delete a missing word
    CHECK(!trie.erase("unknown"));
    CHECK(!trie.erase("appl"));

    CHECK(trie.size() == 3);

    // Test 10: Remove remaining shared-prefix word
    CHECK(trie.erase("apple"));

    CHECK(!trie.startsWith("app"));
    CHECK(trie.startsWith("ap"));
    CHECK(trie.search("apt"));

    // Test 11: UPI ID strings
    Trie upiTrie;

    CHECK(upiTrie.insert("lakshya@upi"));
    CHECK(upiTrie.insert("lakshmi@upi"));
    CHECK(upiTrie.insert("rahul@upi"));
    CHECK(upiTrie.insert("lak@upi"));

    CHECK(upiTrie.search("lakshya@upi"));
    CHECK(upiTrie.startsWith("lak"));

    CHECK(upiTrie.countWordsWithPrefix("lak") == 3);
    CHECK(upiTrie.countWordsWithPrefix("laksh") == 2);

    // Test 12: Case sensitivity
    CHECK(upiTrie.insert("Lakshya@upi"));
    CHECK(upiTrie.search("Lakshya@upi"));
    CHECK(upiTrie.search("lakshya@upi"));
    CHECK(upiTrie.size() == 5);

    // Test 13: Deleting UPI ID
    CHECK(upiTrie.erase("lakshya@upi"));

    CHECK(!upiTrie.search("lakshya@upi"));
    CHECK(upiTrie.search("lakshmi@upi"));
    CHECK(upiTrie.countWordsWithPrefix("lak") == 2);

    // Test 14: Empty string
    Trie emptyWordTrie;

    CHECK(emptyWordTrie.insert(""));
    CHECK(emptyWordTrie.search(""));
    CHECK(emptyWordTrie.startsWith(""));
    CHECK(emptyWordTrie.size() == 1);

    CHECK(emptyWordTrie.insert("hello"));
    CHECK(emptyWordTrie.countWordsWithPrefix("") == 2);

    CHECK(emptyWordTrie.erase(""));
    CHECK(!emptyWordTrie.search(""));
    CHECK(emptyWordTrie.search("hello"));
    CHECK(emptyWordTrie.size() == 1);

    // Test 15: Large dataset
    Trie largeTrie;

    for (int i = 0; i < 1000; ++i) {
        CHECK(largeTrie.insert("upi_" + std::to_string(i)));
    }

    CHECK(largeTrie.size() == 1000);
    CHECK(largeTrie.countWordsWithPrefix("upi_") == 1000);
    CHECK(largeTrie.countWordsWithPrefix("upi_1") == 111);

    // Test duplicate insertion in large dataset.
    CHECK(!largeTrie.insert("upi_500"));
    CHECK(largeTrie.size() == 1000);

    // Test 16: Large dataset deletion
    for (int i = 0; i < 1000; i += 2) {
        CHECK(largeTrie.erase("upi_" + std::to_string(i)));
    }

    CHECK(largeTrie.size() == 500);
    CHECK(largeTrie.countWordsWithPrefix("upi_") == 500);

    CHECK(!largeTrie.search("upi_500"));
    CHECK(largeTrie.search("upi_501"));

    // Test 17: Clear
    largeTrie.clear();

    CHECK(largeTrie.empty());
    CHECK(largeTrie.size() == 0);
    CHECK(largeTrie.countWordsWithPrefix("") == 0);

    std::cout << "All Trie tests passed successfully!\n";

    return 0;
}
