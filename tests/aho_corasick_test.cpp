#include "finshield/dsa/aho_corasick.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

using finshield::dsa::AhoCorasick;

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

    // Test 1: Empty automaton
    AhoCorasick matcher;

    CHECK(matcher.empty());
    CHECK(matcher.patternCount() == 0);
    CHECK(!matcher.isBuilt());

    matcher.build();

    CHECK(matcher.isBuilt());
    CHECK(matcher.search("hello").empty());

    // Test 2: Searching before build must fail
    AhoCorasick unbuilt;

    CHECK(unbuilt.addPattern("hello"));

    bool searchBeforeBuild = false;

    try {
        unbuilt.search("hello");
    }
    catch (const std::logic_error&) {
        searchBeforeBuild = true;
    }

    CHECK(searchBeforeBuild);

    // Test 3: Insert classic Aho-Corasick patterns
    CHECK(matcher.addPattern("he"));
    CHECK(matcher.addPattern("she"));
    CHECK(matcher.addPattern("his"));
    CHECK(matcher.addPattern("hers"));

    CHECK(matcher.patternCount() == 4);
    CHECK(!matcher.empty());

    // Test 4: Duplicate prevention
    CHECK(!matcher.addPattern("he"));
    CHECK(matcher.patternCount() == 4);

    // Test 5: Build failure links
    matcher.build();

    CHECK(matcher.isBuilt());

    // Test 6: Overlapping and suffix matches
    auto matches = matcher.search("ushers");

    CHECK(matches.size() == 3);

    CHECK(matches[0].pattern == "she");
    CHECK(matches[0].position == 1);

    CHECK(matches[1].pattern == "he");
    CHECK(matches[1].position == 2);

    CHECK(matches[2].pattern == "hers");
    CHECK(matches[2].position == 2);

    // Test 7: Multiple matches in a longer string
    auto longerMatches = matcher.search("ahishers");

    CHECK(longerMatches.size() == 4);

    CHECK(longerMatches[0].pattern == "his");
    CHECK(longerMatches[0].position == 1);

    CHECK(longerMatches[1].pattern == "she");
    CHECK(longerMatches[1].position == 3);

    CHECK(longerMatches[2].pattern == "he");
    CHECK(longerMatches[2].position == 4);

    CHECK(longerMatches[3].pattern == "hers");
    CHECK(longerMatches[3].position == 4);

    // Test 8: No matching pattern
    CHECK(matcher.search("completely unrelated").empty());

    // Test 9: Case-sensitive matching
    CHECK(matcher.search("SHE").empty());

    // Test 10: Overlapping patterns
    AhoCorasick overlapTree;

    CHECK(overlapTree.addPattern("a"));
    CHECK(overlapTree.addPattern("aa"));
    CHECK(overlapTree.addPattern("aaa"));

    overlapTree.build();

    auto overlapMatches = overlapTree.search("aaaa");

    CHECK(overlapMatches.size() == 9);

    // Position 0
    CHECK(overlapMatches[0].pattern == "a");
    CHECK(overlapMatches[0].position == 0);

    CHECK(overlapMatches[1].pattern == "aa");
    CHECK(overlapMatches[1].position == 0);

    CHECK(overlapMatches[2].pattern == "aaa");
    CHECK(overlapMatches[2].position == 0);

    // Position 1
    CHECK(overlapMatches[3].pattern == "a");
    CHECK(overlapMatches[3].position == 1);

    CHECK(overlapMatches[4].pattern == "aa");
    CHECK(overlapMatches[4].position == 1);

    CHECK(overlapMatches[5].pattern == "aaa");
    CHECK(overlapMatches[5].position == 1);

    // Position 2
    CHECK(overlapMatches[6].pattern == "a");
    CHECK(overlapMatches[6].position == 2);

    CHECK(overlapMatches[7].pattern == "aa");
    CHECK(overlapMatches[7].position == 2);

    // Position 3
    CHECK(overlapMatches[8].pattern == "a");
    CHECK(overlapMatches[8].position == 3);

    // Test 11: FinShield suspicious SMS phrases
    AhoCorasick smsScanner;

    CHECK(smsScanner.addPattern("account blocked"));
    CHECK(smsScanner.addPattern("verify your upi pin"));
    CHECK(smsScanner.addPattern("kyc update required"));
    CHECK(smsScanner.addPattern("claim cashback"));
    CHECK(smsScanner.addPattern("share otp"));

    smsScanner.build();

    const std::string sms =
        "dear user, your account blocked. "
        "never share otp with anyone.";

    auto smsMatches = smsScanner.search(sms);

    CHECK(smsMatches.size() == 2);

    CHECK(smsMatches[0].pattern == "account blocked");
    CHECK(smsMatches[0].position == 16);

    CHECK(smsMatches[1].pattern == "share otp");

    // Test 12: Pattern insertion after build
    CHECK(smsScanner.addPattern("urgent payment"));

    CHECK(!smsScanner.isBuilt());

    bool searchAfterModification = false;

    try {
        smsScanner.search("urgent payment");
    }
    catch (const std::logic_error&) {
        searchAfterModification = true;
    }

    CHECK(searchAfterModification);

    smsScanner.build();

    auto updatedMatches =
        smsScanner.search("urgent payment required");

    CHECK(updatedMatches.size() == 1);
    CHECK(updatedMatches[0].pattern == "urgent payment");

    // Test 13: Repeated build must not duplicate results
    smsScanner.build();

    auto repeatedBuildMatches =
        smsScanner.search("account blocked");

    CHECK(repeatedBuildMatches.size() == 1);

    // Test 14: Empty patterns are rejected
    bool emptyPatternRejected = false;

    try {
        smsScanner.addPattern("");
    }
    catch (const std::invalid_argument&) {
        emptyPatternRejected = true;
    }

    CHECK(emptyPatternRejected);

    // Test 15: Clear operation
    matcher.clear();

    CHECK(matcher.empty());
    CHECK(matcher.patternCount() == 0);
    CHECK(!matcher.isBuilt());

    matcher.build();

    CHECK(matcher.search("ushers").empty());

    // Test 16: Reuse after clearing
    CHECK(matcher.addPattern("finshield"));
    matcher.build();

    auto reusedMatches = matcher.search(
        "welcome to finshield"
    );

    CHECK(reusedMatches.size() == 1);
    CHECK(reusedMatches[0].pattern == "finshield");
    CHECK(reusedMatches[0].position == 11);

    // Test 17: Large pattern collection
    AhoCorasick largeMatcher;

    for (int i = 10000; i < 10500; ++i) {
        CHECK(
            largeMatcher.addPattern(
                "fraud-" + std::to_string(i)
            )
        );
    }

    CHECK(largeMatcher.patternCount() == 500);

    largeMatcher.build();

    auto largeMatches = largeMatcher.search(
        "prefix fraud-10250 suffix"
    );

    CHECK(largeMatches.size() == 1);
    CHECK(largeMatches[0].pattern == "fraud-10250");
    CHECK(largeMatches[0].position == 7);

    // Test 18: Large text
    AhoCorasick textMatcher;

    CHECK(textMatcher.addPattern("upi"));
    CHECK(textMatcher.addPattern("payment"));
    CHECK(textMatcher.addPattern("fraud"));

    textMatcher.build();

    std::string largeText;

    for (int i = 0; i < 5000; ++i) {
        largeText += "upi payment ";
    }

    auto textMatches = textMatcher.search(largeText);

    CHECK(textMatches.size() == 10000);

    std::cout
        << "All Aho-Corasick tests passed successfully!\n";

    return 0;
}