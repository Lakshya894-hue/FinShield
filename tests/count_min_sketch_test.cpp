#include "finshield/dsa/count_min_sketch.hpp"

#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

using finshield::dsa::CountMinSketch;

#define CHECK(condition)                                      \
    do {                                                      \
        if (!(condition)) {                                   \
            std::cerr << "Test failed: " << #condition        \
                      << "\nFile: " << __FILE__               \
                      << "\nLine: " << __LINE__ << '\n';      \
            return 1;                                         \
        }                                                     \
    } while (false)

// Hash function used to deliberately create collisions.
struct ConstantStringHash {
    std::size_t operator()(
        const std::string&
    ) const noexcept {
        return 42;
    }
};

int main() {

    // Test 1: Empty sketch
    CountMinSketch<std::string> sketch;

    CHECK(sketch.empty());
    CHECK(sketch.totalCount() == 0);
    CHECK(sketch.estimate("alice@upi") == 0);
    CHECK(sketch.width() > 0);
    CHECK(sketch.depth() > 0);

    // Test 2: Insert items
    sketch.add("alice@upi");
    sketch.add("bob@upi");
    sketch.add("alice@upi");

    CHECK(sketch.totalCount() == 3);
    CHECK(!sketch.empty());

    CHECK(sketch.estimate("alice@upi") >= 2);
    CHECK(sketch.estimate("bob@upi") >= 1);

    // Test 3: Weighted updates
    sketch.clear();

    sketch.add("alice@upi", 10);
    sketch.add("bob@upi", 5);

    CHECK(sketch.totalCount() == 15);
    CHECK(sketch.estimate("alice@upi") >= 10);
    CHECK(sketch.estimate("bob@upi") >= 5);

    // Estimates cannot exceed the total count.
    CHECK(sketch.estimate("alice@upi") <= 15);
    CHECK(sketch.estimate("bob@upi") <= 15);

    // Test 4: Zero-count update
    const auto previousTotal = sketch.totalCount();

    sketch.add("alice@upi", 0);

    CHECK(sketch.totalCount() == previousTotal);

    // Test 5: Estimates do not decrease after insertion
    const auto previousEstimate =
        sketch.estimate("alice@upi");

    sketch.add("alice@upi", 5);

    CHECK(
        sketch.estimate("alice@upi") >= previousEstimate
    );

    CHECK(sketch.estimate("alice@upi") >= 15);

    // Test 6: Different data type
    CountMinSketch<int> integerSketch;

    integerSketch.add(100, 20);
    integerSketch.add(200, 10);
    integerSketch.add(100, 5);

    CHECK(integerSketch.estimate(100) >= 25);
    CHECK(integerSketch.estimate(200) >= 10);
    CHECK(integerSketch.totalCount() == 35);

    // Test 7: Deliberate hash collisions
    CountMinSketch<
        std::string,
        ConstantStringHash
    > collisionSketch(0.1, 0.9);

    collisionSketch.add("first", 5);
    collisionSketch.add("second", 3);

    // Both items have identical hash values, so
    // every row counter receives both frequencies.
    CHECK(collisionSketch.estimate("first") == 8);
    CHECK(collisionSketch.estimate("second") == 8);

    // Test 8: Clear operation
    sketch.clear();

    CHECK(sketch.empty());
    CHECK(sketch.totalCount() == 0);
    CHECK(sketch.estimate("alice@upi") == 0);

    // Test 9: Reuse after clearing
    sketch.add("finshield@upi", 25);

    CHECK(sketch.totalCount() == 25);
    CHECK(sketch.estimate("finshield@upi") >= 25);

    // Test 10: Invalid epsilon
    bool invalidEpsilon = false;

    try {
        CountMinSketch<int> invalid(0.0, 0.99);
    }
    catch (const std::invalid_argument&) {
        invalidEpsilon = true;
    }

    CHECK(invalidEpsilon);

    // Test 11: Invalid confidence
    bool invalidConfidence = false;

    try {
        CountMinSketch<int> invalid(0.01, 1.0);
    }
    catch (const std::invalid_argument&) {
        invalidConfidence = true;
    }

    CHECK(invalidConfidence);

    // Test 12: Large number of updates
    CountMinSketch<int> largeSketch(0.02, 0.95);

    for (int i = 0; i < 20000; ++i) {
        largeSketch.add(i % 100);
    }

    CHECK(largeSketch.totalCount() == 20000);

    // Each of these 100 values occurs exactly 200 times.
    for (int i = 0; i < 100; ++i) {
        const std::uint64_t estimated =
            largeSketch.estimate(i);

        CHECK(estimated >= 200);
        CHECK(estimated <= 20000);
    }

    // Test 13: Weighted large update
    largeSketch.clear();

    largeSketch.add(999, 100000);

    CHECK(largeSketch.totalCount() == 100000);
    CHECK(largeSketch.estimate(999) >= 100000);

    std::cout
        << "All Count-Min Sketch tests passed successfully!\n";

    return 0;
}