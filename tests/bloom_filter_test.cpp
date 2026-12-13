
#include <iostream>
#include <string>
#include <stdexcept>
#include <cmath>
#include <cstddef>

#include "finshield/dsa/bloom_filter.hpp"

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

// Deliberately weak hash function for testing.
struct ConstantHash {

    std::size_t operator()(int) const {
        return 42;
    }
};

int main() {

    // Test 1: Initial state
    BloomFilter<int> filter(100, 0.01);

    CHECK(filter.empty());
    CHECK(filter.insertions() == 0);

    CHECK(filter.bitSize() > 0);
    CHECK(filter.hashFunctionCount() > 0);

    // Test 2: Empty filter lookup
    CHECK(!filter.possiblyContains(10));
    CHECK(!filter.possiblyContains(20));

    // Test 3: Insert an element
    filter.insert(10);

    CHECK(!filter.empty());
    CHECK(filter.insertions() == 1);
    CHECK(filter.possiblyContains(10));

    // Test 4: Insert multiple elements
    filter.insert(20);
    filter.insert(30);
    filter.insert(40);

    CHECK(filter.insertions() == 4);

    // Bloom filters must not have false negatives.
    CHECK(filter.possiblyContains(10));
    CHECK(filter.possiblyContains(20));
    CHECK(filter.possiblyContains(30));
    CHECK(filter.possiblyContains(40));

    // Test 5: Duplicate insertion
    filter.insert(10);

    CHECK(filter.insertions() == 5);
    CHECK(filter.possiblyContains(10));

    // Test 6: False-positive probability estimate
    double probability =
        filter.estimatedFalsePositiveProbability();

    CHECK(probability >= 0.0);
    CHECK(probability <= 1.0);

    // Test 7: String identifiers
    BloomFilter<std::string> stringFilter(1000, 0.01);

    stringFilter.insert("fraud123@upi");
    stringFilter.insert("scam456@upi");
    stringFilter.insert("fake789@upi");

    CHECK(stringFilter.possiblyContains("fraud123@upi"));
    CHECK(stringFilter.possiblyContains("scam456@upi"));
    CHECK(stringFilter.possiblyContains("fake789@upi"));

    // Test 8: A negative response when at least one
    // corresponding bit is zero.
    CHECK(!stringFilter.possiblyContains("legitimate@upi"));

    // Test 9: Custom hash function
    BloomFilter<int, ConstantHash> collisionFilter(50, 0.01);

    collisionFilter.insert(1);
    collisionFilter.insert(2);

    CHECK(collisionFilter.possiblyContains(1));
    CHECK(collisionFilter.possiblyContains(2));

    // A poor hash function can produce false positives.
    CHECK(collisionFilter.possiblyContains(999));

    // Test 10: Larger dataset
    BloomFilter<int> largeFilter(5000, 0.01);

    for (int i = 0; i < 5000; ++i) {
        largeFilter.insert(i);
    }

    CHECK(largeFilter.insertions() == 5000);

    for (int i = 0; i < 5000; ++i) {
        CHECK(largeFilter.possiblyContains(i));
    }

    // Test 11: Verify estimated probability
    double estimated =
        largeFilter.estimatedFalsePositiveProbability();

    CHECK(estimated > 0.0);
    CHECK(estimated < 0.02);

    // Test 12: Validate bit-array sizing.
    // Increasing expected capacity should not reduce
    // the required number of bits for the same probability.
    BloomFilter<int> smaller(100, 0.01);
    BloomFilter<int> larger(1000, 0.01);

    CHECK(larger.bitSize() > smaller.bitSize());

    // Test 13: Different false-positive targets.
    BloomFilter<int> lowerError(1000, 0.001);
    BloomFilter<int> higherError(1000, 0.05);

    CHECK(lowerError.bitSize() > higherError.bitSize());

    // Test 14: Clear the filter
    filter.clear();

    CHECK(filter.empty());
    CHECK(filter.insertions() == 0);
    CHECK(filter.estimatedFalsePositiveProbability() == 0.0);

    CHECK(!filter.possiblyContains(10));
    CHECK(!filter.possiblyContains(20));

    // Test 15: Reuse after clearing
    filter.insert(500);

    CHECK(filter.possiblyContains(500));
    CHECK(filter.insertions() == 1);

    // Test 16: Invalid expected capacity
    bool invalidCapacityCaught = false;

    try {
        BloomFilter<int> invalid(0, 0.01);
    }
    catch (const std::invalid_argument&) {
        invalidCapacityCaught = true;
    }

    CHECK(invalidCapacityCaught);

    // Test 17: Invalid probability = zero
    bool zeroProbabilityCaught = false;

    try {
        BloomFilter<int> invalid(100, 0.0);
    }
    catch (const std::invalid_argument&) {
        zeroProbabilityCaught = true;
    }

    CHECK(zeroProbabilityCaught);

    // Test 18: Invalid probability = one
    bool oneProbabilityCaught = false;

    try {
        BloomFilter<int> invalid(100, 1.0);
    }
    catch (const std::invalid_argument&) {
        oneProbabilityCaught = true;
    }

    CHECK(oneProbabilityCaught);

    // Test 19: Invalid probability = NaN
    bool nanProbabilityCaught = false;

    try {
        BloomFilter<int> invalid(
            100,
            std::nan("")
        );
    }
    catch (const std::invalid_argument&) {
        nanProbabilityCaught = true;
    }

    CHECK(nanProbabilityCaught);

    std::cout << "All BloomFilter tests passed successfully!\n";

    return 0;
}
