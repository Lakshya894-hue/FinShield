#include "finshield/dsa/running_median.hpp"

#include <cmath>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <cstdint>

using finshield::RunningMedian;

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

    // Test 1: Empty structure
    RunningMedian<int> median;

    CHECK(median.empty());
    CHECK(median.size() == 0);
    CHECK(!median.median().has_value());

    // Test 2: Single element
    median.add(10);

    CHECK(median.size() == 1);
    CHECK(median.median().has_value());
    CHECK(*median.median() == 10.0L);

    // Test 3: Two elements
    median.add(20);

    CHECK(*median.median() == 15.0L);

    // Test 4: Three elements
    median.add(30);

    CHECK(*median.median() == 20.0L);

    // Test 5: Four elements
    median.add(40);

    CHECK(*median.median() == 25.0L);

    // Test 6: Unsorted insertion
    RunningMedian<int> unsorted;

    unsorted.add(12);
    unsorted.add(4);
    unsorted.add(5);
    unsorted.add(3);
    unsorted.add(8);
    unsorted.add(7);

    CHECK(*unsorted.median() == 6.0L);

    // Test 7: Negative numbers
    RunningMedian<int> negative;

    negative.add(-5);
    negative.add(-1);
    negative.add(-9);

    CHECK(*negative.median() == -5.0L);

    negative.add(-3);

    CHECK(*negative.median() == -4.0L);

    // Test 8: Duplicate values
    RunningMedian<int> duplicates;

    duplicates.add(7);
    duplicates.add(7);
    duplicates.add(7);
    duplicates.add(7);

    CHECK(*duplicates.median() == 7.0L);
    CHECK(duplicates.size() == 4);

    // Test 9: Floating-point values
    RunningMedian<double> floating;

    floating.add(1.5);
    floating.add(2.5);

    CHECK(std::fabs(
        static_cast<double>(*floating.median()) - 2.0
    ) < 1e-9);

    floating.add(3.5);

    CHECK(std::fabs(
        static_cast<double>(*floating.median()) - 2.5
    ) < 1e-9);

    // Test 10: Even-sized median with a fractional result
    RunningMedian<int> fractional;

    fractional.add(10);
    fractional.add(11);

    CHECK(*fractional.median() == 10.5L);

    // Test 11: Heap size balancing
    RunningMedian<int> balanced;

    for (int i = 1; i <= 100; ++i) {
        balanced.add(i);

        CHECK(
            balanced.lowerSize() == balanced.upperSize() ||
            balanced.lowerSize() == balanced.upperSize() + 1
        );
    }

    CHECK(balanced.size() == 100);
    CHECK(*balanced.median() == 50.5L);

    // Test 12: FinShield payment amount example
    // Amounts are represented in paise.
    RunningMedian<std::int64_t> payments;

    payments.add(10000);
    payments.add(15000);
    payments.add(20000);
    payments.add(25000);

    CHECK(*payments.median() == 17500.0L);

    // Test 13: Clear operation
    payments.clear();

    CHECK(payments.empty());
    CHECK(payments.size() == 0);
    CHECK(!payments.median().has_value());

    // Test 14: Reuse after clearing
    payments.add(5000);
    payments.add(15000);

    CHECK(*payments.median() == 10000.0L);

    // Test 15: Large increasing dataset
    RunningMedian<int> large;

    for (int i = 0; i < 20000; ++i) {
        large.add(i);
    }

    CHECK(large.size() == 20000);
    CHECK(*large.median() == 9999.5L);

    // Test 16: Large negative dataset
    RunningMedian<int> largeNegative;

    for (int i = -20000; i < 0; ++i) {
        largeNegative.add(i);
    }

    CHECK(largeNegative.size() == 20000);
    CHECK(*largeNegative.median() == -10000.5L);

    // Test 17: Reject NaN
    RunningMedian<double> invalidValues;

    bool nanRejected = false;

    try {
        invalidValues.add(
            std::numeric_limits<double>::quiet_NaN()
        );
    }
    catch (const std::invalid_argument&) {
        nanRejected = true;
    }

    CHECK(nanRejected);
    CHECK(invalidValues.empty());

    // Test 18: Reject infinity
    bool infinityRejected = false;

    try {
        invalidValues.add(
            std::numeric_limits<double>::infinity()
        );
    }
    catch (const std::invalid_argument&) {
        infinityRejected = true;
    }

    CHECK(infinityRejected);

    std::cout
        << "All Running Median tests passed successfully!\n";

    return 0;
}