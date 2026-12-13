#include "finshield/dsa/hyperloglog.hpp"

#include <cmath>
#include <iostream>
#include <stdexcept>
#include <string>

using finshield::dsa::HyperLogLog;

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

    // Test 1: Empty sketch
    HyperLogLog<int> sketch;

    CHECK(sketch.empty());
    CHECK(sketch.estimate() == 0.0);
    CHECK(sketch.precision() == 10);
    CHECK(sketch.registerCount() == 1024);

    // Test 2: Insert one element
    sketch.add(100);

    CHECK(!sketch.empty());
    CHECK(sketch.estimate() >= 0.0);

    // Test 3: Duplicate elements
    HyperLogLog<int> duplicateSketch;

    for (int i = 0; i < 10; ++i) {
        duplicateSketch.add(42);
    }

    const double beforeDuplicates =
        duplicateSketch.estimate();

    for (int i = 0; i < 1000; ++i) {
        duplicateSketch.add(42);
    }

    CHECK(
        duplicateSketch.estimate() == beforeDuplicates
    );

    // Test 4: Small distinct dataset
    HyperLogLog<int> smallSketch;

    for (int i = 0; i < 10; ++i) {
        smallSketch.add(i);
    }

    const double smallEstimate =
        smallSketch.estimate();

    // HLL is approximate, not an exact counter.
    CHECK(smallEstimate >= 5.0);
    CHECK(smallEstimate <= 15.0);

    // Test 5: String elements
    HyperLogLog<std::string> stringSketch;

    stringSketch.add("alice@upi");
    stringSketch.add("bob@upi");
    stringSketch.add("alice@upi");
    stringSketch.add("rahul@upi");

    const double stringEstimate =
        stringSketch.estimate();

    CHECK(stringEstimate > 1.0);
    CHECK(stringEstimate < 8.0);

    // Test 6: Configurable precision
    HyperLogLog<int> highPrecision(12);

    CHECK(highPrecision.precision() == 12);
    CHECK(highPrecision.registerCount() == 4096);

    CHECK(
        highPrecision.relativeError() <
        sketch.relativeError()
    );

    // Test 7: Large distinct dataset
    HyperLogLog<int> largeSketch(12);

    for (int i = 0; i < 10000; ++i) {
        largeSketch.add(i);
    }

    const double largeEstimate =
        largeSketch.estimate();

    CHECK(largeEstimate >= 9000.0);
    CHECK(largeEstimate <= 11000.0);

    // Test 8: Duplicate insertion in large dataset
    const double beforeRepeatedInsertions =
        largeSketch.estimate();

    for (int i = 0; i < 10000; ++i) {
        largeSketch.add(i);
    }

    CHECK(
        largeSketch.estimate() ==
        beforeRepeatedInsertions
    );

    // Test 9: Large string dataset
    HyperLogLog<std::string> userSketch(12);

    for (int i = 0; i < 5000; ++i) {
        userSketch.add(
            "user" + std::to_string(i) + "@upi"
        );
    }

    const double userEstimate =
        userSketch.estimate();

    CHECK(userEstimate >= 4500.0);
    CHECK(userEstimate <= 5500.0);

    // Test 10: Clear operation
    largeSketch.clear();

    CHECK(largeSketch.empty());
    CHECK(largeSketch.estimate() == 0.0);

    // Test 11: Reuse after clearing
    for (int i = 0; i < 100; ++i) {
        largeSketch.add(i);
    }

    CHECK(!largeSketch.empty());

    const double reusedEstimate =
        largeSketch.estimate();

    CHECK(reusedEstimate >= 50.0);
    CHECK(reusedEstimate <= 150.0);

    // Test 12: Invalid low precision
    bool invalidLowPrecision = false;

    try {
        HyperLogLog<int> invalid(3);
    }
    catch (const std::invalid_argument&) {
        invalidLowPrecision = true;
    }

    CHECK(invalidLowPrecision);

    // Test 13: Invalid high precision
    bool invalidHighPrecision = false;

    try {
        HyperLogLog<int> invalid(17);
    }
    catch (const std::invalid_argument&) {
        invalidHighPrecision = true;
    }

    CHECK(invalidHighPrecision);

    // Test 14: Maximum supported precision
    HyperLogLog<int> maximumPrecision(16);

    CHECK(maximumPrecision.precision() == 16);
    CHECK(maximumPrecision.registerCount() == 65536);
    CHECK(maximumPrecision.empty());

    std::cout
        << "All HyperLogLog tests passed successfully!\n";

    return 0;
}