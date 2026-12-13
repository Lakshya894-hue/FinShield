#include <iostream>
#include <vector>
#include <string>
#include <cmath>
#include <stdexcept>

#include "finshield/dsa/sliding_window.hpp"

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

    // Test 1: Initial state
    SlidingWindow<int> window(3);

    CHECK(window.empty());
    CHECK(window.size() == 0);
    CHECK(window.capacity() == 3);
    CHECK(!window.full());
    CHECK(window.sum() == 0);

    CHECK(!window.average().has_value());
    CHECK(!window.minimum().has_value());
    CHECK(!window.maximum().has_value());

    // Test 2: Insert elements
    window.push(10);
    window.push(20);
    window.push(30);

    CHECK(window.size() == 3);
    CHECK(window.full());
    CHECK(window.sum() == 60);

    CHECK(*window.minimum() == 10);
    CHECK(*window.maximum() == 30);

    CHECK(std::abs(*window.average() - 20.0L) < 1e-9L);

    // Test 3: Eviction
    auto evicted = window.push(5);

    CHECK(evicted.has_value());
    CHECK(*evicted == 10);

    CHECK(window.values() == std::vector<int>({20, 30, 5}));

    CHECK(window.size() == 3);
    CHECK(window.sum() == 55);

    CHECK(*window.minimum() == 5);
    CHECK(*window.maximum() == 30);

    CHECK(std::abs(*window.average() - (55.0L / 3.0L)) < 1e-9L);

    // Test 4: Repeated eviction
    CHECK(*window.push(40) == 20);
    CHECK(window.values() == std::vector<int>({30, 5, 40}));

    CHECK(window.sum() == 75);
    CHECK(*window.minimum() == 5);
    CHECK(*window.maximum() == 40);

    // Test 5: Increasing sequence
    SlidingWindow<int> increasing(4);

    increasing.push(1);
    increasing.push(2);
    increasing.push(3);
    increasing.push(4);

    CHECK(*increasing.minimum() == 1);
    CHECK(*increasing.maximum() == 4);

    increasing.push(5);

    CHECK(increasing.values() == std::vector<int>({2, 3, 4, 5}));
    CHECK(*increasing.minimum() == 2);
    CHECK(*increasing.maximum() == 5);

    // Test 6: Decreasing sequence
    SlidingWindow<int> decreasing(4);

    decreasing.push(8);
    decreasing.push(7);
    decreasing.push(6);
    decreasing.push(5);

    CHECK(*decreasing.minimum() == 5);
    CHECK(*decreasing.maximum() == 8);

    decreasing.push(4);

    CHECK(decreasing.values() == std::vector<int>({7, 6, 5, 4}));
    CHECK(*decreasing.minimum() == 4);
    CHECK(*decreasing.maximum() == 7);

    // Test 7: Duplicate values
    SlidingWindow<int> duplicateWindow(3);

    duplicateWindow.push(5);
    duplicateWindow.push(5);
    duplicateWindow.push(5);

    CHECK(*duplicateWindow.minimum() == 5);
    CHECK(*duplicateWindow.maximum() == 5);

    duplicateWindow.push(10);

    CHECK(duplicateWindow.values() == std::vector<int>({5, 5, 10}));
    CHECK(*duplicateWindow.minimum() == 5);
    CHECK(*duplicateWindow.maximum() == 10);

    // Test 8: Negative values
    SlidingWindow<int> negativeWindow(3);

    negativeWindow.push(-10);
    negativeWindow.push(-5);
    negativeWindow.push(-20);

    CHECK(negativeWindow.sum() == -35);
    CHECK(*negativeWindow.minimum() == -20);
    CHECK(*negativeWindow.maximum() == -5);

    negativeWindow.push(-2);

    CHECK(negativeWindow.values() == std::vector<int>({-5, -20, -2}));
    CHECK(*negativeWindow.minimum() == -20);
    CHECK(*negativeWindow.maximum() == -2);

    // Test 9: Zero values
    SlidingWindow<int> zeroWindow(2);

    zeroWindow.push(0);
    zeroWindow.push(0);

    CHECK(zeroWindow.sum() == 0);
    CHECK(*zeroWindow.minimum() == 0);
    CHECK(*zeroWindow.maximum() == 0);

    // Test 10: Single-element window
    SlidingWindow<int> singleWindow(1);

    singleWindow.push(100);

    CHECK(singleWindow.size() == 1);
    CHECK(*singleWindow.minimum() == 100);
    CHECK(*singleWindow.maximum() == 100);

    CHECK(*singleWindow.push(200) == 100);

    CHECK(singleWindow.values() == std::vector<int>({200}));
    CHECK(singleWindow.sum() == 200);

    // Test 11: Floating-point values
    SlidingWindow<double> priceWindow(3);

    priceWindow.push(10.5);
    priceWindow.push(20.5);
    priceWindow.push(5.0);

    CHECK(std::abs(priceWindow.sum() - 36.0) < 1e-9);
    CHECK(std::abs(*priceWindow.average() - 12.0L) < 1e-9L);

    CHECK(*priceWindow.minimum() == 5.0);
    CHECK(*priceWindow.maximum() == 20.5);

    // Test 12: Large dataset
    SlidingWindow<long long> largeWindow(100);

    for (int i = 1; i <= 1000; ++i) {
        largeWindow.push(i);
    }

    CHECK(largeWindow.size() == 100);
    CHECK(largeWindow.full());

    CHECK(largeWindow.values().front() == 901);
    CHECK(largeWindow.values().back() == 1000);

    // Sum of integers from 901 through 1000.
    CHECK(largeWindow.sum() == 95050);

    CHECK(*largeWindow.minimum() == 901);
    CHECK(*largeWindow.maximum() == 1000);

    CHECK(std::abs(*largeWindow.average() - 950.5L) < 1e-9L);

    // Test 13: Clear
    largeWindow.clear();

    CHECK(largeWindow.empty());
    CHECK(largeWindow.size() == 0);
    CHECK(largeWindow.sum() == 0);

    CHECK(!largeWindow.minimum().has_value());
    CHECK(!largeWindow.maximum().has_value());

    // Test 14: Reuse after clear
    largeWindow.push(50);
    largeWindow.push(60);

    CHECK(largeWindow.values() == std::vector<long long>({50, 60}));
    CHECK(largeWindow.sum() == 110);

    // Test 15: Invalid capacity
    bool invalidCapacityCaught = false;

    try {
        SlidingWindow<int> invalidWindow(0);
    }
    catch (const std::invalid_argument&) {
        invalidCapacityCaught = true;
    }

    CHECK(invalidCapacityCaught);

    std::cout << "All SlidingWindow tests passed successfully!\n";

    return 0;
}