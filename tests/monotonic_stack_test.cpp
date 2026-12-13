#include <iostream>
#include <vector>
#include <optional>
#include <functional>
#include <cmath>

#include "finshield/dsa/monotonic_stack.hpp"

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

    // Test 1: Empty monotonic stack
    MonotonicStack<int> emptyStack;

    CHECK(emptyStack.empty());
    CHECK(emptyStack.size() == 0);
    CHECK(emptyStack.top() == nullptr);

    CHECK(!emptyStack.pop().has_value());

    // Test 2: Increasing monotonic stack
    MonotonicStack<int> increasing;

    increasing.push(5);
    increasing.push(3);
    increasing.push(4);
    increasing.push(8);

    CHECK(increasing.size() == 3);
    CHECK(*increasing.top() == 8);

    auto popped = increasing.pop();

    CHECK(popped.has_value());
    CHECK(*popped == 8);
    CHECK(*increasing.top() == 4);
    CHECK(increasing.size() == 2);


    // Test 3: Decreasing monotonic stack
    MonotonicStack<int, std::greater<int>> decreasing;

    decreasing.push(5);
    decreasing.push(3);
    decreasing.push(4);
    decreasing.push(2);

    CHECK(decreasing.size() == 3);
    CHECK(*decreasing.top() == 2);

    // Test 4: Clear and reuse
    increasing.clear();

    CHECK(increasing.empty());

    increasing.push(10);

    CHECK(*increasing.top() == 10);

    // Test 5: Next Greater Element
    std::vector<int> input = {4, 5, 2, 25};

    std::vector<std::optional<int>> expectedNGE = {
        5, 25, 25, std::nullopt
    };

    CHECK(monotonic::nextGreaterElements(input) == expectedNGE);

    // Test 6: Next Smaller Element
    std::vector<int> smallerInput = {4, 8, 5, 2, 25};

    std::vector<std::optional<int>> expectedNSE = {
        2, 5, 2, std::nullopt, std::nullopt
    };

    CHECK(
        monotonic::nextSmallerElements(smallerInput) == expectedNSE
    );

    // Test 7: Previous Greater Element
    std::vector<int> previousInput = {4, 5, 2, 10, 8};

    std::vector<std::optional<int>> expectedPGE = {
        std::nullopt,
        std::nullopt,
        5,
        std::nullopt,
        10
    };

    CHECK(
        monotonic::previousGreaterElements(previousInput)
        == expectedPGE
    );

    // Test 8: Previous Smaller Element
    std::vector<std::optional<int>> expectedPSE = {
        std::nullopt,
        4,
        std::nullopt,
        2,
        2
    };

    CHECK(
        monotonic::previousSmallerElements(previousInput)
        == expectedPSE
    );

    // Test 9: Stock Span
    std::vector<int> prices = {
        100, 80, 60, 70, 60, 75, 85
    };

    std::vector<std::size_t> expectedSpan = {
        1, 1, 1, 2, 1, 4, 6
    };

    CHECK(monotonic::stockSpan(prices) == expectedSpan);

    // Test 10: Daily Temperatures
    std::vector<int> temperatures = {
        73, 74, 75, 71, 69, 72, 76, 73
    };

    std::vector<std::size_t> expectedDays = {
        1, 1, 4, 2, 1, 1, 0, 0
    };

    CHECK(
        monotonic::dailyTemperatures(temperatures)
        == expectedDays
    );

    // Test 11: Increasing sequence
    std::vector<int> increasingInput = {
        1, 2, 3, 4, 5
    };

    CHECK(
        monotonic::nextGreaterElements(increasingInput)
        == std::vector<std::optional<int>>({
            2, 3, 4, 5, std::nullopt
        })
    );

    // Test 12: Decreasing sequence
    std::vector<int> decreasingInput = {
        5, 4, 3, 2, 1
    };

    CHECK(
        monotonic::nextGreaterElements(decreasingInput)
        == std::vector<std::optional<int>>(5, std::nullopt)
    );

    // Test 13: Duplicate elements
    std::vector<int> duplicateInput = {
        3, 3, 3, 5
    };

    CHECK(
        monotonic::nextGreaterElements(duplicateInput)
        == std::vector<std::optional<int>>({
            5, 5, 5, std::nullopt
        })
    );

    // Test 14: Negative values
    std::vector<int> negativeInput = {
        -5, -2, -8, -1
    };

    CHECK(
        monotonic::nextGreaterElements(negativeInput)
        == std::vector<std::optional<int>>({
            -2, -1, -1, std::nullopt
        })
    );

    // Test 15: Empty input
    std::vector<int> emptyInput;

    CHECK(monotonic::nextGreaterElements(emptyInput).empty());
    CHECK(monotonic::nextSmallerElements(emptyInput).empty());
    CHECK(monotonic::stockSpan(emptyInput).empty());
    CHECK(monotonic::dailyTemperatures(emptyInput).empty());

    // Test 16: Single element
    std::vector<int> single = {42};

    CHECK(
        monotonic::nextGreaterElements(single)
        == std::vector<std::optional<int>>({std::nullopt})
    );

    CHECK(
        monotonic::stockSpan(single)
        == std::vector<std::size_t>({1})
    );

    CHECK(
        monotonic::dailyTemperatures(single)
        == std::vector<std::size_t>({0})
    );

    // Test 17: Floating-point values
    std::vector<double> decimalValues = {
        1.5, 2.5, 1.0, 4.5
    };

    CHECK(
        monotonic::nextGreaterElements(decimalValues)
        == std::vector<std::optional<double>>({
            2.5, 4.5, 4.5, std::nullopt
        })
    );

    // Test 18: Large dataset
    std::vector<int> largeValues;

    for (int i = 0; i < 10000; ++i) {
        largeValues.push_back(i);
    }

    auto largeResult =
        monotonic::nextGreaterElements(largeValues);

    CHECK(largeResult.size() == 10000);

    for (int i = 0; i < 9999; ++i) {
        CHECK(largeResult[i].has_value());
        CHECK(*largeResult[i] == i + 1);
    }

    CHECK(!largeResult[9999].has_value());

    // Test 19: Large stock span
    auto largeSpan = monotonic::stockSpan(largeValues);

    CHECK(largeSpan.size() == 10000);
    CHECK(largeSpan.front() == 1);
    CHECK(largeSpan.back() == 10000);

    // Test 20: Large daily temperatures
    auto largeDays =
        monotonic::dailyTemperatures(largeValues);

    CHECK(largeDays.size() == 10000);

    for (int i = 0; i < 9999; ++i) {
        CHECK(largeDays[i] == 1);
    }

    CHECK(largeDays.back() == 0);

    std::cout << "All MonotonicStack tests passed successfully!\n";

    return 0;
}
