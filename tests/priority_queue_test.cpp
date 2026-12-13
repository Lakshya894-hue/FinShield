#include <iostream>
#include <functional>
#include <string>

#include "finshield/dsa/priority_queue.hpp"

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

// Fraud alert structure.
struct FraudAlert {
    int severity;
    std::string description;
};

// Higher severity means higher priority.
struct HigherSeverityFirst {

    bool operator()(const FraudAlert& a,
                    const FraudAlert& b) const {

        return a.severity < b.severity;
    }
};

int main() {

    // Test 1: Empty priority queue
    PriorityQueue<int> pq;

    CHECK(pq.empty());
    CHECK(pq.size() == 0);
    CHECK(pq.top() == nullptr);

    CHECK(!pq.pop().has_value());

    // Test 2: Insert elements
    pq.push(10);
    pq.push(50);
    pq.push(30);
    pq.push(20);
    pq.push(40);

    CHECK(pq.size() == 5);
    CHECK(*pq.top() == 50);

    // Test 3: Maximum priority order
    int expected[] = {50, 40, 30, 20, 10};

    for (int value : expected) {

        CHECK(pq.top() != nullptr);
        CHECK(*pq.top() == value);

        auto result = pq.pop();

        CHECK(result.has_value());
        CHECK(*result == value);
    }

    CHECK(pq.empty());

    // Test 4: Duplicate elements
    pq.push(25);
    pq.push(25);
    pq.push(50);

    CHECK(pq.size() == 3);
    CHECK(*pq.top() == 50);

    auto first = pq.pop();
    auto second = pq.pop();
    auto third = pq.pop();

    CHECK(first.has_value());
    CHECK(second.has_value());
    CHECK(third.has_value());

    CHECK(*first == 50);
    CHECK(*second == 25);
    CHECK(*third == 25);

    // Test 5: Min Heap using std::greater
    PriorityQueue<int, std::greater<int>> minPQ;

    minPQ.push(50);
    minPQ.push(10);
    minPQ.push(40);
    minPQ.push(20);
    minPQ.push(30);

    CHECK(*minPQ.top() == 10);

    int ascending[] = {10, 20, 30, 40, 50};

    for (int value : ascending) {

        auto result = minPQ.pop();

        CHECK(result.has_value());
        CHECK(*result == value);
    }

    CHECK(minPQ.empty());

    // Test 6: String priority queue
    PriorityQueue<std::string> names;

    names.push("Apple");
    names.push("Orange");
    names.push("Banana");

    CHECK(*names.top() == "Orange");

    // Test 7: Custom Fraud Alert priority
    PriorityQueue<FraudAlert, HigherSeverityFirst> alerts;

    alerts.push({2, "Suspicious transaction"});
    alerts.push({5, "Large payment fraud"});
    alerts.push({3, "Payment burst"});
    alerts.push({4, "Mule account detected"});

    CHECK(alerts.size() == 4);
    CHECK(alerts.top()->severity == 5);
    CHECK(alerts.top()->description == "Large payment fraud");

    auto criticalAlert = alerts.pop();

    CHECK(criticalAlert.has_value());
    CHECK(criticalAlert->severity == 5);

    CHECK(alerts.top()->severity == 4);

    // Test 8: Move insertion
    std::string message = "FinShield Alert";

    names.push(std::move(message));

    CHECK(names.top() != nullptr);
    CHECK(*names.top() == "Orange" ||
          *names.top() == "FinShield Alert");

    // Test 9: Clear
    alerts.clear();

    CHECK(alerts.empty());
    CHECK(alerts.size() == 0);
    CHECK(alerts.top() == nullptr);

    // Test 10: Large dataset
    PriorityQueue<int> largePQ;

    for (int i = 0; i < 1000; ++i) {
        largePQ.push(i);
    }

    CHECK(largePQ.size() == 1000);
    CHECK(*largePQ.top() == 999);

    for (int i = 999; i >= 0; --i) {

        CHECK(largePQ.top() != nullptr);
        CHECK(*largePQ.top() == i);

        auto result = largePQ.pop();

        CHECK(result.has_value());
        CHECK(*result == i);
    }

    CHECK(largePQ.empty());

    std::cout << "All PriorityQueue tests passed successfully!\n";

    return 0;
}
