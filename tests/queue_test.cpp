#include <iostream>
#include <string>

#include "finshield/dsa/queue.hpp"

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

    // Test 1: Empty queue
    Queue<int> queue;

    CHECK(queue.empty());
    CHECK(queue.size() == 0);
    CHECK(queue.front() == nullptr);
    CHECK(queue.back() == nullptr);

    // Test 2: Dequeue from empty queue
    CHECK(!queue.dequeue().has_value());

    // Test 3: Enqueue elements
    queue.enqueue(10);
    queue.enqueue(20);
    queue.enqueue(30);

    CHECK(queue.size() == 3);
    CHECK(*queue.front() == 10);
    CHECK(*queue.back() == 30);

    // Test 4: FIFO order
    auto first = queue.dequeue();

    CHECK(first.has_value());
    CHECK(*first == 10);
    CHECK(*queue.front() == 20);

    auto second = queue.dequeue();

    CHECK(second.has_value());
    CHECK(*second == 20);

    auto third = queue.dequeue();

    CHECK(third.has_value());
    CHECK(*third == 30);

    CHECK(queue.empty());

    // Test 5: Enqueue after emptying
    queue.enqueue(100);

    CHECK(*queue.front() == 100);
    CHECK(*queue.back() == 100);

    // Test 6: Modify front element
    *queue.front() = 200;

    CHECK(*queue.front() == 200);

    // Test 7: String queue
    Queue<std::string> names;

    names.enqueue("First");
    names.enqueue("Second");

    CHECK(*names.front() == "First");
    CHECK(*names.back() == "Second");

    auto name = names.dequeue();

    CHECK(name.has_value());
    CHECK(*name == "First");

    // Test 8: Clear
    queue.enqueue(300);
    queue.clear();

    CHECK(queue.empty());
    CHECK(queue.size() == 0);

    // Test 9: Large queue
    Queue<int> largeQueue;

    for (int i = 0; i < 100; ++i) {
        largeQueue.enqueue(i);
    }

    CHECK(largeQueue.size() == 100);

    for (int i = 0; i < 100; ++i) {

        CHECK(largeQueue.front() != nullptr);
        CHECK(*largeQueue.front() == i);

        auto value = largeQueue.dequeue();

        CHECK(value.has_value());
        CHECK(*value == i);
    }

    CHECK(largeQueue.empty());

    std::cout << "All Queue tests passed successfully!\n";

    return 0;
}