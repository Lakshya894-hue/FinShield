
#include <iostream>
#include <string>

#include "finshield/dsa/stack.hpp"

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

    // Test 1: Empty stack
    Stack<int> stack;

    CHECK(stack.empty());
    CHECK(stack.size() == 0);
    CHECK(stack.top() == nullptr);

    // Test 2: Pop from empty stack
    CHECK(!stack.pop().has_value());

    // Test 3: Push elements
    stack.push(10);
    stack.push(20);
    stack.push(30);

    CHECK(stack.size() == 3);
    CHECK(*stack.top() == 30);

    // Test 4: LIFO order
    auto first = stack.pop();

    CHECK(first.has_value());
    CHECK(*first == 30);
    CHECK(*stack.top() == 20);

    auto second = stack.pop();

    CHECK(second.has_value());
    CHECK(*second == 20);

    auto third = stack.pop();

    CHECK(third.has_value());
    CHECK(*third == 10);

    CHECK(stack.empty());

    // Test 5: Push after emptying
    stack.push(100);

    CHECK(*stack.top() == 100);

    // Test 6: Modify the top element
    *stack.top() = 200;

    CHECK(*stack.top() == 200);

    // Test 7: String stack
    Stack<std::string> names;

    names.push("First");
    names.push("Second");

    CHECK(*names.top() == "Second");

    auto name = names.pop();

    CHECK(name.has_value());
    CHECK(*name == "Second");

    // Test 8: Clear
    stack.push(300);
    stack.clear();

    CHECK(stack.empty());
    CHECK(stack.size() == 0);

    // Test 9: Large stack
    Stack<int> largeStack;

    for (int i = 0; i < 100; ++i) {
        largeStack.push(i);
    }

    CHECK(largeStack.size() == 100);

    for (int i = 99; i >= 0; --i) {

        CHECK(largeStack.top() != nullptr);
        CHECK(*largeStack.top() == i);

        auto value = largeStack.pop();

        CHECK(value.has_value());
        CHECK(*value == i);
    }

    CHECK(largeStack.empty());

    std::cout << "All Stack tests passed successfully!\n";

    return 0;
}
