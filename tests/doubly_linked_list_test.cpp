#include <iostream>
#include <optional>

#include "finshield/dsa/doubly_linked_list.hpp"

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

    DoublyLinkedList<int> list;

    // Test 1: Empty list
    CHECK(list.empty());
    CHECK(list.size() == 0);
    CHECK(list.frontNode() == nullptr);
    CHECK(list.backNode() == nullptr);

    // Test 2: Insert at front and back
    list.pushFront(10);
    list.pushFront(5);
    list.pushBack(20);
    auto* node30 = list.pushBack(30);

    CHECK(list.size() == 4);
    CHECK(list.frontNode()->data == 5);
    CHECK(list.backNode()->data == 30);

    // Test 3: Forward traversal
    int expectedForward[] = {5, 10, 20, 30};

    auto* current = list.frontNode();

    for (int value : expectedForward) {

        CHECK(current != nullptr);
        CHECK(current->data == value);

        current = current->next;
    }

    CHECK(current == nullptr);

    // Test 4: Backward traversal
    int expectedBackward[] = {30, 20, 10, 5};

    current = list.backNode();

    for (int value : expectedBackward) {

        CHECK(current != nullptr);
        CHECK(current->data == value);

        current = current->prev;
    }

    CHECK(current == nullptr);

    // Test 5: Move an existing node to front
    CHECK(list.moveToFront(node30));

    CHECK(list.frontNode()->data == 30);
    CHECK(list.frontNode()->next->data == 5);
    CHECK(list.backNode()->data == 20);

    // Test 6: Remove a middle node
    auto* middleNode = list.frontNode()->next->next;

    CHECK(middleNode->data == 10);
    CHECK(list.remove(middleNode));
    CHECK(list.size() == 3);

    // Test 7: Remove the first and last nodes
    CHECK(list.remove(list.frontNode()));
    CHECK(list.frontNode()->data == 5);

    CHECK(list.remove(list.backNode()));
    CHECK(list.backNode()->data == 5);

    CHECK(list.size() == 1);

    // Test 8: Remove by value
    CHECK(list.removeValue(5));
    CHECK(!list.removeValue(5));
    CHECK(list.empty());

    // Test 9: Pop from an empty list
    CHECK(!list.popFront().has_value());
    CHECK(!list.popBack().has_value());

    // Test 10: Pop from front and back
    list.pushBack(100);
    list.pushBack(200);

    auto first = list.popFront();
    CHECK(first.has_value());
    CHECK(*first == 100);

    auto last = list.popBack();
    CHECK(last.has_value());
    CHECK(*last == 200);

    CHECK(list.empty());

    // Test 11: Reject a node from another list
    DoublyLinkedList<int> anotherList;

    anotherList.pushBack(999);

    auto* foreignNode = anotherList.frontNode();

    list.pushBack(50);

    CHECK(!list.remove(foreignNode));
    CHECK(!list.moveToFront(foreignNode));
    CHECK(anotherList.frontNode()->data == 999);

    // Test 12: Clear the list
    list.pushBack(60);
    list.clear();

    CHECK(list.empty());
    CHECK(list.size() == 0);
    CHECK(list.frontNode() == nullptr);
    CHECK(list.backNode() == nullptr);

    // Test 13: Multiple insertions and sequential deletion
    DoublyLinkedList<int> largeList;

    for (int i = 0; i < 100; ++i) {
    largeList.pushBack(i);
    }

    CHECK(largeList.size() == 100);

    for (int i = 0; i < 100; ++i) {

        CHECK(largeList.frontNode() != nullptr);

        // Verify that elements are removed in correct order.
        CHECK(largeList.frontNode()->data == i);

        CHECK(largeList.remove(largeList.frontNode()));
    }

    CHECK(largeList.empty());
    CHECK(largeList.size() == 0);

    return 0;
}
