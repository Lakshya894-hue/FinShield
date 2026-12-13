#ifndef FINSHIELD_DSA_FENWICK_TREE_HPP
#define FINSHIELD_DSA_FENWICK_TREE_HPP

#include <cstddef>
#include <stdexcept>
#include <type_traits>
#include <vector>

namespace finshield {

template <typename T>
class FenwickTree {

    static_assert(
        std::is_arithmetic_v<T> && std::is_signed_v<T>,
        "FenwickTree requires a signed numeric type."
    );

private:

    // Internal one-based Binary Indexed Tree.
    std::vector<T> tree;

    // Number of original array elements.
    std::size_t elementCount = 0;

    // Extract the lowest set bit.
    static std::size_t lowbit(std::size_t index) noexcept {
        return index & (~index + 1);
    }

    // Validate an index.
    void validateIndex(std::size_t index) const {

        if (index >= elementCount) {
            throw std::out_of_range(
                "FenwickTree: Index is out of bounds."
            );
        }
    }

    // Validate a query range.
    void validateRange(
        std::size_t left,
        std::size_t right
    ) const {

        if (left > right) {
            throw std::invalid_argument(
                "FenwickTree: Left index cannot exceed right index."
            );
        }

        if (right >= elementCount) {
            throw std::out_of_range(
                "FenwickTree: Range is out of bounds."
            );
        }
    }

public:

    // Default constructor.
    FenwickTree() = default;

    // Construct directly from an array.
    explicit FenwickTree(const std::vector<T>& values) {
        build(values);
    }

    // Build the Fenwick Tree in O(n).
    void build(const std::vector<T>& values) {

        elementCount = values.size();

        // One-based indexing: index 0 is unused.
        std::vector<T> newTree(elementCount + 1, T{});

        for (std::size_t i = 1; i <= elementCount; ++i) {

            newTree[i] += values[i - 1];

            std::size_t parent = i + lowbit(i);

            if (parent <= elementCount) {
                newTree[parent] += newTree[i];
            }
        }

        tree.swap(newTree);
    }

    // Add delta to an element.
    void add(std::size_t index, T delta) {

        validateIndex(index);

        // Convert zero-based index to one-based.
        ++index;

        while (index <= elementCount) {

            tree[index] += delta;

            index += lowbit(index);
        }
    }

    // Replace the value at an index.
    void update(std::size_t index, T newValue) {

        validateIndex(index);

        T currentValue = get(index);

        T difference = newValue - currentValue;

        add(index, difference);
    }

    // Return the original array value at an index.
    T get(std::size_t index) const {

        validateIndex(index);

        return rangeSum(index, index);
    }

    // Return prefix sum from index 0 through index.
    T prefixSum(std::size_t index) const {

        validateIndex(index);

        T result{};

        // Convert zero-based index to one-based.
        ++index;

        while (index > 0) {

            result += tree[index];

            index -= lowbit(index);
        }

        return result;
    }

    // Return sum of an inclusive range [left, right].
    T rangeSum(
        std::size_t left,
        std::size_t right
    ) const {

        validateRange(left, right);

        T rightPrefix = prefixSum(right);

        T leftPrefix = (left == 0)
            ? T{}
            : prefixSum(left - 1);

        return rightPrefix - leftPrefix;
    }

    // Return number of elements.
    std::size_t size() const noexcept {
        return elementCount;
    }

    // Check whether the tree is empty.
    bool empty() const noexcept {
        return elementCount == 0;
    }

    // Remove all elements.
    void clear() noexcept {

        tree.clear();

        elementCount = 0;
    }
};

} // namespace finshield

#endif
