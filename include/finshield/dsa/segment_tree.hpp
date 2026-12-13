#ifndef FINSHIELD_DSA_SEGMENT_TREE_HPP
#define FINSHIELD_DSA_SEGMENT_TREE_HPP

#include <algorithm>
#include <cstddef>
#include <stdexcept>
#include <type_traits>
#include <vector>

namespace finshield {

template <typename T>
class SegmentTree {

    static_assert(
        std::is_arithmetic_v<T> &&
        !std::is_same_v<T, bool>,
        "SegmentTree requires a numeric type other than bool."
    );

public:

    // Result of a range query.
    struct RangeResult {
        T sum;
        T minimum;
        T maximum;
    };

private:

    using Node = RangeResult;

    std::vector<Node> tree;

    std::size_t elementCount = 0;

    // Combine results from two child segments.
    static Node combine(const Node& left, const Node& right) {

        return {
            left.sum + right.sum,
            std::min(left.minimum, right.minimum),
            std::max(left.maximum, right.maximum)
        };
    }

    // Build the tree recursively.
    void buildTree(
        const std::vector<T>& values,
        std::size_t node,
        std::size_t start,
        std::size_t end
    ) {

        if (start == end) {

            tree[node] = {
                values[start],
                values[start],
                values[start]
            };

            return;
        }

        std::size_t mid = start + (end - start) / 2;

        buildTree(values, node * 2, start, mid);

        buildTree(values, node * 2 + 1, mid + 1, end);

        tree[node] = combine(
            tree[node * 2],
            tree[node * 2 + 1]
        );
    }

    // Point update.
    void updateTree(
        std::size_t node,
        std::size_t start,
        std::size_t end,
        std::size_t position,
        T value
    ) {

        if (start == end) {

            tree[node] = {
                value,
                value,
                value
            };

            return;
        }

        std::size_t mid = start + (end - start) / 2;

        if (position <= mid) {

            updateTree(
                node * 2,
                start,
                mid,
                position,
                value
            );
        }
        else {

            updateTree(
                node * 2 + 1,
                mid + 1,
                end,
                position,
                value
            );
        }

        tree[node] = combine(
            tree[node * 2],
            tree[node * 2 + 1]
        );
    }

    // Range query.
    Node queryTree(
        std::size_t node,
        std::size_t start,
        std::size_t end,
        std::size_t queryLeft,
        std::size_t queryRight
    ) const {

        // Complete segment lies inside the requested range.
        if (queryLeft <= start && end <= queryRight) {
            return tree[node];
        }

        std::size_t mid = start + (end - start) / 2;

        // Range lies completely in the left child.
        if (queryRight <= mid) {

            return queryTree(
                node * 2,
                start,
                mid,
                queryLeft,
                queryRight
            );
        }

        // Range lies completely in the right child.
        if (queryLeft > mid) {

            return queryTree(
                node * 2 + 1,
                mid + 1,
                end,
                queryLeft,
                queryRight
            );
        }

        // Range overlaps both children.
        Node leftResult = queryTree(
            node * 2,
            start,
            mid,
            queryLeft,
            queryRight
        );

        Node rightResult = queryTree(
            node * 2 + 1,
            mid + 1,
            end,
            queryLeft,
            queryRight
        );

        return combine(leftResult, rightResult);
    }

    // Validate a range.
    void validateRange(
        std::size_t left,
        std::size_t right
    ) const {

        if (left > right) {
            throw std::invalid_argument(
                "SegmentTree: Left index cannot exceed right index."
            );
        }

        if (right >= elementCount) {
            throw std::out_of_range(
                "SegmentTree: Query range is out of bounds."
            );
        }
    }

    // Validate an index.
    void validateIndex(std::size_t index) const {

        if (index >= elementCount) {
            throw std::out_of_range(
                "SegmentTree: Update index is out of bounds."
            );
        }
    }

public:

    // Default constructor.
    SegmentTree() = default;

    // Construct directly from an array.
    explicit SegmentTree(const std::vector<T>& values) {
        build(values);
    }

    // Build or rebuild the tree.
    void build(const std::vector<T>& values) {

        elementCount = values.size();

        tree.clear();

        if (elementCount == 0) {
            return;
        }

        tree.resize(elementCount * 4);

        buildTree(
            values,
            1,
            0,
            elementCount - 1
        );
    }

    // Update an element at a particular index.
    void update(std::size_t index, T value) {

        validateIndex(index);

        updateTree(
            1,
            0,
            elementCount - 1,
            index,
            value
        );
    }

    // Return sum, minimum and maximum for a range.
    RangeResult query(
        std::size_t left,
        std::size_t right
    ) const {

        validateRange(left, right);

        return queryTree(
            1,
            0,
            elementCount - 1,
            left,
            right
        );
    }

    // Return range sum.
    T rangeSum(
        std::size_t left,
        std::size_t right
    ) const {
        return query(left, right).sum;
    }

    // Return range minimum.
    T rangeMin(
        std::size_t left,
        std::size_t right
    ) const {
        return query(left, right).minimum;
    }

    // Return range maximum.
    T rangeMax(
        std::size_t left,
        std::size_t right
    ) const {
        return query(left, right).maximum;
    }

    // Return number of elements.
    std::size_t size() const noexcept {
        return elementCount;
    }

    // Check whether tree is empty.
    bool empty() const noexcept {
        return elementCount == 0;
    }

    // Clear the tree.
    void clear() noexcept {
        tree.clear();
        elementCount = 0;
    }
};

} // namespace finshield

#endif
