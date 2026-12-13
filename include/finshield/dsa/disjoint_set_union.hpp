#ifndef FINSHIELD_DSA_DISJOINT_SET_UNION_HPP
#define FINSHIELD_DSA_DISJOINT_SET_UNION_HPP

#include <cstddef>
#include <stdexcept>
#include <vector>

namespace finshield {

class DisjointSetUnion {

private:

    // Parent of each element.
    std::vector<std::size_t> parent;

    // Rank (approximate tree height).
    std::vector<std::size_t> rank;

    // Number of elements in each component root.
    std::vector<std::size_t> componentSizes;

    // Number of currently separate sets.
    std::size_t currentSetCount;

    // Validate an element index.
    void validate(std::size_t element) const {

        if (element >= parent.size()) {
            throw std::out_of_range(
                "DisjointSetUnion: Invalid element index."
            );
        }
    }

public:

    // Constructor: Initially create independent sets.
    explicit DisjointSetUnion(std::size_t count = 0)
        : parent(count),
          rank(count, 0),
          componentSizes(count, 1),
          currentSetCount(count) {

        for (std::size_t i = 0; i < count; ++i) {
            parent[i] = i;
        }
    }

    // Create a new independent set.
    // Returns its unique index.
    std::size_t makeSet() {

        std::size_t newIndex = parent.size();

        parent.push_back(newIndex);

        try {

            rank.push_back(0);

            try {
                componentSizes.push_back(1);
            }
            catch (...) {
                rank.pop_back();
                throw;
            }
        }
        catch (...) {
            parent.pop_back();
            throw;
        }

        ++currentSetCount;

        return newIndex;
    }

    // Find representative using path compression.
    std::size_t find(std::size_t element) {

        validate(element);

        std::size_t root = element;

        // Find the root.
        while (parent[root] != root) {
            root = parent[root];
        }

        // Compress the path.
        while (parent[element] != element) {

            std::size_t next = parent[element];

            parent[element] = root;

            element = next;
        }

        return root;
    }

    // Merge two sets using union by rank.
    // Returns true if two separate sets were merged.
    bool unite(std::size_t first, std::size_t second) {

        std::size_t rootFirst = find(first);
        std::size_t rootSecond = find(second);

        // Already belong to the same set.
        if (rootFirst == rootSecond) {
            return false;
        }

        // Keep the taller tree as the parent.
        if (rank[rootFirst] < rank[rootSecond]) {
            std::swap(rootFirst, rootSecond);
        }

        // Attach the smaller-rank tree.
        parent[rootSecond] = rootFirst;

        // Update component size.
        componentSizes[rootFirst] +=
            componentSizes[rootSecond];

        componentSizes[rootSecond] = 0;

        // Increase rank when both trees had equal rank.
        if (rank[rootFirst] == rank[rootSecond]) {
            ++rank[rootFirst];
        }

        --currentSetCount;

        return true;
    }

    // Check whether two elements are connected.
    bool connected(std::size_t first, std::size_t second) {

        return find(first) == find(second);
    }

    // Return the size of an element's component.
    std::size_t componentSize(std::size_t element) {

        std::size_t representative = find(element);

        return componentSizes[representative];
    }

    // Return total number of elements.
    std::size_t size() const noexcept {
        return parent.size();
    }

    // Return number of separate sets.
    std::size_t setCount() const noexcept {
        return currentSetCount;
    }

    // Check whether DSU contains no elements.
    bool empty() const noexcept {
        return parent.empty();
    }

    // Remove all elements and sets.
    void clear() noexcept {

        parent.clear();
        rank.clear();
        componentSizes.clear();

        currentSetCount = 0;
    }
};

} // namespace finshield

#endif
