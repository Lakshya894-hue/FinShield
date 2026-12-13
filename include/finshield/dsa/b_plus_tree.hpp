#pragma once

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace finshield::dsa {

template <
    typename Key,
    typename Value,
    std::size_t MinDegree = 3,
    typename Compare = std::less<Key>
>
class BPlusTree {
    static_assert(MinDegree >= 2,
                  "BPlusTree MinDegree must be at least 2.");

public:
    static constexpr std::size_t maxKeysPerNode =
        2 * MinDegree - 1;

    explicit BPlusTree(Compare comparator = Compare{})
        : compare_(std::move(comparator)) {}

    // Returns true for a new key.
    // Returns false when an existing value is updated.
    bool insert(const Key& key, const Value& value) {
        if (Value* existing = find(key)) {
            *existing = value;
            return false;
        }

        if (root_ == nullptr) {
            root_ = makeNode(true);
        }

        auto split = insertRecursive(root_, key, value);

        if (split.has_value()) {
            Node* newRoot = makeNode(false);

            newRoot->keys.push_back(split->separator);
            newRoot->children.push_back(root_);
            newRoot->children.push_back(split->right);

            root_ = newRoot;
        }

        ++size_;
        return true;
    }

    Value* find(const Key& key) {
        Node* leaf = findLeaf(key);

        if (leaf == nullptr) {
            return nullptr;
        }

        auto it = std::lower_bound(
            leaf->keys.begin(),
            leaf->keys.end(),
            key,
            compare_
        );

        if (it == leaf->keys.end() ||
            !equivalent(*it, key)) {
            return nullptr;
        }

        std::size_t index =
            static_cast<std::size_t>(
                std::distance(leaf->keys.begin(), it)
            );

        return &leaf->values[index];
    }

    const Value* find(const Key& key) const {
        const Node* leaf = findLeaf(key);

        if (leaf == nullptr) {
            return nullptr;
        }

        auto it = std::lower_bound(
            leaf->keys.begin(),
            leaf->keys.end(),
            key,
            compare_
        );

        if (it == leaf->keys.end() ||
            !equivalent(*it, key)) {
            return nullptr;
        }

        std::size_t index =
            static_cast<std::size_t>(
                std::distance(leaf->keys.begin(), it)
            );

        return &leaf->values[index];
    }

    bool contains(const Key& key) const {
        return find(key) != nullptr;
    }

    // Both range boundaries are inclusive.
    std::vector<std::pair<Key, Value>> rangeQuery(
        const Key& lower,
        const Key& upper
    ) const {
        std::vector<std::pair<Key, Value>> result;

        if (root_ == nullptr || compare_(upper, lower)) {
            return result;
        }

        const Node* leaf = findLeaf(lower);

        while (leaf != nullptr) {
            for (std::size_t i = 0;
                 i < leaf->keys.size(); ++i) {

                const Key& currentKey = leaf->keys[i];

                if (compare_(currentKey, lower)) {
                    continue;
                }

                if (compare_(upper, currentKey)) {
                    return result;
                }

                result.emplace_back(
                    currentKey,
                    leaf->values[i]
                );
            }

            leaf = leaf->next;
        }

        return result;
    }

    std::size_t size() const {
        return size_;
    }

    bool empty() const {
        return size_ == 0;
    }

    // An empty tree has height zero.
    std::size_t height() const {
        std::size_t result = 0;
        const Node* current = root_;

        while (current != nullptr) {
            ++result;

            if (current->isLeaf) {
                break;
            }

            current = current->children.front();
        }

        return result;
    }

    // Counts the linked leaf nodes.
    std::size_t leafCount() const {
        if (root_ == nullptr) {
            return 0;
        }

        const Node* current = root_;

        while (!current->isLeaf) {
            current = current->children.front();
        }

        std::size_t count = 0;

        while (current != nullptr) {
            ++count;
            current = current->next;
        }

        return count;
    }

    void clear() {
        nodes_.clear();
        root_ = nullptr;
        size_ = 0;
    }

private:
    struct Node {
        explicit Node(bool leaf)
            : isLeaf(leaf) {}

        bool isLeaf;

        // Leaf nodes store keys and values.
        // Internal nodes store separator keys.
        std::vector<Key> keys;
        std::vector<Value> values;

        // Internal nodes store child pointers.
        std::vector<Node*> children;

        // Leaf nodes are linked in both directions.
        Node* next = nullptr;
        Node* prev = nullptr;
    };

    struct Split {
        Key separator;
        Node* right;
    };

    Compare compare_;

    Node* root_ = nullptr;
    std::size_t size_ = 0;

    // Owns every node, keeping raw node pointers stable.
    std::vector<std::unique_ptr<Node>> nodes_;

    Node* makeNode(bool isLeaf) {
        nodes_.push_back(
            std::make_unique<Node>(isLeaf)
        );

        return nodes_.back().get();
    }

    bool equivalent(
        const Key& first,
        const Key& second
    ) const {
        return !compare_(first, second) &&
               !compare_(second, first);
    }

    std::size_t childIndexFor(
        const Node* node,
        const Key& key
    ) const {
        auto it = std::upper_bound(
            node->keys.begin(),
            node->keys.end(),
            key,
            compare_
        );

        return static_cast<std::size_t>(
            std::distance(node->keys.begin(), it)
        );
    }

    Node* findLeaf(const Key& key) {
        Node* current = root_;

        while (current != nullptr && !current->isLeaf) {
            std::size_t index = childIndexFor(current, key);
            current = current->children[index];
        }

        return current;
    }

    const Node* findLeaf(const Key& key) const {
        const Node* current = root_;

        while (current != nullptr && !current->isLeaf) {
            std::size_t index = childIndexFor(current, key);
            current = current->children[index];
        }

        return current;
    }

    std::optional<Split> insertRecursive(
        Node* node,
        const Key& key,
        const Value& value
    ) {
        if (node->isLeaf) {
            auto it = std::lower_bound(
                node->keys.begin(),
                node->keys.end(),
                key,
                compare_
            );

            std::size_t index =
                static_cast<std::size_t>(
                    std::distance(node->keys.begin(), it)
                );

            node->keys.insert(it, key);

            node->values.insert(
                node->values.begin() +
                    static_cast<std::ptrdiff_t>(index),
                value
            );

            if (node->keys.size() <= maxKeysPerNode) {
                return std::nullopt;
            }

            return splitLeaf(node);
        }

        std::size_t childIndex =
            childIndexFor(node, key);

        auto childSplit = insertRecursive(
            node->children[childIndex],
            key,
            value
        );

        if (!childSplit.has_value()) {
            return std::nullopt;
        }

        node->keys.insert(
            node->keys.begin() +
                static_cast<std::ptrdiff_t>(childIndex),
            childSplit->separator
        );

        node->children.insert(
            node->children.begin() +
                static_cast<std::ptrdiff_t>(childIndex + 1),
            childSplit->right
        );

        if (node->keys.size() <= maxKeysPerNode) {
            return std::nullopt;
        }

        return splitInternal(node);
    }

    Split splitLeaf(Node* node) {
        Node* right = makeNode(true);

        std::size_t middle = MinDegree;

        right->keys.assign(
            node->keys.begin() +
                static_cast<std::ptrdiff_t>(middle),
            node->keys.end()
        );

        right->values.assign(
            node->values.begin() +
                static_cast<std::ptrdiff_t>(middle),
            node->values.end()
        );

        node->keys.resize(middle);
        node->values.resize(middle);

        // Connect the new leaf to the leaf chain.
        right->next = node->next;
        right->prev = node;

        if (node->next != nullptr) {
            node->next->prev = right;
        }

        node->next = right;

        // The first key of the right leaf becomes
        // the separator stored in the parent.
        return Split{right->keys.front(), right};
    }

    Split splitInternal(Node* node) {
        const Key separator = node->keys[MinDegree];

        Node* right = makeNode(false);

        right->keys.assign(
            node->keys.begin() +
                static_cast<std::ptrdiff_t>(MinDegree + 1),
            node->keys.end()
        );

        right->children.assign(
            node->children.begin() +
                static_cast<std::ptrdiff_t>(MinDegree + 1),
            node->children.end()
        );

        node->keys.resize(MinDegree);
        node->children.resize(MinDegree + 1);

        return Split{separator, right};
    }
};

} // namespace finshield::dsa