#pragma once

#include "finshield/dsa/stack.hpp"

#include <algorithm>
#include <cstddef>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace finshield::dsa {

class BKTree {
public:
    struct Match {
        std::string value;
        std::size_t distance;
    };

    BKTree() = default;

    // Inserts a string.
    // Returns false if the exact string already exists.
    bool insert(std::string value) {
        if (root_ == nullptr) {
            root_ = std::make_unique<Node>(std::move(value));
            ++size_;
            return true;
        }

        Node* current = root_.get();

        while (true) {
            std::size_t distance =
                editDistance(value, current->value);

            // Avoid duplicate strings.
            if (distance == 0) {
                return false;
            }

            auto it = std::find_if(
                current->children.begin(),
                current->children.end(),
                [distance](const auto& child) {
                    return child.first == distance;
                }
            );

            if (it != current->children.end()) {
                current = it->second.get();
            }
            else {
                current->children.emplace_back(
                    distance,
                    std::make_unique<Node>(std::move(value))
                );

                ++size_;
                return true;
            }
        }
    }

    // Finds all strings within the given edit distance.
    std::vector<Match> search(
        std::string_view query,
        std::size_t maxDistance
    ) const {
        std::vector<Match> results;

        if (root_ == nullptr) {
            return results;
        }

        Stack<const Node*> pending;
        pending.push(root_.get());

        while (!pending.empty()) {
            const Node* current = *pending.top();
            pending.pop();

            std::size_t distance =
                editDistance(query, current->value);

            if (distance <= maxDistance) {
                results.push_back({
                    current->value,
                    distance
                });
            }

            // BK-Tree pruning:
            // Only explore child edges within this interval.
            const std::size_t minimumEdge =
                distance > maxDistance
                    ? distance - maxDistance
                    : 0;

            const std::size_t maximumEdge =
                maxDistance >
                    std::numeric_limits<std::size_t>::max()
                    - distance
                    ? std::numeric_limits<std::size_t>::max()
                    : distance + maxDistance;

            for (const auto& child : current->children) {
                const std::size_t edgeDistance = child.first;

                if (edgeDistance >= minimumEdge &&
                    edgeDistance <= maximumEdge) {
                    pending.push(child.second.get());
                }
            }
        }

        // Sort by distance, then alphabetically.
        std::sort(
            results.begin(),
            results.end(),
            [](const Match& first, const Match& second) {
                if (first.distance != second.distance) {
                    return first.distance < second.distance;
                }

                return first.value < second.value;
            }
        );

        return results;
    }

    bool contains(std::string_view value) const {
        return !search(value, 0).empty();
    }

    std::size_t size() const {
        return size_;
    }

    bool empty() const {
        return size_ == 0;
    }

    void clear() {
        root_.reset();
        size_ = 0;
    }

    // Levenshtein edit distance:
    // insertion, deletion and substitution each cost 1.
    static std::size_t editDistance(
        std::string_view first,
        std::string_view second
    ) {
        std::vector<std::size_t> previous(
            second.size() + 1
        );

        std::vector<std::size_t> current(
            second.size() + 1
        );

        for (std::size_t j = 0; j <= second.size(); ++j) {
            previous[j] = j;
        }

        for (std::size_t i = 1; i <= first.size(); ++i) {
            current[0] = i;

            for (std::size_t j = 1;
                 j <= second.size(); ++j) {

                if (first[i - 1] == second[j - 1]) {
                    current[j] = previous[j - 1];
                }
                else {
                    current[j] = 1 + std::min({
                        previous[j],
                        current[j - 1],
                        previous[j - 1]
                    });
                }
            }

            previous.swap(current);
        }

        return previous.back();
    }

private:
    struct Node {
        explicit Node(std::string text)
            : value(std::move(text)) {}

        std::string value;

        // Each child is associated with its edit distance
        // from the current node's value.
        std::vector<std::pair<
            std::size_t,
            std::unique_ptr<Node>
        >> children;
    };

    std::unique_ptr<Node> root_;
    std::size_t size_ = 0;
};

} // namespace finshield::dsa