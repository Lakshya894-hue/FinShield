#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <queue>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace finshield::dsa {

class AhoCorasick {
public:
    struct Match {
        std::string pattern;
        std::size_t position;
    };

    AhoCorasick() {
        root_ = makeNode();
    }

    // Returns true if a new pattern was inserted.
    // Returns false if the pattern already exists.
    bool addPattern(std::string pattern) {
        if (pattern.empty()) {
            throw std::invalid_argument(
                "Empty patterns are not supported."
            );
        }

        Node* current = root_;

        for (unsigned char character : pattern) {
            if (current->children[character] == nullptr) {
                current->children[character] = makeNode();
            }

            current = current->children[character];
        }

        auto& terminal = current->terminalOutputs;

        if (std::find(
                terminal.begin(),
                terminal.end(),
                pattern
            ) != terminal.end()) {
            return false;
        }

        terminal.push_back(std::move(pattern));

        ++patternCount_;
        built_ = false;

        return true;
    }

    // Builds failure links using Breadth-First Search.
    void build() {
        // Reset output lists so repeated build() calls
        // do not duplicate inherited patterns.
        for (auto& node : nodes_) {
            node->failure = nullptr;
            node->outputs = node->terminalOutputs;
        }

        root_->failure = root_;

        std::queue<Node*> pending;

        // Root's immediate children fail back to root.
        for (Node* child : root_->children) {
            if (child != nullptr) {
                child->failure = root_;
                pending.push(child);
            }
        }

        while (!pending.empty()) {
            Node* current = pending.front();
            pending.pop();

            for (std::size_t i = 0; i < 256; ++i) {
                Node* child = current->children[i];

                if (child == nullptr) {
                    continue;
                }

                Node* fallback = current->failure;

                // Follow failure links until a matching
                // transition is found or root is reached.
                while (fallback != root_ &&
                       fallback->children[i] == nullptr) {
                    fallback = fallback->failure;
                }

                if (fallback->children[i] != nullptr) {
                    child->failure = fallback->children[i];
                }
                else {
                    child->failure = root_;
                }

                // Inherit patterns that end at the
                // failure-link destination.
                const auto& inherited =
                    child->failure->outputs;

                child->outputs.insert(
                    child->outputs.end(),
                    inherited.begin(),
                    inherited.end()
                );

                pending.push(child);
            }
        }

        built_ = true;
    }

    // Searches all occurrences of the inserted patterns.
    // Each match reports its pattern and starting position.
    std::vector<Match> search(
        std::string_view text
    ) const {
        if (!built_) {
            throw std::logic_error(
                "Call build() before searching."
            );
        }

        std::vector<Match> results;

        Node* current = root_;

        for (std::size_t i = 0; i < text.size(); ++i) {
            const auto character =
                static_cast<unsigned char>(text[i]);

            // Follow failure links while no transition
            // exists for the current character.
            while (current != root_ &&
                   current->children[character] == nullptr) {
                current = current->failure;
            }

            if (current->children[character] != nullptr) {
                current = current->children[character];
            }

            // Report every pattern ending at this node.
            for (const std::string& pattern : current->outputs) {
                results.push_back({
                    pattern,
                    i + 1 - pattern.size()
                });
            }
        }

        // Return matches in predictable order:
        // first by position, then alphabetically.
        std::sort(
            results.begin(),
            results.end(),
            [](const Match& first, const Match& second) {
                if (first.position != second.position) {
                    return first.position < second.position;
                }

                return first.pattern < second.pattern;
            }
        );

        return results;
    }

    std::size_t patternCount() const {
        return patternCount_;
    }

    bool empty() const {
        return patternCount_ == 0;
    }

    bool isBuilt() const {
        return built_;
    }

    void clear() {
        nodes_.clear();

        root_ = makeNode();

        patternCount_ = 0;
        built_ = false;
    }

private:
    struct Node {
        std::array<Node*, 256> children{};

        Node* failure = nullptr;

        // Patterns ending exactly at this node.
        std::vector<std::string> terminalOutputs;

        // Patterns ending here or at failure destinations.
        std::vector<std::string> outputs;
    };

    // Owns every node and keeps Node pointers stable.
    std::vector<std::unique_ptr<Node>> nodes_;

    Node* root_ = nullptr;

    std::size_t patternCount_ = 0;

    bool built_ = false;

    Node* makeNode() {
        nodes_.push_back(std::make_unique<Node>());
        return nodes_.back().get();
    }
};

} // namespace finshield::dsa