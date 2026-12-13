
#ifndef FINSHIELD_DSA_TRIE_HPP
#define FINSHIELD_DSA_TRIE_HPP

#include <algorithm>
#include <cstddef>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace finshield {

class Trie {

private:

    static constexpr std::size_t ALPHABET_SIZE = 128;

    struct Node {

        // Each entry stores a character and its child node.
        std::vector<std::pair<unsigned char, std::unique_ptr<Node>>> children;

        // Indicates whether a complete word ends here.
        bool isEndOfWord = false;

        // Number of complete words in this node's subtree.
        std::size_t subtreeWordCount = 0;
    };

    Node root;

    // Validate that input contains ASCII characters.
    static void validateWord(std::string_view word) {

        for (unsigned char ch : word) {

            if (ch >= ALPHABET_SIZE) {
                throw std::invalid_argument(
                    "Trie supports ASCII characters only."
                );
            }
        }
    }

    // Find a child node.
    static Node* findChild(Node* node, unsigned char ch) noexcept {

        for (auto& edge : node->children) {

            if (edge.first == ch) {
                return edge.second.get();
            }
        }

        return nullptr;
    }

    // Constant version of child lookup.
    static const Node* findChild(
        const Node* node,
        unsigned char ch
    ) noexcept {

        for (const auto& edge : node->children) {

            if (edge.first == ch) {
                return edge.second.get();
            }
        }

        return nullptr;
    }

    // Find a child or create it if it doesn't exist.
    static Node* getOrCreateChild(Node* node, unsigned char ch) {

        Node* existing = findChild(node, ch);

        if (existing != nullptr) {
            return existing;
        }

        auto newNode = std::make_unique<Node>();
        Node* result = newNode.get();

        node->children.emplace_back(ch, std::move(newNode));

        return result;
    }

    // Find the node corresponding to a prefix.
    const Node* findNode(std::string_view prefix) const noexcept {

        const Node* current = &root;

        for (unsigned char ch : prefix) {

            current = findChild(current, ch);

            if (current == nullptr) {
                return nullptr;
            }
        }

        return current;
    }

public:

    Trie() = default;

    // Prevent copying because each node has unique ownership.
    Trie(const Trie&) = delete;
    Trie& operator=(const Trie&) = delete;

    // Insert a word.
    // Returns false if it already exists.
    bool insert(std::string_view word) {

        validateWord(word);

        Node* current = &root;

        std::vector<Node*> path;
        path.reserve(word.size() + 1);

        path.push_back(current);

        // Traverse or create the required nodes.
        for (unsigned char ch : word) {

            current = getOrCreateChild(current, ch);

            path.push_back(current);
        }

        // Duplicate word.
        if (current->isEndOfWord) {
            return false;
        }

        current->isEndOfWord = true;

        // Update the number of words in each ancestor subtree.
        for (Node* node : path) {
            ++node->subtreeWordCount;
        }

        return true;
    }

    // Search for an exact word.
    bool search(std::string_view word) const {

        validateWord(word);

        const Node* node = findNode(word);

        return node != nullptr && node->isEndOfWord;
    }

    // Check whether a prefix exists.
    bool startsWith(std::string_view prefix) const {

        validateWord(prefix);

        return findNode(prefix) != nullptr;
    }

    // Count complete words beginning with a prefix.
    std::size_t countWordsWithPrefix(
        std::string_view prefix
    ) const {

        validateWord(prefix);

        const Node* node = findNode(prefix);

        return node == nullptr ? 0 : node->subtreeWordCount;
    }

    // Delete an exact word.
    bool erase(std::string_view word) {

        validateWord(word);

        Node* current = &root;

        std::vector<Node*> path;
        path.reserve(word.size() + 1);

        path.push_back(current);

        // Find the complete word.
        for (unsigned char ch : word) {

            current = findChild(current, ch);

            if (current == nullptr) {
                return false;
            }

            path.push_back(current);
        }

        // Prefix exists, but it is not a complete word.
        if (!current->isEndOfWord) {
            return false;
        }

        // Mark it as no longer being a complete word.
        current->isEndOfWord = false;

        // Update subtree counts.
        for (Node* node : path) {
            --node->subtreeWordCount;
        }

        // Remove unnecessary nodes from the bottom upwards.
        for (std::size_t i = word.size(); i > 0; --i) {

            Node* child = path[i];
            Node* parent = path[i - 1];

            if (child->subtreeWordCount != 0) {
                break;
            }

            unsigned char ch =
                static_cast<unsigned char>(word[i - 1]);

            auto& children = parent->children;

            auto it = std::find_if(
                children.begin(),
                children.end(),
                [ch](const auto& edge) {
                    return edge.first == ch;
                }
            );

            if (it != children.end()) {
                children.erase(it);
            }
        }

        return true;
    }

    // Return total number of stored words.
    std::size_t size() const noexcept {
        return root.subtreeWordCount;
    }

    // Check whether the Trie is empty.
    bool empty() const noexcept {
        return size() == 0;
    }

    // Remove all words.
    void clear() noexcept {

        root.children.clear();

        root.isEndOfWord = false;
        root.subtreeWordCount = 0;
    }
};

} // namespace finshield

#endif
