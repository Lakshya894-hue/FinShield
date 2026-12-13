#ifndef FINSHIELD_DSA_BINARY_SEARCH_TREE_HPP
#define FINSHIELD_DSA_BINARY_SEARCH_TREE_HPP

#include <cstddef>
#include <functional>
#include <vector>

namespace finshield {

template <typename T, typename Compare = std::less<T>>
class BinarySearchTree {

private:

    // Node structure
    struct Node {
        T data;
        Node* left;
        Node* right;

        explicit Node(const T& value)
            : data(value), left(nullptr), right(nullptr) {}
    };

    Node* root;
    std::size_t currentSize;
    Compare compare;

    // Calculate height recursively.
    std::size_t calculateHeight(const Node* node) const {

        if (node == nullptr) {
            return 0;
        }

        std::size_t leftHeight = calculateHeight(node->left);
        std::size_t rightHeight = calculateHeight(node->right);

        return 1 + (leftHeight > rightHeight
                    ? leftHeight : rightHeight);
    }

    // Inorder traversal: Left, Root, Right.
    void inorder(const Node* node, std::vector<T>& result) const {

        if (node == nullptr) {
            return;
        }

        inorder(node->left, result);
        result.push_back(node->data);
        inorder(node->right, result);
    }

    // Preorder traversal: Root, Left, Right.
    void preorder(const Node* node, std::vector<T>& result) const {

        if (node == nullptr) {
            return;
        }

        result.push_back(node->data);
        preorder(node->left, result);
        preorder(node->right, result);
    }

    // Postorder traversal: Left, Right, Root.
    void postorder(const Node* node, std::vector<T>& result) const {

        if (node == nullptr) {
            return;
        }

        postorder(node->left, result);
        postorder(node->right, result);
        result.push_back(node->data);
    }

public:

    // Constructor
    explicit BinarySearchTree(Compare comparator = Compare{})
        : root(nullptr), currentSize(0),
          compare(comparator) {}

    // Destructor
    ~BinarySearchTree() {
        clear();
    }

    // Prevent shallow copying.
    BinarySearchTree(const BinarySearchTree&) = delete;
    BinarySearchTree& operator=(const BinarySearchTree&) = delete;

    // Insert a value.
    // Returns false if the value already exists.
    bool insert(const T& value) {

        Node** current = &root;

        while (*current != nullptr) {

            if (compare(value, (*current)->data)) {
                current = &((*current)->left);
            }
            else if (compare((*current)->data, value)) {
                current = &((*current)->right);
            }
            else {
                return false;
            }
        }

        *current = new Node(value);

        ++currentSize;

        return true;
    }

    // Search for a value.
    // Returns a pointer or nullptr.
    T* search(const T& value) {

        Node* current = root;

        while (current != nullptr) {

            if (compare(value, current->data)) {
                current = current->left;
            }
            else if (compare(current->data, value)) {
                current = current->right;
            }
            else {
                return &current->data;
            }
        }

        return nullptr;
    }

    // Constant version of search.
    const T* search(const T& value) const {

        const Node* current = root;

        while (current != nullptr) {

            if (compare(value, current->data)) {
                current = current->left;
            }
            else if (compare(current->data, value)) {
                current = current->right;
            }
            else {
                return &current->data;
            }
        }

        return nullptr;
    }

    // Check whether a value exists.
    bool contains(const T& value) const {
        return search(value) != nullptr;
    }

    // Delete a value.
    bool erase(const T& value) {

        Node** link = &root;

        // Locate the node.
        while (*link != nullptr) {

            if (compare(value, (*link)->data)) {
                link = &((*link)->left);
            }
            else if (compare((*link)->data, value)) {
                link = &((*link)->right);
            }
            else {
                break;
            }
        }

        if (*link == nullptr) {
            return false;
        }

        Node* target = *link;

        // Case 1: No left child.
        if (target->left == nullptr) {
            *link = target->right;
        }

        // Case 2: No right child.
        else if (target->right == nullptr) {
            *link = target->left;
        }

        // Case 3: Two children.
        else {

            // Find inorder successor.
            Node** successorLink = &target->right;

            while ((*successorLink)->left != nullptr) {
                successorLink = &((*successorLink)->left);
            }

            Node* successor = *successorLink;

            // Detach successor from its original position.
            if (successor != target->right) {
                *successorLink = successor->right;
                successor->right = target->right;
            }

            // Attach target's left subtree.
            successor->left = target->left;

            *link = successor;
        }

        delete target;

        --currentSize;

        return true;
    }

    // Return the smallest value according to Compare ordering.
    T* minimum() {

        if (root == nullptr) {
            return nullptr;
        }

        Node* current = root;

        while (current->left != nullptr) {
            current = current->left;
        }

        return &current->data;
    }

    const T* minimum() const {

        if (root == nullptr) {
            return nullptr;
        }

        const Node* current = root;

        while (current->left != nullptr) {
            current = current->left;
        }

        return &current->data;
    }

    // Return the largest value according to Compare ordering.
    T* maximum() {

        if (root == nullptr) {
            return nullptr;
        }

        Node* current = root;

        while (current->right != nullptr) {
            current = current->right;
        }

        return &current->data;
    }

    const T* maximum() const {

        if (root == nullptr) {
            return nullptr;
        }

        const Node* current = root;

        while (current->right != nullptr) {
            current = current->right;
        }

        return &current->data;
    }

    // Return inorder traversal.
    std::vector<T> inorderTraversal() const {

        std::vector<T> result;

        inorder(root, result);

        return result;
    }

    // Return preorder traversal.
    std::vector<T> preorderTraversal() const {

        std::vector<T> result;

        preorder(root, result);

        return result;
    }

    // Return postorder traversal.
    std::vector<T> postorderTraversal() const {

        std::vector<T> result;

        postorder(root, result);

        return result;
    }

    // Return tree height.
    // Empty tree = 0, single node = 1.
    std::size_t height() const {
        return calculateHeight(root);
    }

    // Return the number of nodes.
    std::size_t size() const {
        return currentSize;
    }

    // Check whether the tree is empty.
    bool empty() const {
        return currentSize == 0;
    }

    // Remove all nodes without recursive destruction.
    void clear() noexcept {

        while (root != nullptr) {

            if (root->left != nullptr) {

                Node* leftChild = root->left;

                root->left = leftChild->right;
                leftChild->right = root;

                root = leftChild;
            }
            else {

                Node* oldRoot = root;

                root = root->right;

                delete oldRoot;
            }
        }

        currentSize = 0;
    }
};

} // namespace finshield

#endif
