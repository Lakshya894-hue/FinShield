#ifndef FINSHIELD_DSA_AVL_TREE_HPP
#define FINSHIELD_DSA_AVL_TREE_HPP

#include <algorithm>
#include <cstddef>
#include <functional>
#include <vector>

namespace finshield {

template <typename T, typename Compare = std::less<T>>
class AVLTree {

private:

    struct Node {
        T data;
        Node* left;
        Node* right;
        int height;

        explicit Node(const T& value)
            : data(value),
              left(nullptr),
              right(nullptr),
              height(1) {}
    };

    Node* root;
    std::size_t currentSize;
    Compare compare;

    // Return the height of a node.
    static int nodeHeight(const Node* node) noexcept {
        return node == nullptr ? 0 : node->height;
    }

    // Calculate balance factor.
    static int balanceFactor(const Node* node) noexcept {
        if (node == nullptr) {
            return 0;
        }

        return nodeHeight(node->left) - nodeHeight(node->right);
    }

    // Update stored node height.
    static void updateHeight(Node* node) noexcept {
        node->height = 1 + std::max(
            nodeHeight(node->left),
            nodeHeight(node->right)
        );
    }

    // Right rotation: LL imbalance.
    static Node* rotateRight(Node* y) noexcept {

        Node* x = y->left;
        Node* transfer = x->right;

        x->right = y;
        y->left = transfer;

        updateHeight(y);
        updateHeight(x);

        return x;
    }

    // Left rotation: RR imbalance.
    static Node* rotateLeft(Node* x) noexcept {

        Node* y = x->right;
        Node* transfer = y->left;

        y->left = x;
        x->right = transfer;

        updateHeight(x);
        updateHeight(y);

        return y;
    }

    // Restore AVL balance at a node.
    static Node* rebalance(Node* node) noexcept {

        if (node == nullptr) {
            return nullptr;
        }

        updateHeight(node);

        int balance = balanceFactor(node);

        // Left-heavy subtree.
        if (balance > 1) {

            // LR case.
            if (balanceFactor(node->left) < 0) {
                node->left = rotateLeft(node->left);
            }

            // LL case.
            return rotateRight(node);
        }

        // Right-heavy subtree.
        if (balance < -1) {

            // RL case.
            if (balanceFactor(node->right) > 0) {
                node->right = rotateRight(node->right);
            }

            // RR case.
            return rotateLeft(node);
        }

        return node;
    }

    // Recursive insertion.
    Node* insertNode(Node* node,
                     const T& value,
                     bool& inserted) {

        if (node == nullptr) {
            inserted = true;
            return new Node(value);
        }

        if (compare(value, node->data)) {
            node->left = insertNode(node->left, value, inserted);
        }
        else if (compare(node->data, value)) {
            node->right = insertNode(node->right, value, inserted);
        }
        else {
            return node;
        }

        return rebalance(node);
    }

    // Find and detach the smallest node in a subtree.
    Node* detachMin(Node* node, Node*& minimumNode) {

        if (node->left == nullptr) {

            minimumNode = node;

            Node* replacement = node->right;
            node->right = nullptr;

            return replacement;
        }

        node->left = detachMin(node->left, minimumNode);

        return rebalance(node);
    }

    // Recursive deletion.
    Node* eraseNode(Node* node,
                    const T& value,
                    bool& erased) {

        if (node == nullptr) {
            return nullptr;
        }

        if (compare(value, node->data)) {
            node->left = eraseNode(node->left, value, erased);
        }
        else if (compare(node->data, value)) {
            node->right = eraseNode(node->right, value, erased);
        }
        else {

            erased = true;

            // Case 1 and 2: zero or one child.
            if (node->left == nullptr ||
                node->right == nullptr) {

                Node* child = node->left != nullptr
                    ? node->left
                    : node->right;

                delete node;

                return child;
            }

            // Case 3: two children.
            Node* successor = nullptr;

            Node* newRight =
                detachMin(node->right, successor);

            successor->left = node->left;
            successor->right = newRight;

            delete node;

            return rebalance(successor);
        }

        return rebalance(node);
    }

    // Recursive search.
    Node* findNode(Node* node, const T& value) const {

        while (node != nullptr) {

            if (compare(value, node->data)) {
                node = node->left;
            }
            else if (compare(node->data, value)) {
                node = node->right;
            }
            else {
                return node;
            }
        }

        return nullptr;
    }

    // Inorder traversal.
    static void inorder(
        const Node* node,
        std::vector<T>& result
    ) {

        if (node == nullptr) {
            return;
        }

        inorder(node->left, result);
        result.push_back(node->data);
        inorder(node->right, result);
    }

    // Preorder traversal.
    static void preorder(
        const Node* node,
        std::vector<T>& result
    ) {

        if (node == nullptr) {
            return;
        }

        result.push_back(node->data);
        preorder(node->left, result);
        preorder(node->right, result);
    }

    // Postorder traversal.
    static void postorder(
        const Node* node,
        std::vector<T>& result
    ) {

        if (node == nullptr) {
            return;
        }

        postorder(node->left, result);
        postorder(node->right, result);
        result.push_back(node->data);
    }

    // Verify stored heights and AVL balance recursively.
    static bool checkBalance(
        const Node* node,
        int& actualHeight
    ) noexcept {

        if (node == nullptr) {
            actualHeight = 0;
            return true;
        }

        int leftHeight = 0;
        int rightHeight = 0;

        if (!checkBalance(node->left, leftHeight) ||
            !checkBalance(node->right, rightHeight)) {
            return false;
        }

        int difference = leftHeight - rightHeight;

        if (difference < -1 || difference > 1) {
            return false;
        }

        actualHeight = 1 + std::max(leftHeight, rightHeight);

        return node->height == actualHeight;
    }

    // Destroy all nodes.
    static void destroy(Node* node) noexcept {

        if (node == nullptr) {
            return;
        }

        destroy(node->left);
        destroy(node->right);

        delete node;
    }

public:

    // Constructor.
    explicit AVLTree(Compare comparator = Compare{})
        : root(nullptr),
          currentSize(0),
          compare(comparator) {}

    // Destructor.
    ~AVLTree() {
        clear();
    }

    // Prevent shallow copying.
    AVLTree(const AVLTree&) = delete;
    AVLTree& operator=(const AVLTree&) = delete;

    // Insert a value.
    // Returns false if duplicate.
    bool insert(const T& value) {

        bool inserted = false;

        root = insertNode(root, value, inserted);

        if (inserted) {
            ++currentSize;
        }

        return inserted;
    }

    // Delete a value.
    bool erase(const T& value) {

        bool erased = false;

        root = eraseNode(root, value, erased);

        if (erased) {
            --currentSize;
        }

        return erased;
    }

    // Search for a value.
    T* search(const T& value) {

        Node* node = findNode(root, value);

        return node != nullptr ? &node->data : nullptr;
    }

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

    bool contains(const T& value) const {
        return search(value) != nullptr;
    }

    // Find minimum value.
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

    // Find maximum value.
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

    // Inorder traversal.
    std::vector<T> inorderTraversal() const {

        std::vector<T> result;

        inorder(root, result);

        return result;
    }

    // Preorder traversal.
    std::vector<T> preorderTraversal() const {

        std::vector<T> result;

        preorder(root, result);

        return result;
    }

    // Postorder traversal.
    std::vector<T> postorderTraversal() const {

        std::vector<T> result;

        postorder(root, result);

        return result;
    }

    // Return tree height.
    std::size_t height() const noexcept {
        return static_cast<std::size_t>(nodeHeight(root));
    }

    // Return number of nodes.
    std::size_t size() const noexcept {
        return currentSize;
    }

    // Check whether tree is empty.
    bool empty() const noexcept {
        return currentSize == 0;
    }

    // Check all AVL balance conditions and stored heights.
    bool isBalanced() const noexcept {

        int actualHeight = 0;

        return checkBalance(root, actualHeight);
    }

    // Delete all nodes.
    void clear() noexcept {

        destroy(root);

        root = nullptr;
        currentSize = 0;
    }
};

} // namespace finshield

#endif
