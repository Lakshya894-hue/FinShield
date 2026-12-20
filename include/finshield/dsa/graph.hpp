#ifndef FINSHIELD_DSA_GRAPH_HPP
#define FINSHIELD_DSA_GRAPH_HPP

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <functional>
#include <limits>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

#include "finshield/dsa/hash_map.hpp"
#include "finshield/dsa/queue.hpp"
#include "finshield/dsa/stack.hpp"
#include "finshield/dsa/priority_queue.hpp"

namespace finshield {

template <typename Key,
          typename Weight = double,
          typename Hash = std::hash<Key>>
class Graph {

    static_assert(
        std::is_arithmetic_v<Weight> &&
        !std::is_same_v<Weight, bool>,
        "Graph weight must be a numeric type other than bool."
    );

private:

    // An edge stores destination vertex index and weight.
    struct Edge {
        std::size_t destination;
        Weight weight;
    };

    // A vertex stores its key and adjacency list.
    struct Vertex {

        Key key;
        std::vector<Edge> edges;

        explicit Vertex(const Key& value)
            : key(value) {}
    };

    std::vector<Vertex> vertices;

    // Maps vertex keys to their positions in the vector.
    HashMap<Key, std::size_t, Hash> index;

    bool isDirected;

    using State = std::pair<Weight, std::size_t>;

    static constexpr std::size_t INVALID_INDEX =
        std::numeric_limits<std::size_t>::max();

    struct DijkstraResult {
        std::vector<Weight> distances;
        std::vector<std::size_t> previous;
    };

    // Validate an edge weight.
    static void validateWeight(Weight weight) {

        if constexpr (std::is_floating_point_v<Weight>) {

            if (!std::isfinite(weight) || weight < Weight{}) {
                throw std::invalid_argument(
                    "Graph requires finite non-negative edge weights."
                );
            }
        }
        else if constexpr (std::is_signed_v<Weight>) {

            if (weight < Weight{}) {
                throw std::invalid_argument(
                    "Graph does not support negative edge weights."
                );
            }
        }
    }

    // Find an existing edge in an adjacency list.
    static auto findEdge(
        std::vector<Edge>& edges,
        std::size_t destination
    ) {

        return std::find_if(
            edges.begin(),
            edges.end(),
            [destination](const Edge& edge) {
                return edge.destination == destination;
            }
        );
    }

    static auto findEdge(
        const std::vector<Edge>& edges,
        std::size_t destination
    ) {

        return std::find_if(
            edges.begin(),
            edges.end(),
            [destination](const Edge& edge) {
                return edge.destination == destination;
            }
        );
    }

    // Run Dijkstra from a source vertex.
    DijkstraResult runDijkstra(std::size_t source) const {

        const Weight infinity =
            std::numeric_limits<Weight>::max();

        DijkstraResult result{
            std::vector<Weight>(vertices.size(), infinity),
            std::vector<std::size_t>(
                vertices.size(),
                INVALID_INDEX
            )
        };

        // Use our custom Priority Queue as a Min Heap.
        PriorityQueue<State, std::greater<State>> frontier;

        result.distances[source] = Weight{};

        frontier.push(State{Weight{}, source});

        while (!frontier.empty()) {

            auto state = frontier.pop();

            if (!state.has_value()) {
                break;
            }

            Weight currentDistance = state->first;
            std::size_t current = state->second;

            // Ignore outdated queue entries.
            if (currentDistance > result.distances[current]) {
                continue;
            }

            for (const Edge& edge : vertices[current].edges) {

                // Prevent numeric overflow.
                if (edge.weight > infinity - currentDistance) {
                    continue;
                }

                Weight newDistance =
                    currentDistance + edge.weight;

                if (newDistance < result.distances[edge.destination]) {

                    result.distances[edge.destination] = newDistance;

                    result.previous[edge.destination] = current;

                    frontier.push(
                        State{newDistance, edge.destination}
                    );
                }
            }
        }

        return result;
    }

public:

    // Constructor.
    // false = undirected, true = directed.
    explicit Graph(
        bool directed = false,
        std::size_t initialCapacity = 8
    )
        : index(initialCapacity),
          isDirected(directed) {}

    // Prevent accidental shallow copying.
    Graph(const Graph&) = delete;
    Graph& operator=(const Graph&) = delete;

    // Return whether the graph is directed.
    bool directed() const noexcept {
        return isDirected;
    }

    // Add a vertex.
    // Returns false if it already exists.
    bool addVertex(const Key& key) {

        if (index.contains(key)) {
            return false;
        }

        std::size_t position = vertices.size();

        vertices.emplace_back(key);

        try {
            index.insert(key, position);
        }
        catch (...) {
            vertices.pop_back();
            throw;
        }

        return true;
    }

    // Check whether a vertex exists.
    bool hasVertex(const Key& key) const {
        return index.contains(key);
    }

    // Remove a vertex and all its incident edges.
    bool removeVertex(const Key& key) {

        const std::size_t* found = index.get(key);

        if (found == nullptr) {
            return false;
        }

        std::size_t removed = *found;

        // Remove all incoming and outgoing references.
        for (Vertex& vertex : vertices) {

            auto& edges = vertex.edges;

            edges.erase(
                std::remove_if(
                    edges.begin(),
                    edges.end(),
                    [removed](const Edge& edge) {
                        return edge.destination == removed;
                    }
                ),
                edges.end()
            );

            // Adjust indices after vector compaction.
            for (Edge& edge : edges) {

                if (edge.destination > removed) {
                    --edge.destination;
                }
            }
        }

        // Remove the vertex.
        vertices.erase(vertices.begin() + removed);

        // Rebuild the key-to-index mapping.
        index.clear();

        for (std::size_t i = 0; i < vertices.size(); ++i) {
            index.insert(vertices[i].key, i);
        }

        return true;
    }

    // Add an edge between two existing vertices.
    // If the edge exists, its weight is updated.
    // Returns false if either endpoint is missing.
    bool addEdge(
        const Key& from,
        const Key& to,
        Weight weight = Weight{1}
    ) {

        validateWeight(weight);

        const std::size_t* fromIndex = index.get(from);
        const std::size_t* toIndex = index.get(to);

        if (fromIndex == nullptr || toIndex == nullptr) {
            return false;
        }

        std::size_t source = *fromIndex;
        std::size_t destination = *toIndex;

        auto& sourceEdges = vertices[source].edges;

        auto existing = findEdge(sourceEdges, destination);

        if (existing != sourceEdges.end()) {

            existing->weight = weight;

            // Update the reverse edge for undirected graphs.
            if (!isDirected && source != destination) {

                auto& reverseEdges =
                    vertices[destination].edges;

                auto reverse =
                    findEdge(reverseEdges, source);

                if (reverse == reverseEdges.end()) {
                    reverseEdges.push_back({source, weight});
                }
                else {
                    reverse->weight = weight;
                }
            }

            return true;
        }

        sourceEdges.push_back({destination, weight});

        // Store both directions in an undirected graph.
        if (!isDirected && source != destination) {

            try {
                vertices[destination].edges.push_back(
                    {source, weight}
                );
            }
            catch (...) {
                sourceEdges.pop_back();
                throw;
            }
        }

        return true;
    }

    // Remove an edge.
    bool removeEdge(const Key& from, const Key& to) {

        const std::size_t* fromIndex = index.get(from);
        const std::size_t* toIndex = index.get(to);

        if (fromIndex == nullptr || toIndex == nullptr) {
            return false;
        }

        std::size_t source = *fromIndex;
        std::size_t destination = *toIndex;

        auto& sourceEdges = vertices[source].edges;

        auto existing = findEdge(sourceEdges, destination);

        if (existing == sourceEdges.end()) {
            return false;
        }

        sourceEdges.erase(existing);

        if (!isDirected && source != destination) {

            auto& reverseEdges =
                vertices[destination].edges;

            auto reverse = findEdge(reverseEdges, source);

            if (reverse != reverseEdges.end()) {
                reverseEdges.erase(reverse);
            }
        }

        return true;
    }

    // Check whether an edge exists.
    bool hasEdge(const Key& from, const Key& to) const {

        const std::size_t* fromIndex = index.get(from);
        const std::size_t* toIndex = index.get(to);

        if (fromIndex == nullptr || toIndex == nullptr) {
            return false;
        }

        const auto& edges = vertices[*fromIndex].edges;

        return findEdge(edges, *toIndex) != edges.end();
    }

    // Return the weight of an edge.
    std::optional<Weight> edgeWeight(
        const Key& from,
        const Key& to
    ) const {

        const std::size_t* fromIndex = index.get(from);
        const std::size_t* toIndex = index.get(to);

        if (fromIndex == nullptr || toIndex == nullptr) {
            return std::nullopt;
        }

        const auto& edges = vertices[*fromIndex].edges;

        auto found = findEdge(edges, *toIndex);

        if (found == edges.end()) {
            return std::nullopt;
        }

        return found->weight;
    }

    // Return all neighbors and their edge weights.
    std::vector<std::pair<Key, Weight>> neighbors(
        const Key& key
    ) const {

        std::vector<std::pair<Key, Weight>> result;

        const std::size_t* vertexIndex = index.get(key);

        if (vertexIndex == nullptr) {
            return result;
        }

        for (const Edge& edge : vertices[*vertexIndex].edges) {

            result.emplace_back(
                vertices[edge.destination].key,
                edge.weight
            );
        }

        return result;
    }

    // Breadth-First Search.
    std::vector<Key> bfs(const Key& start) const {

        std::vector<Key> result;

        const std::size_t* startIndex = index.get(start);

        if (startIndex == nullptr) {
            return result;
        }

        std::vector<bool> visited(vertices.size(), false);

        Queue<std::size_t> pending;

        pending.enqueue(*startIndex);

        visited[*startIndex] = true;

        while (!pending.empty()) {

            auto currentValue = pending.dequeue();

            if (!currentValue.has_value()) {
                break;
            }

            std::size_t current = *currentValue;

            result.push_back(vertices[current].key);

            for (const Edge& edge : vertices[current].edges) {

                if (!visited[edge.destination]) {

                    visited[edge.destination] = true;

                    pending.enqueue(edge.destination);
                }
            }
        }

        return result;
    }

    // Depth-First Search.
    std::vector<Key> dfs(const Key& start) const {

        std::vector<Key> result;

        const std::size_t* startIndex = index.get(start);

        if (startIndex == nullptr) {
            return result;
        }

        std::vector<bool> visited(vertices.size(), false);

        Stack<std::size_t> pending;

        pending.push(*startIndex);

        visited[*startIndex] = true;

        while (!pending.empty()) {

            auto currentValue = pending.pop();

            if (!currentValue.has_value()) {
                break;
            }

            std::size_t current = *currentValue;

            result.push_back(vertices[current].key);

            // Reverse iteration preserves adjacency insertion order
            // when using a LIFO stack.
            const auto& edges = vertices[current].edges;

            for (auto it = edges.rbegin(); it != edges.rend(); ++it) {

                if (!visited[it->destination]) {

                    visited[it->destination] = true;

                    pending.push(it->destination);
                }
            }
        }

        return result;
    }

    // Return shortest distance using Dijkstra.
    // nullopt means an endpoint is missing or unreachable.
    std::optional<Weight> shortestDistance(
        const Key& from,
        const Key& to
    ) const {

        const std::size_t* source = index.get(from);
        const std::size_t* destination = index.get(to);

        if (source == nullptr || destination == nullptr) {
            return std::nullopt;
        }

        DijkstraResult result = runDijkstra(*source);

        Weight distance = result.distances[*destination];

        if (distance == std::numeric_limits<Weight>::max()) {
            return std::nullopt;
        }

        return distance;
    }

    // Return the shortest path from source to destination.
    // An empty vector means that no path exists.
    std::vector<Key> shortestPath(
        const Key& from,
        const Key& to
    ) const {

        std::vector<Key> result;

        const std::size_t* source = index.get(from);
        const std::size_t* destination = index.get(to);

        if (source == nullptr || destination == nullptr) {
            return result;
        }

        DijkstraResult paths = runDijkstra(*source);

        if (paths.distances[*destination] ==
            std::numeric_limits<Weight>::max()) {
            return result;
        }

        std::vector<std::size_t> reversePath;

        std::size_t current = *destination;

        while (current != INVALID_INDEX) {

            reversePath.push_back(current);

            if (current == *source) {
                break;
            }

            current = paths.previous[current];
        }

        if (reversePath.back() != *source) {
            return result;
        }

        std::reverse(reversePath.begin(), reversePath.end());

        for (std::size_t vertexIndex : reversePath) {
            result.push_back(vertices[vertexIndex].key);
        }

        return result;
    }

    // Return number of vertices.
    std::size_t size() const noexcept {
        return vertices.size();
    }

    // Return number of logical edges.
    std::size_t edgeCount() const noexcept {

        std::size_t count = 0;

        for (std::size_t i = 0; i < vertices.size(); ++i) {

            for (const Edge& edge : vertices[i].edges) {

                if (isDirected || i <= edge.destination) {
                    ++count;
                }
            }
        }

        return count;
    }

    // Tarjan's strongly connected components, O(V + E).
    //
    // In a directed graph, an SCC is a group in which every vertex can
    // reach every other one: for money transfers, a group passing money
    // round in circles. Implemented with an explicit stack instead of
    // recursion so large graphs cannot overflow the call stack.
    //
    // For an undirected graph every connected component is returned.
    std::vector<std::vector<Key>> stronglyConnectedComponents() const {

        const std::size_t count = vertices.size();
        constexpr std::size_t unvisited =
            std::numeric_limits<std::size_t>::max();

        std::vector<std::size_t> discovery(count, unvisited);
        std::vector<std::size_t> lowLink(count, 0);
        std::vector<bool> onStack(count, false);
        std::vector<std::size_t> componentStack;

        // Call frames: (vertex, index of the next edge to explore).
        std::vector<std::pair<std::size_t, std::size_t>> frames;

        std::vector<std::vector<Key>> components;
        std::size_t nextIndex = 0;

        for (std::size_t start = 0; start < count; ++start) {

            if (discovery[start] != unvisited) {
                continue;
            }

            frames.push_back({start, 0});
            discovery[start] = lowLink[start] = nextIndex++;
            componentStack.push_back(start);
            onStack[start] = true;

            while (!frames.empty()) {

                auto& [vertex, edgePosition] = frames.back();
                const auto& edges = vertices[vertex].edges;

                if (edgePosition < edges.size()) {

                    const std::size_t next = edges[edgePosition].destination;
                    ++edgePosition;

                    if (discovery[next] == unvisited) {
                        // Descend into an unvisited neighbour.
                        discovery[next] = lowLink[next] = nextIndex++;
                        componentStack.push_back(next);
                        onStack[next] = true;
                        frames.push_back({next, 0});
                    }
                    else if (onStack[next]) {
                        lowLink[vertex] =
                            std::min(lowLink[vertex], discovery[next]);
                    }

                    continue;
                }

                // All edges explored: if this vertex is a root,
                // pop its whole component off the stack.
                const std::size_t finished = vertex;

                if (lowLink[finished] == discovery[finished]) {
                    std::vector<Key> component;
                    std::size_t member = 0;

                    do {
                        member = componentStack.back();
                        componentStack.pop_back();
                        onStack[member] = false;
                        component.push_back(vertices[member].key);
                    } while (member != finished);

                    components.push_back(std::move(component));
                }

                frames.pop_back();

                // Pass the low-link up to the caller frame.
                if (!frames.empty()) {
                    const std::size_t parent = frames.back().first;
                    lowLink[parent] =
                        std::min(lowLink[parent], lowLink[finished]);
                }
            }
        }

        return components;
    }

    // Does the graph contain a cycle?
    // Directed: an SCC with two or more vertices, or a self-loop.
    // Undirected: an edge that reaches an already-visited vertex other
    // than the one it came from.
    bool hasCycle() const {

        if (isDirected) {
            for (std::size_t i = 0; i < vertices.size(); ++i) {
                for (const Edge& edge : vertices[i].edges) {
                    if (edge.destination == i) {
                        return true;
                    }
                }
            }

            for (const auto& component : stronglyConnectedComponents()) {
                if (component.size() > 1) {
                    return true;
                }
            }

            return false;
        }

        std::vector<bool> visited(vertices.size(), false);

        for (std::size_t start = 0; start < vertices.size(); ++start) {

            if (visited[start]) {
                continue;
            }

            // (vertex, parent) pairs; the root's parent is itself.
            std::vector<std::pair<std::size_t, std::size_t>> pending;
            pending.push_back({start, start});
            visited[start] = true;

            while (!pending.empty()) {

                const auto [current, parent] = pending.back();
                pending.pop_back();

                for (const Edge& edge : vertices[current].edges) {

                    if (edge.destination == current) {
                        return true;
                    }

                    if (!visited[edge.destination]) {
                        visited[edge.destination] = true;
                        pending.push_back({edge.destination, current});
                    }
                    else if (edge.destination != parent) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    // Check whether graph is empty.
    bool empty() const noexcept {
        return vertices.empty();
    }

    // Remove all vertices and edges.
    void clear() noexcept {
        vertices.clear();
        index.clear();
    }
};

} // namespace finshield

#endif