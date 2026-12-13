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