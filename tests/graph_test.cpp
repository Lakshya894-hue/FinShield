#include <iostream>
#include <string>
#include <vector>
#include <stdexcept>

#include "finshield/dsa/graph.hpp"

using namespace finshield;

#define CHECK(...)                                          \
    do {                                                    \
        if (!(__VA_ARGS__)) {                               \
            std::cerr << "Test failed: " << #__VA_ARGS__    \
                      << "\nFile: " << __FILE__             \
                      << "\nLine: " << __LINE__ << '\n';    \
            return 1;                                       \
        }                                                   \
    } while (false)

int main() {

    // Test 1: Empty undirected graph
    Graph<int, int> graph;

    CHECK(graph.empty());
    CHECK(graph.size() == 0);
    CHECK(graph.edgeCount() == 0);
    CHECK(!graph.directed());

    // Test 2: Add vertices
    for (int i = 1; i <= 5; ++i) {
        CHECK(graph.addVertex(i));
    }

    CHECK(graph.size() == 5);
    CHECK(graph.hasVertex(1));
    CHECK(!graph.hasVertex(99));

    // Test 3: Duplicate vertices
    CHECK(!graph.addVertex(1));
    CHECK(graph.size() == 5);

    // Test 4: Add undirected edges
    CHECK(graph.addEdge(1, 2, 10));
    CHECK(graph.addEdge(1, 3, 20));
    CHECK(graph.addEdge(2, 4, 30));
    CHECK(graph.addEdge(3, 5, 40));

    CHECK(graph.edgeCount() == 4);

    // Undirected edges are accessible from both directions.
    CHECK(graph.hasEdge(1, 2));
    CHECK(graph.hasEdge(2, 1));

    // Test 5: Edge weights
    CHECK(graph.edgeWeight(1, 2).has_value());
    CHECK(*graph.edgeWeight(1, 2) == 10);
    CHECK(*graph.edgeWeight(2, 1) == 10);

    // Test 6: Updating an existing edge
    CHECK(graph.addEdge(1, 2, 99));
    CHECK(*graph.edgeWeight(1, 2) == 99);
    CHECK(*graph.edgeWeight(2, 1) == 99);
    CHECK(graph.edgeCount() == 4);

    // Test 7: Adding edge with missing vertex
    CHECK(!graph.addEdge(1, 99, 5));

    // Test 8: Neighbors
    auto adjacent = graph.neighbors(1);

    CHECK(adjacent.size() == 2);
    CHECK(adjacent[0].first == 2);
    CHECK(adjacent[1].first == 3);

    CHECK(graph.neighbors(99).empty());

    // Test 9: Breadth-First Search
    CHECK(graph.bfs(1) ==
          std::vector<int>({1, 2, 3, 4, 5}));

    // Test 10: Depth-First Search
    CHECK(graph.dfs(1) ==
          std::vector<int>({1, 2, 4, 3, 5}));

    CHECK(graph.bfs(99).empty());
    CHECK(graph.dfs(99).empty());

    // Test 11: Remove an edge
    CHECK(graph.removeEdge(1, 3));
    CHECK(!graph.hasEdge(1, 3));
    CHECK(!graph.hasEdge(3, 1));
    CHECK(!graph.removeEdge(1, 3));

    CHECK(graph.edgeCount() == 3);

    // Test 12: Re-add an edge
    CHECK(graph.addEdge(1, 3, 20));

    // Test 13: Self-loop
    CHECK(graph.addEdge(1, 1, 0));
    CHECK(graph.hasEdge(1, 1));

    CHECK(graph.edgeCount() == 5);

    // Test 14: Remove a vertex
    CHECK(graph.removeVertex(3));
    CHECK(!graph.hasVertex(3));
    CHECK(!graph.hasEdge(1, 3));
    CHECK(!graph.hasEdge(5, 3));

    CHECK(graph.size() == 4);

    // The surviving vertices retain their correct indices.
    CHECK(graph.bfs(1) ==
          std::vector<int>({1, 2, 4}));

    CHECK(!graph.removeVertex(3));

    // Test 15: Add a new vertex after deletion
    CHECK(graph.addVertex(6));
    CHECK(graph.hasVertex(6));
    CHECK(graph.addEdge(6, 5, 50));

    CHECK(graph.hasEdge(6, 5));
    CHECK(graph.hasEdge(5, 6));

    // Test 16: Directed graph
    Graph<std::string, int> directedGraph(true);

    CHECK(directedGraph.addVertex("A"));
    CHECK(directedGraph.addVertex("B"));
    CHECK(directedGraph.addVertex("C"));

    CHECK(directedGraph.addEdge("A", "B", 5));
    CHECK(directedGraph.addEdge("B", "C", 10));

    CHECK(directedGraph.hasEdge("A", "B"));
    CHECK(!directedGraph.hasEdge("B", "A"));

    CHECK(directedGraph.bfs("A") ==
          std::vector<std::string>({"A", "B", "C"}));

    CHECK(directedGraph.bfs("C") ==
          std::vector<std::string>({"C"}));

    // Test 17: Dijkstra shortest path
    Graph<std::string, int> weightedGraph(true);

    for (const char* name :
        {"A", "B", "C", "D", "E"}) {
            CHECK(weightedGraph.addVertex(name));
    }

    CHECK(weightedGraph.addEdge("A", "B", 4));
    CHECK(weightedGraph.addEdge("A", "C", 1));
    CHECK(weightedGraph.addEdge("C", "B", 2));
    CHECK(weightedGraph.addEdge("B", "D", 1));
    CHECK(weightedGraph.addEdge("C", "D", 5));

    auto distance = weightedGraph.shortestDistance("A", "D");

    CHECK(distance.has_value());
    CHECK(*distance == 4);

    CHECK(weightedGraph.shortestPath("A", "D") ==
          std::vector<std::string>({"A", "C", "B", "D"}));

    // Test 18: Same source and destination
    CHECK(weightedGraph.shortestDistance("A", "A").has_value());
    CHECK(*weightedGraph.shortestDistance("A", "A") == 0);

    CHECK(weightedGraph.shortestPath("A", "A") ==
          std::vector<std::string>({"A"}));

    // Test 19: Unreachable vertex
    CHECK(!weightedGraph.shortestDistance("A", "E").has_value());
    CHECK(weightedGraph.shortestPath("A", "E").empty());

    CHECK(!weightedGraph.shortestDistance("A", "X").has_value());

    // Test 20: Remove an edge and recalculate shortest path
    CHECK(weightedGraph.removeEdge("C", "B"));

    auto newDistance = weightedGraph.shortestDistance("A", "D");

    CHECK(newDistance.has_value());
    CHECK(*newDistance == 5);

    // The new shortest path is A -> B -> D.
    CHECK(weightedGraph.shortestPath("A", "D") ==
      std::vector<std::string>({"A", "B", "D"}));

    // Test 21: Reject negative edge weight
    Graph<int, int> negativeGraph(true);

    CHECK(negativeGraph.addVertex(1));
    CHECK(negativeGraph.addVertex(2));

    bool rejectedNegativeWeight = false;

    try {
        negativeGraph.addEdge(1, 2, -5);
    }
    catch (const std::invalid_argument&) {
        rejectedNegativeWeight = true;
    }

    CHECK(rejectedNegativeWeight);
    CHECK(negativeGraph.edgeCount() == 0);

    // Test 22: Clear graph
    graph.clear();

    CHECK(graph.empty());
    CHECK(graph.size() == 0);
    CHECK(graph.edgeCount() == 0);

    CHECK(graph.addVertex(100));
    CHECK(graph.hasVertex(100));

    std::cout << "All Graph tests passed successfully!\n";

    return 0;
}