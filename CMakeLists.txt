cmake_minimum_required(VERSION 3.20)

project(FinShield
    VERSION 1.0.0
    DESCRIPTION "UPI Fraud Shield and Stock Market Surveillance Platform"
    LANGUAGES CXX
)

# C++20 configuration
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ==============================
# Crow and Standalone Asio
# ==============================

# Disable optional Crow components.
set(CROW_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CROW_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CROW_BUILD_FUZZER OFF CACHE BOOL "" FORCE)
set(CROW_INSTALL OFF CACHE BOOL "" FORCE)

set(CROW_USE_BOOST OFF CACHE BOOL "" FORCE)
set(CROW_ENABLE_SSL OFF CACHE BOOL "" FORCE)
set(CROW_ENABLE_COMPRESSION OFF CACHE BOOL "" FORCE)

# Use the pinned local standalone Asio dependency.
set(
    ASIO_INCLUDE_DIR
    "${PROJECT_SOURCE_DIR}/external/asio/asio/include"
    CACHE PATH "Standalone Asio include directory"
    FORCE
)

find_package(Threads REQUIRED)

# ==============================
# MariaDB Connector/C
# ==============================

set(
    FINSHIELD_MARIADB_ROOT
    ""
    CACHE PATH "MariaDB Connector/C installation root"
)

if(NOT FINSHIELD_MARIADB_ROOT)
    message(FATAL_ERROR
        "Set FINSHIELD_MARIADB_ROOT to your UCRT64 installation."
    )
endif()

find_path(
    FINSHIELD_MARIADB_INCLUDE_DIR
    NAMES mysql.h
    PATHS "${FINSHIELD_MARIADB_ROOT}/include/mariadb"
    NO_DEFAULT_PATH
)

find_library(
    FINSHIELD_MARIADB_LIBRARY
    NAMES mariadb libmariadb mariadbclient
    PATHS "${FINSHIELD_MARIADB_ROOT}/lib"
    NO_DEFAULT_PATH
)

if(NOT FINSHIELD_MARIADB_INCLUDE_DIR OR
   NOT FINSHIELD_MARIADB_LIBRARY)
    message(FATAL_ERROR
        "MariaDB Connector/C headers or library were not found."
    )
endif()


# ==============================
# Libsodium
# ==============================

set(
    FINSHIELD_SODIUM_ROOT
    "${FINSHIELD_MARIADB_ROOT}"
    CACHE PATH "Libsodium installation root"
)

find_path(
    FINSHIELD_SODIUM_INCLUDE_DIR
    NAMES sodium.h
    PATHS "${FINSHIELD_SODIUM_ROOT}/include"
    NO_DEFAULT_PATH
)

find_library(
    FINSHIELD_SODIUM_LIBRARY
    NAMES sodium libsodium
    PATHS "${FINSHIELD_SODIUM_ROOT}/lib"
    NO_DEFAULT_PATH
)

if(NOT FINSHIELD_SODIUM_INCLUDE_DIR OR
   NOT FINSHIELD_SODIUM_LIBRARY)
    message(FATAL_ERROR
        "Libsodium headers or library were not found."
    )
endif()

# Add Crow as a local CMake subproject.
add_subdirectory(external/Crow EXCLUDE_FROM_ALL)

# Main executable
add_executable(finshield
    app/main.cpp
)

# Include directory
target_include_directories(finshield
    PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

# Compiler warnings
if(MSVC)
    target_compile_options(finshield PRIVATE /W4)
else()
    target_compile_options(finshield PRIVATE -Wall -Wextra -Wpedantic)
endif()

# ==============================
# Transaction Analytics Library
# ==============================

add_library(finshield_analytics STATIC
    modules/analytics/transaction_analytics.cpp
)

target_include_directories(finshield_analytics
    PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(finshield_analytics PRIVATE /W4)
else()
    target_compile_options(finshield_analytics
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

# Connect analytics library to the application.
target_link_libraries(finshield
    PRIVATE finshield_analytics
)



# ==============================
# Fraud Detection Library
# ==============================

add_library(finshield_fraud STATIC
    modules/fraud/fraud_detection.cpp
    modules/fraud/fraud_network.cpp
)

target_include_directories(finshield_fraud
    PUBLIC
        ${PROJECT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(finshield_fraud PRIVATE /W4)
else()
    target_compile_options(finshield_fraud
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()


# ==============================
# Stock Exchange Core Library (Milestone 34)
# ==============================

add_library(finshield_exchange_core STATIC
    modules/exchange/order_book.cpp
    modules/exchange/market.cpp
)

target_include_directories(finshield_exchange_core
    PUBLIC
        ${PROJECT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(finshield_exchange_core PRIVATE /W4)
else()
    target_compile_options(finshield_exchange_core
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

# ==============================
# Market Surveillance Library (Milestone 35)
# ==============================

add_library(finshield_surveillance STATIC
    modules/surveillance/surveillance.cpp
)

target_include_directories(finshield_surveillance
    PUBLIC
        ${PROJECT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(finshield_surveillance PRIVATE /W4)
else()
    target_compile_options(finshield_surveillance
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

# ==============================
# Investor Library (Milestone 36): capital gains, GTT, SIP
# ==============================

add_library(finshield_investor STATIC
    modules/investor/investor.cpp
)

target_include_directories(finshield_investor
    PUBLIC
        ${PROJECT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(finshield_investor PRIVATE /W4)
else()
    target_compile_options(finshield_investor
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

# ==============================
# Scam Message Detection Library (Milestone 32)
# ==============================

add_library(finshield_scam STATIC
    modules/scam/scam_detector.cpp
)

target_include_directories(finshield_scam
    PUBLIC
        ${PROJECT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(finshield_scam PRIVATE /W4)
else()
    target_compile_options(finshield_scam
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()



# ==============================
# Database Library
# ==============================

add_library(finshield_database STATIC
    modules/database/database.cpp
)

target_include_directories(finshield_database
    PUBLIC
        ${PROJECT_SOURCE_DIR}/include
        ${FINSHIELD_MARIADB_INCLUDE_DIR}
)

target_link_libraries(finshield_database
    PUBLIC
        "${FINSHIELD_MARIADB_LIBRARY}"
)

if(MSVC)
    target_compile_options(finshield_database PRIVATE /W4)
else()
    target_compile_options(finshield_database
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()



# ==============================
# Stock Exchange Service Library (Milestone 34)
# ==============================

add_library(finshield_exchange STATIC
    modules/exchange/exchange_service.cpp
    modules/surveillance/surveillance_service.cpp
)

target_include_directories(finshield_exchange
    PUBLIC
        ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(finshield_exchange
    PUBLIC
        finshield_exchange_core
        finshield_surveillance
        finshield_investor
        finshield_database
)

if(MSVC)
    target_compile_options(finshield_exchange PRIVATE /W4)
else()
    target_compile_options(finshield_exchange
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()


# ==============================
# Authentication Library
# ==============================

add_library(finshield_auth STATIC
    modules/auth/password_hasher.cpp
    modules/auth/user_repository.cpp
    modules/auth/session_manager.cpp
    modules/auth/auth_service.cpp
)

target_include_directories(finshield_auth
    PUBLIC
        ${PROJECT_SOURCE_DIR}/include
        ${FINSHIELD_SODIUM_INCLUDE_DIR}
        ${FINSHIELD_MARIADB_INCLUDE_DIR}
)

target_link_libraries(finshield_auth
    PUBLIC
        finshield_database
        "${FINSHIELD_SODIUM_LIBRARY}"
)

if(MSVC)
    target_compile_options(finshield_auth PRIVATE /W4)
else()
    target_compile_options(finshield_auth
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

# Local-only utility for bootstrapping an administrator.
# It uses database credentials directly and is never exposed over HTTP.
add_executable(finshield_admin_bootstrap
    tools/admin_bootstrap.cpp
)

target_link_libraries(finshield_admin_bootstrap
    PRIVATE finshield_auth
)

if(MSVC)
    target_compile_options(finshield_admin_bootstrap PRIVATE /W4)
else()
    target_compile_options(finshield_admin_bootstrap
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

# ==============================
# Database Connection Check
# ==============================

add_executable(finshield_db_check
    tests/database_connection_check.cpp
)

target_link_libraries(finshield_db_check
    PRIVATE finshield_database
)

# ==============================
# Database Persistence Test
# ==============================

add_executable(finshield_db_persistence_test
    tests/database_persistence_test.cpp
)

target_link_libraries(finshield_db_persistence_test
    PRIVATE finshield_database
)

# ==============================
# FinShield REST API
# ==============================

add_executable(finshield_api
    api/main.cpp
)

target_include_directories(finshield_api
    PRIVATE ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(finshield_api
    PRIVATE
        finshield_analytics
        finshield_fraud
        finshield_scam
        finshield_exchange
        finshield_database
        finshield_auth
        Crow::Crow
        Threads::Threads
)

# Windows networking libraries required by Asio.
if(WIN32)
    target_link_libraries(finshield_api
        PRIVATE
            ws2_32
            mswsock
    )
endif()


if(MSVC)
    target_compile_options(finshield_api PRIVATE /W4)
else()
    target_compile_options(finshield_api
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

# ==============================
# Testing Configuration
# ==============================

include(CTest)

if(BUILD_TESTING)
    


    # ==============================
    # Auth Service Tests
    # ==============================

    add_executable(auth_service_test
    tests/auth_service_test.cpp
    )

    target_link_libraries(auth_service_test
    PRIVATE finshield_auth
    )

    add_test(
    NAME AuthServiceTests
    COMMAND auth_service_test
    )

    set_tests_properties(
    AuthServiceTests
    PROPERTIES ENVIRONMENT
        "FINSHIELD_DB_NAME=finshield_auth_test_db"
    )
    
    # ==============================
    # Session Manager Tests
    # ==============================

    add_executable(session_manager_test
    tests/session_manager_test.cpp
    )

    target_link_libraries(session_manager_test
    PRIVATE finshield_auth
    )

    add_test(
    NAME SessionManagerTests
    COMMAND session_manager_test
    )

    set_tests_properties(
    SessionManagerTests
    PROPERTIES ENVIRONMENT
        "FINSHIELD_DB_NAME=finshield_auth_test_db"
    )
    
    # ==============================
    # Password Hasher Tests
    # ==============================

    add_executable(password_hasher_test
    tests/password_hasher_test.cpp
    )

    target_link_libraries(password_hasher_test
    PRIVATE finshield_auth
    )

    add_test(
    NAME PasswordHasherTests
    COMMAND password_hasher_test
    )

    add_executable(hash_map_test
        tests/hash_map_test.cpp
    )

    target_include_directories(hash_map_test
        PRIVATE
        ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(hash_map_test PRIVATE /W4)
    else()
        target_compile_options(hash_map_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
        NAME HashMapTests
        COMMAND hash_map_test
    )

    add_executable(hash_set_test
    tests/hash_set_test.cpp
    )

    target_include_directories(hash_set_test
    PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(hash_set_test PRIVATE /W4)
    else()
        target_compile_options(hash_set_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME HashSetTests
    COMMAND hash_set_test
    )


    # ==============================
    # User Repository Tests
    # ==============================

    add_executable(user_repository_test
    tests/user_repository_test.cpp
    )

    target_link_libraries(user_repository_test
    PRIVATE finshield_auth
    )

    add_test(
    NAME UserRepositoryTests
    COMMAND user_repository_test
    )

    set_tests_properties(
    UserRepositoryTests
    PROPERTIES ENVIRONMENT
        "FINSHIELD_DB_NAME=finshield_auth_test_db"
    )

    # Doubly Linked List Tests
    add_executable(doubly_linked_list_test
    tests/doubly_linked_list_test.cpp
    )

    target_include_directories(doubly_linked_list_test
    PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(doubly_linked_list_test PRIVATE /W4)
    else()
        target_compile_options(doubly_linked_list_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME DoublyLinkedListTests
    COMMAND doubly_linked_list_test
    )

    # LRU Cache Tests
    add_executable(lru_cache_test
    tests/lru_cache_test.cpp
    )

    target_include_directories(lru_cache_test
    PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(lru_cache_test PRIVATE /W4)
    else()
        target_compile_options(lru_cache_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME LRUCacheTests
    COMMAND lru_cache_test
    )

    # Stack Tests
    add_executable(stack_test
    tests/stack_test.cpp
    )

    target_include_directories(stack_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(stack_test PRIVATE /W4)
    else()
        target_compile_options(stack_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME StackTests
    COMMAND stack_test
    )

    # Queue Tests
    add_executable(queue_test
    tests/queue_test.cpp
    )

    target_include_directories(queue_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(queue_test PRIVATE /W4)
    else()
        target_compile_options(queue_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME QueueTests
    COMMAND queue_test
    )

    # Priority Queue Tests
    add_executable(priority_queue_test
    tests/priority_queue_test.cpp
    )

    target_include_directories(priority_queue_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(priority_queue_test PRIVATE /W4)
    else()
        target_compile_options(priority_queue_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME PriorityQueueTests
    COMMAND priority_queue_test
    )

    # Binary Search Tree Tests
    add_executable(binary_search_tree_test
    tests/binary_search_tree_test.cpp
    )

    target_include_directories(binary_search_tree_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(binary_search_tree_test PRIVATE /W4)
    else()
        target_compile_options(binary_search_tree_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME BinarySearchTreeTests
    COMMAND binary_search_tree_test
    )

    # AVL Tree Tests
    add_executable(avl_tree_test
    tests/avl_tree_test.cpp
    )

    target_include_directories(avl_tree_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(avl_tree_test PRIVATE /W4)
    else()
        target_compile_options(avl_tree_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME AVLTreeTests
    COMMAND avl_tree_test
    )

    # Trie Tests
    add_executable(trie_test
    tests/trie_test.cpp
    )

    target_include_directories(trie_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(trie_test PRIVATE /W4)
    else()
        target_compile_options(trie_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME TrieTests
    COMMAND trie_test
    )

    # Graph Tests
    add_executable(graph_test
    tests/graph_test.cpp
    )

    target_include_directories(graph_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(graph_test PRIVATE /W4)
    else()
        target_compile_options(graph_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME GraphTests
    COMMAND graph_test
    )

    # Disjoint Set Union Tests
    add_executable(disjoint_set_union_test
    tests/disjoint_set_union_test.cpp
    )

    target_include_directories(disjoint_set_union_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
   )

    if(MSVC)
        target_compile_options(disjoint_set_union_test PRIVATE /W4)
    else()
        target_compile_options(disjoint_set_union_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME DisjointSetUnionTests
    COMMAND disjoint_set_union_test
    )

    # Segment Tree Tests
    add_executable(segment_tree_test
    tests/segment_tree_test.cpp
    )

    target_include_directories(segment_tree_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(segment_tree_test PRIVATE /W4)
    else()
        target_compile_options(segment_tree_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME SegmentTreeTests
    COMMAND segment_tree_test
    )

    # Fenwick Tree Tests
    add_executable(fenwick_tree_test
    tests/fenwick_tree_test.cpp
    )

    target_include_directories(fenwick_tree_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(fenwick_tree_test PRIVATE /W4)
    else()
        target_compile_options(fenwick_tree_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME FenwickTreeTests
    COMMAND fenwick_tree_test
    )

    # Bloom Filter Tests
    add_executable(bloom_filter_test
    tests/bloom_filter_test.cpp
    )

    target_include_directories(bloom_filter_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(bloom_filter_test PRIVATE /W4)
    else()
        target_compile_options(bloom_filter_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME BloomFilterTests
    COMMAND bloom_filter_test
    )

    # Sliding Window Tests
    add_executable(sliding_window_test
    tests/sliding_window_test.cpp
    )

    target_include_directories(sliding_window_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(sliding_window_test PRIVATE /W4)
    else()
        target_compile_options(sliding_window_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME SlidingWindowTests
    COMMAND sliding_window_test
    )

    # Monotonic Stack Tests
    add_executable(monotonic_stack_test
        tests/monotonic_stack_test.cpp
    )

    target_include_directories(monotonic_stack_test
        PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(monotonic_stack_test PRIVATE /W4)
    else()
        target_compile_options(monotonic_stack_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME MonotonicStackTests
    COMMAND monotonic_stack_test
    )

    # B+ Tree Tests
    add_executable(b_plus_tree_test
    tests/b_plus_tree_test.cpp
    )

    target_include_directories(b_plus_tree_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(b_plus_tree_test PRIVATE /W4)
    else()
        target_compile_options(b_plus_tree_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME BPlusTreeTests
    COMMAND b_plus_tree_test
    )

    # BK-Tree Tests
    add_executable(bk_tree_test
    tests/bk_tree_test.cpp
    )

    target_include_directories(bk_tree_test
    PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(bk_tree_test PRIVATE /W4)
    else()
        target_compile_options(bk_tree_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
    NAME BKTreeTests
    COMMAND bk_tree_test
    )
    
    # Count-Min Sketch Tests
    add_executable(count_min_sketch_test
        tests/count_min_sketch_test.cpp
    )

    target_include_directories(count_min_sketch_test
        PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(count_min_sketch_test PRIVATE /W4)
    else()
        target_compile_options(count_min_sketch_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
        NAME CountMinSketchTests
        COMMAND count_min_sketch_test
    )

    # HyperLogLog Tests
    add_executable(hyperloglog_test
    tests/hyperloglog_test.cpp
    )

    target_include_directories(hyperloglog_test
        PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(hyperloglog_test PRIVATE /W4)
    else()
        target_compile_options(hyperloglog_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
        NAME HyperLogLogTests
        COMMAND hyperloglog_test
    )

    # Aho-Corasick Tests
    add_executable(aho_corasick_test
        tests/aho_corasick_test.cpp
    )

    target_include_directories(aho_corasick_test
        PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(aho_corasick_test PRIVATE /W4)
    else()
        target_compile_options(aho_corasick_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
        NAME AhoCorasickTests
        COMMAND aho_corasick_test
    )

    # Running Median Tests
    add_executable(running_median_test
        tests/running_median_test.cpp
    )

    target_include_directories(running_median_test
        PRIVATE ${PROJECT_SOURCE_DIR}/include
    )

    if(MSVC)
        target_compile_options(running_median_test PRIVATE /W4)
    else()
        target_compile_options(running_median_test PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(
        NAME RunningMedianTests
        COMMAND running_median_test
    )

    # ==============================
    # Transaction Analytics Tests
    # ==============================

    add_executable(transaction_analytics_test
    tests/transaction_analytics_test.cpp
    )

    target_link_libraries(transaction_analytics_test
    PRIVATE finshield_analytics
    )

    if(MSVC)
        target_compile_options(transaction_analytics_test PRIVATE /W4)
    else()
        target_compile_options(transaction_analytics_test
        PRIVATE -Wall -Wextra -Wpedantic
    )
    endif()

    add_test(
    NAME TransactionAnalyticsTests
    COMMAND transaction_analytics_test
    )


# ==============================
# Fraud Detection Tests
# ==============================

add_executable(fraud_detection_test
    tests/fraud_detection_test.cpp
)

target_link_libraries(fraud_detection_test
    PRIVATE finshield_fraud
)

if(MSVC)
    target_compile_options(fraud_detection_test PRIVATE /W4)
else()
    target_compile_options(fraud_detection_test
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

add_test(
    NAME FraudDetectionTests
    COMMAND fraud_detection_test
)

# Fraud network tests (Milestone 32)
add_executable(fraud_network_test
    tests/fraud_network_test.cpp
)

target_link_libraries(fraud_network_test
    PRIVATE finshield_fraud
)

if(MSVC)
    target_compile_options(fraud_network_test PRIVATE /W4)
else()
    target_compile_options(fraud_network_test
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

add_test(
    NAME FraudNetworkTests
    COMMAND fraud_network_test
)

# Scam message detector tests (Milestone 32)
add_executable(scam_detector_test
    tests/scam_detector_test.cpp
)

target_link_libraries(scam_detector_test
    PRIVATE finshield_scam
)

if(MSVC)
    target_compile_options(scam_detector_test PRIVATE /W4)
else()
    target_compile_options(scam_detector_test
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

add_test(
    NAME ScamDetectorTests
    COMMAND scam_detector_test
)

# Order book and exchange rules tests (Milestone 34)
add_executable(order_book_test
    tests/order_book_test.cpp
)

target_link_libraries(order_book_test
    PRIVATE finshield_exchange_core
)

if(MSVC)
    target_compile_options(order_book_test PRIVATE /W4)
else()
    target_compile_options(order_book_test
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

add_test(
    NAME OrderBookTests
    COMMAND order_book_test
)

add_executable(surveillance_test
    tests/surveillance_test.cpp
)

target_link_libraries(surveillance_test
    PRIVATE finshield_surveillance
)

if(MSVC)
    target_compile_options(surveillance_test PRIVATE /W4)
else()
    target_compile_options(surveillance_test
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

add_test(
    NAME SurveillanceTests
    COMMAND surveillance_test
)

add_executable(investor_test
    tests/investor_test.cpp
)

target_link_libraries(investor_test
    PRIVATE finshield_investor
)

if(MSVC)
    target_compile_options(investor_test PRIVATE /W4)
else()
    target_compile_options(investor_test
        PRIVATE -Wall -Wextra -Wpedantic
    )
endif()

add_test(
    NAME InvestorTests
    COMMAND investor_test
)

    # ==============================
    # Payment Database Tests (Milestone 31)
    # ==============================

    add_executable(payment_database_test
        tests/payment_database_test.cpp
    )

    target_link_libraries(payment_database_test
        PRIVATE
            finshield_database
            Threads::Threads
    )

    if(MSVC)
        target_compile_options(payment_database_test PRIVATE /W4)
    else()
        target_compile_options(payment_database_test
            PRIVATE -Wall -Wextra -Wpedantic
        )
    endif()

    add_test(
        NAME PaymentDatabaseTests
        COMMAND payment_database_test
    )

    set_tests_properties(
        PaymentDatabaseTests
        PROPERTIES ENVIRONMENT
            "FINSHIELD_DB_NAME=finshield_payment_test_db"
    )

    # ==============================
    # Stock Exchange Service Tests (Milestone 34)
    # ==============================

    add_executable(exchange_service_test
        tests/exchange_service_test.cpp
    )

    target_link_libraries(exchange_service_test
        PRIVATE
            finshield_exchange
            finshield_auth
            Threads::Threads
    )

    if(MSVC)
        target_compile_options(exchange_service_test PRIVATE /W4)
    else()
        target_compile_options(exchange_service_test
            PRIVATE -Wall -Wextra -Wpedantic
        )
    endif()

    add_test(
        NAME ExchangeServiceTests
        COMMAND exchange_service_test
    )

    set_tests_properties(
        ExchangeServiceTests
        PROPERTIES ENVIRONMENT
            "FINSHIELD_DB_NAME=finshield_auth_test_db"
    )

    # ==============================
    # REST API Integration Tests
    # ==============================

    if(WIN32)

        find_program(
        FINSHIELD_POWERSHELL_EXECUTABLE
        NAMES pwsh powershell
        )

        if(NOT FINSHIELD_POWERSHELL_EXECUTABLE)
        message(FATAL_ERROR
            "PowerShell is required for API integration tests."
        )
        endif()

        add_test(
        NAME FinShieldApiIntegrationTests
        COMMAND
            "${FINSHIELD_POWERSHELL_EXECUTABLE}"
            -NoProfile
            -NonInteractive
            -ExecutionPolicy Bypass
            -File "${PROJECT_SOURCE_DIR}/tests/api_integration_test.ps1"
            -ServerPath "$<TARGET_FILE:finshield_api>"
            -AdminBootstrapPath "$<TARGET_FILE:finshield_admin_bootstrap>"
        )

        set_tests_properties(
        FinShieldApiIntegrationTests
        PROPERTIES TIMEOUT 180
        )

    endif()


# Link Fraud Detection Engine with API
target_link_libraries(finshield_api
    PRIVATE
    finshield_fraud
)

endif()