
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