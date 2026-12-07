cmake_minimum_required(VERSION 3.16)
project(KestrelEngine VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include_directories(include)

find_package(OpenSSL REQUIRED)

set(ENGINE_SOURCES
    src/HashUtil.cpp
    src/SignatureDatabase.cpp
    src/FileWalker.cpp
    src/ScanEngine.cpp
)

add_library(kestrel_core STATIC ${ENGINE_SOURCES})
target_link_libraries(kestrel_core PUBLIC OpenSSL::Crypto ${CMAKE_DL_LIBS})

add_executable(kestrel-scan src/main.cpp)
target_link_libraries(kestrel-scan PRIVATE kestrel_core)

enable_testing()
add_executable(kestrel_tests ../tests/cpp/test_main.cpp)
target_link_libraries(kestrel_tests PRIVATE kestrel_core)
add_test(NAME CoreTests COMMAND kestrel_tests)
