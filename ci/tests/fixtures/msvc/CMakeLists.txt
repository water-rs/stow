cmake_minimum_required(VERSION 3.15)
project(stow_probe LANGUAGES C)
add_library(probe OBJECT probe.c)
file(WRITE "${CMAKE_BINARY_DIR}/generator" "${CMAKE_GENERATOR}")
# The host may use just the path. The sandbox also spells out the
# installation version. Compare both resolved values.
string(REGEX REPLACE ",version=[0-9.]+$" "" instance "${CMAKE_GENERATOR_INSTANCE}")
if(NOT instance OR NOT CMAKE_VS_VERSION_BUILD_NUMBER)
    message(FATAL_ERROR "Visual Studio instance or installation version missing")
endif()
file(WRITE "${CMAKE_BINARY_DIR}/instance" "${instance},version=${CMAKE_VS_VERSION_BUILD_NUMBER}")
file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/$<CONFIG>-object" CONTENT "$<TARGET_OBJECTS:probe>")
