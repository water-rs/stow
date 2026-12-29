# A generator explicitly selected with -G ignores the generator environment.
# Resolve the same installation even when Setup cannot enumerate in the sandbox.
if(CMAKE_GENERATOR MATCHES "^Visual Studio {{ major }} " AND NOT CMAKE_GENERATOR_INSTANCE)
    set(CMAKE_GENERATOR_INSTANCE [==[{{ root }},version={{ version }}]==])
    set(CMAKE_GENERATOR_INSTANCE "${CMAKE_GENERATOR_INSTANCE}" CACHE INTERNAL "Visual Studio instance" FORCE)
endif()
