find_package(Qt6 REQUIRED COMPONENTS Test)

add_executable(tst_dasessionclient
    tst_dasessionclient.cpp
    ../src/daemon/DASessionClient.cpp
    ../src/daemon/DASessionClient.h
)
target_include_directories(tst_dasessionclient PRIVATE ../src/daemon)
target_link_libraries(tst_dasessionclient PRIVATE Qt6::Core Qt6::DBus Qt6::Test)
add_test(NAME dasessionclient COMMAND tst_dasessionclient)
set_tests_properties(dasessionclient PROPERTIES TIMEOUT 30)
