# Copyright (C) 2026 UnionTech Software Technology Co., Ltd.
# SPDX-License-Identifier: GPL-2.0-or-later
find_package(Qt6 REQUIRED COMPONENTS Test Network)

add_executable(test_ddeseatdcontrol
    tst_ddeseatdcontrol.cpp
    ${CMAKE_SOURCE_DIR}/src/daemon/DdeSeatdControl.cpp
    ${CMAKE_SOURCE_DIR}/src/daemon/DdeSeatdControl.h
)

target_include_directories(test_ddeseatdcontrol PRIVATE
    ${CMAKE_SOURCE_DIR}/src/daemon
)

target_link_libraries(test_ddeseatdcontrol PRIVATE
    Qt6::Test
    Qt6::Network
)

add_test(NAME test_ddeseatdcontrol COMMAND test_ddeseatdcontrol)
