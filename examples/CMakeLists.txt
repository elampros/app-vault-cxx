add_executable(kv_demo kv_demo.cpp)
target_link_libraries(kv_demo PRIVATE vault)

add_executable(vault_probe vault_probe.cpp)
target_link_libraries(vault_probe PRIVATE vault)
