cmake_minimum_required(VERSION 3.16)
project(soem_shim C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_library(soem_shim STATIC
    src/soem_shim.c
    vendor/soem/soem/ethercatbase.c
    vendor/soem/soem/ethercatcoe.c
    vendor/soem/soem/ethercatconfig.c
    vendor/soem/soem/ethercatdc.c
    vendor/soem/soem/ethercateoe.c
    vendor/soem/soem/ethercatfoe.c
    vendor/soem/soem/ethercatmain.c
    vendor/soem/soem/ethercatprint.c
    vendor/soem/soem/ethercatsoe.c
    vendor/soem/osal/linux/osal.c
    vendor/soem/oshw/linux/nicdrv.c
    vendor/soem/oshw/linux/oshw.c
)

target_include_directories(soem_shim PUBLIC
    src
    vendor/soem/soem
    vendor/soem/osal
    vendor/soem/osal/linux
    vendor/soem/oshw/linux
)

set(MECH_ARCH_FLAGS "")
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    # Intel Atom Goldmont (Karbon 300 x7-E3950) / Bay Trail safe ISA gate (0 AVX/AVX2/BMI/FMA/LZCNT)
    set(MECH_ARCH_FLAGS
        -march=goldmont
        -mno-avx
        -mno-avx2
        -mno-bmi
        -mno-bmi2
        -mno-fma
        -mno-lzcnt
    )
endif()

target_compile_options(soem_shim PRIVATE
    -O2
    ${MECH_ARCH_FLAGS}
    -Wall
    -Wno-unused-result
    -Wno-stringop-truncation
)
