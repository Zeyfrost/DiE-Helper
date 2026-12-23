set(CMAKE_AUTOMOC ON)
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(WIN32)
    add_definitions(-DNOMINMAX)
endif()

if(MSVC)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS _SCL_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_DEPRECATE)
    add_compile_options(/FS)
    add_compile_options($<$<CONFIG:Debug>:/Z7> $<$<CONFIG:RelWithDebInfo>:/Z7>)
endif()

# Adds the xjs* sources to XPDF and defines USE_PDFJSEMUL (see xpdf.cmake)
option(WITH_PDFJSEMUL "Use PDF JavaScript emulator" ON)
add_definitions(-DUSE_XSIMD)

include(${CMAKE_SOURCE_DIR}/dep/die_script/die_script.cmake)
include(${CMAKE_SOURCE_DIR}/dep/XOptions/xoptions.cmake)
include(${CMAKE_SOURCE_DIR}/dep/XEntropyWidget/entropyprocess.cmake)
include(${CMAKE_SOURCE_DIR}/dep/XFileInfo/xfileinfo.cmake)
include(${CMAKE_SOURCE_DIR}/dep/XScanEngine/xscanengineconsole.cmake)

if(UNIX AND NOT APPLE)
    include(GNUInstallDirs)
endif()

# [Helper] diec --helper: the analysis of the Packing tab
include(${CMAKE_CURRENT_SOURCE_DIR}/../gui/helper/helperanalysis.cmake)
option(WITH_YARA "Use Yara" ON)

set(DIEC_SOURCES
    ${HELPER_ANALYSIS_SOURCES}
    ${DIE_SCRIPT_SOURCES}
    ${XOPTIONS_SOURCES}
    ${ENTROPYPROCESS_SOURCES}
    ${XFILEINFO_SOURCES}
    ${XSCANENGINECONSOLE_SOURCES}
    main_console.cpp
)

if(WIN32 AND EXISTS "${X_WINDOWS_RESOURCE_RC_IN}")
    set(X_ORIGINAL_FILENAME "diec")
    configure_file("${X_WINDOWS_RESOURCE_RC_IN}"
                   "${CMAKE_CURRENT_BINARY_DIR}/resource_diec.rc" @ONLY)
    configure_file("${X_RESOURCE_DIR}/windows/windows.manifest.xml"
                   "${CMAKE_CURRENT_BINARY_DIR}/windows.manifest.xml" COPYONLY)
    list(APPEND DIEC_SOURCES "${CMAKE_CURRENT_BINARY_DIR}/resource_diec.rc")
endif()

add_executable(diec ${DIEC_SOURCES})

if(MSVC)
    target_link_options(diec PRIVATE /MANIFEST:NO)
endif()

target_include_directories(diec PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(diec PRIVATE
    die_updater_qt
    xsimd
    capstone  # [Helper] as die: the analysis needs the instruction groups capstone_x86 leaves out
    Qt${DIE_QT_MAJOR}::Core
    Qt${DIE_QT_MAJOR}::Concurrent
)

# [Helper] The verdict has a QColor. Linking Qt::Gui would define QT_GUI_LIB, and the format classes would then want
# widgets: take only its headers and its library.
find_package(Qt${DIE_QT_MAJOR} REQUIRED COMPONENTS Gui)
target_include_directories(diec PRIVATE $<TARGET_PROPERTY:Qt${DIE_QT_MAJOR}::Gui,INTERFACE_INCLUDE_DIRECTORIES>)
target_link_libraries(diec PRIVATE $<TARGET_LINKER_FILE:Qt${DIE_QT_MAJOR}::Gui>)

# [Helper] YARA for helperyara.cpp only, so diec's other files are compiled as before
if(WITH_YARA)
    set_source_files_properties(${CMAKE_CURRENT_SOURCE_DIR}/../gui/helper/helperyara.cpp PROPERTIES
        COMPILE_DEFINITIONS USE_YARA
        INCLUDE_DIRECTORIES "${CMAKE_SOURCE_DIR}/dep/XYara/3rdparty/yara/src/include")
    target_link_libraries(diec PRIVATE yara)
endif()

if(TARGET die_update)
    add_dependencies(diec die_update)
    add_custom_command(TARGET diec POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "$<TARGET_FILE:die_update>"
            "$<TARGET_FILE_DIR:diec>/$<TARGET_FILE_NAME:die_update>"
        VERBATIM)
endif()

if(DIE_QT_MAJOR EQUAL 5)
    target_link_libraries(diec PRIVATE Qt5::Script)
elseif(DIE_QT_MAJOR GREATER_EQUAL 6)
    target_link_libraries(diec PRIVATE Qt${DIE_QT_MAJOR}::Qml)
endif()

if(WIN32)
    target_link_libraries(diec PRIVATE Wintrust Crypt32)
endif()

if(TARGET die_translations)
    add_dependencies(diec die_translations)
endif()

if(UNIX AND NOT APPLE)
    install(TARGETS diec RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
else()
    install(TARGETS diec RUNTIME DESTINATION ".")
endif()
