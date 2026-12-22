# DiE Helper (fork addition): sources and data of the Helper panel.
# Included from src/gui/diegui.cmake.
#
# No include_directories() here on purpose: it would change the compile command of every file in
# the die target and force a near-full rebuild. src/gui is already on the include path, so the
# rest of the GUI includes these headers as "helper/xxx.h".

set(HELPER_SOURCES
    ${CMAKE_CURRENT_LIST_DIR}/helperevidence.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperevidence.h
    ${CMAKE_CURRENT_LIST_DIR}/helperpackingview.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperpackingview.h
    ${CMAKE_CURRENT_LIST_DIR}/helpersectionmap.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpersectionmap.h
    ${CMAKE_CURRENT_LIST_DIR}/helperactions.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperactions.h
    ${CMAKE_CURRENT_LIST_DIR}/helperassistant.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperassistant.h
    ${CMAKE_CURRENT_LIST_DIR}/helperassistantpanel.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperassistantpanel.h
    ${CMAKE_CURRENT_LIST_DIR}/helperscan.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperscan.h
    ${CMAKE_CURRENT_LIST_DIR}/helperprogress.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperprogress.h
    ${CMAKE_CURRENT_LIST_DIR}/helperdetailsview.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperdetailsview.h
    ${CMAKE_CURRENT_LIST_DIR}/helperlibsigs.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperlibsigs.h
    ${CMAKE_CURRENT_LIST_DIR}/helpermsvcsigs.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpermsvcsigs.h
    ${CMAKE_CURRENT_LIST_DIR}/helperstrings.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperstrings.h
    ${CMAKE_CURRENT_LIST_DIR}/helperemulator.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperemulator.h
    ${CMAKE_CURRENT_LIST_DIR}/helperannotate.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperannotate.h
    ${CMAKE_CURRENT_LIST_DIR}/helperapihash.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperapihash.h
    ${CMAKE_CURRENT_LIST_DIR}/helperil.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperil.h
    ${CMAKE_CURRENT_LIST_DIR}/helpernetchecks.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpernetchecks.h
    ${CMAKE_CURRENT_LIST_DIR}/helpernetinfo.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpernetinfo.h
    ${CMAKE_CURRENT_LIST_DIR}/helperpeimage.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperpeimage.h
    ${CMAKE_CURRENT_LIST_DIR}/helpercil.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpercil.h
    ${CMAKE_CURRENT_LIST_DIR}/helperelf.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperelf.h
    ${CMAKE_CURRENT_LIST_DIR}/helpercodechecks.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpercodechecks.h
    ${CMAKE_CURRENT_LIST_DIR}/helperfiles.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperfiles.h
    ${CMAKE_CURRENT_LIST_DIR}/helperpayload.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperpayload.h
    ${CMAKE_CURRENT_LIST_DIR}/helperwrapper.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperwrapper.h
    ${CMAKE_CURRENT_LIST_DIR}/helperautoit.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperautoit.h
    ${CMAKE_CURRENT_LIST_DIR}/helperheadless.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperheadless.h
    ${CMAKE_CURRENT_LIST_DIR}/helperhiddenimports.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperhiddenimports.h
    ${CMAKE_CURRENT_LIST_DIR}/helperreadablecopy.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperreadablecopy.h
    ${CMAKE_CURRENT_LIST_DIR}/helperstubdecrypt.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperstubdecrypt.h
    ${CMAKE_CURRENT_LIST_DIR}/helperyara.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperyara.h
    ${CMAKE_CURRENT_LIST_DIR}/helpernetmeta.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpernetmeta.h
    ${CMAKE_CURRENT_LIST_DIR}/helpernetclean.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpernetclean.h
    ${CMAKE_CURRENT_LIST_DIR}/helperdecompressor.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperdecompressor.h
    ${CMAKE_CURRENT_LIST_DIR}/helperrebuild.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperrebuild.h
    ${CMAKE_CURRENT_LIST_DIR}/helperoepfinder.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperoepfinder.h
    ${CMAKE_CURRENT_LIST_DIR}/helperreport.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperreport.h
    ${CMAKE_CURRENT_LIST_DIR}/helpersignaturemaker.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpersignaturemaker.h
    ${CMAKE_CURRENT_LIST_DIR}/helperbatch.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperbatch.h
    ${CMAKE_CURRENT_LIST_DIR}/helperupx.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperupx.h
    ${CMAKE_CURRENT_LIST_DIR}/helperunpacker.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperunpacker.h
    ${CMAKE_CURRENT_LIST_DIR}/helperpesurgery.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperpesurgery.h
    ${CMAKE_CURRENT_LIST_DIR}/helperverdict.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperverdict.h
    ${CMAKE_CURRENT_LIST_DIR}/helperhints.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperhints.h
    ${CMAKE_CURRENT_LIST_DIR}/helperoptionswidget.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helperoptionswidget.h
    ${CMAKE_CURRENT_LIST_DIR}/helpersettings.cpp
    ${CMAKE_CURRENT_LIST_DIR}/helpersettings.h
)

# hints.json lives at the repo top level (helper/), next to db_custom/, outside every submodule.
# Installed as $data/helper/hints.json (= <exe dir>/helper/hints.json on Windows).
if(DEFINED X_RESOURCES)
    install(FILES "${CMAKE_SOURCE_DIR}/helper/hints.json" DESTINATION "${X_RESOURCES}/helper" OPTIONAL)
    # The user's own signatures: top-level db_custom/ -> $data/db_custom, which is DiE's default
    # custom database path (Options -> Scan). Installed after the submodule's db_custom, same folder;
    # nothing here is ever overwritten by replacing the official db/.
    install(DIRECTORY "${CMAKE_SOURCE_DIR}/db_custom/" DESTINATION "${X_RESOURCES}/db_custom" OPTIONAL
            PATTERN "README.md" EXCLUDE)
    # DiE-Helper is MIT like Detect It Easy (LICENSE, installed as LICENSE.txt by src/gui); Sextant's
    # Apache-2.0 license goes next to it
    install(DIRECTORY "${CMAKE_SOURCE_DIR}/LICENSES/" DESTINATION "${X_RESOURCES}/LICENSES" OPTIONAL)
endif()
