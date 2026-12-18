# Fetches and exposes official Maven Central Prefab AARs for Android NDK builds:
#   - ShadowHook 2.0.1 (MIT)      — arm64-v8a (ARM inline hook + lazy dlopen monitor)
#   - ByteHook 1.1.2 (MIT)        — arm64-v8a, x86_64 (PLT hook)
#   - LSPlant standalone 6.4 (LGPL-3.0) — arm64-v8a, x86_64 (ART hook, stl=none)
#
# When built via Android Gradle Plugin with `buildFeatures { prefab true }`,
# standard `find_package(... CONFIG)` succeeds first and no download is performed.

include_guard(GLOBAL)

set(DAINSLEIF_SHADOWHOOK_VERSION "2.0.1" CACHE STRING "ShadowHook Maven version")
set(DAINSLEIF_BYTEHOOK_VERSION "1.1.2" CACHE STRING "ByteHook Maven version")
set(DAINSLEIF_LSPLANT_VERSION "6.4" CACHE STRING "LSPlant standalone Maven version")

option(DAINSLEIF_FETCH_ANDROID_PREFAB
    "Automatically download Maven Central Prefab AARs when building with Android NDK without Gradle Prefab"
    ON)

set(DAINSLEIF_PREFAB_CACHE_DIR "${CMAKE_BINARY_DIR}/_prefab_cache"
    CACHE PATH "Directory where downloaded Android Prefab AARs are extracted")

function(_dainsleif_import_prefab_aar PACKAGE_NAME TARGET_NAME MAVEN_URL MODULE_NAME)
    set(AAR_PATH "${DAINSLEIF_PREFAB_CACHE_DIR}/${PACKAGE_NAME}.aar")
    set(EXTRACT_DIR "${DAINSLEIF_PREFAB_CACHE_DIR}/${PACKAGE_NAME}")
    set(LIB_PATH "${EXTRACT_DIR}/prefab/modules/${MODULE_NAME}/libs/android.${ANDROID_ABI}/lib${MODULE_NAME}.so")
    set(INC_DIR "${EXTRACT_DIR}/prefab/modules/${MODULE_NAME}/include")

    if(NOT EXISTS "${INC_DIR}")
        file(MAKE_DIRECTORY "${DAINSLEIF_PREFAB_CACHE_DIR}")
        if(NOT EXISTS "${AAR_PATH}")
            message(STATUS "[Dainsleif] Downloading ${PACKAGE_NAME} Prefab AAR from ${MAVEN_URL}")
            file(DOWNLOAD "${MAVEN_URL}" "${AAR_PATH}"
                STATUS DOWNLOAD_STATUS
                TLS_VERIFY ON)
            list(GET DOWNLOAD_STATUS 0 STATUS_CODE)
            if(NOT STATUS_CODE EQUAL 0)
                list(GET DOWNLOAD_STATUS 1 STATUS_MSG)
                message(WARNING "[Dainsleif] Failed to download ${PACKAGE_NAME}: ${STATUS_MSG}")
                set(DAINSLEIF_HAS_${PACKAGE_NAME} FALSE PARENT_SCOPE)
                return()
            endif()
        endif()
        file(MAKE_DIRECTORY "${EXTRACT_DIR}")
        file(ARCHIVE_EXTRACT INPUT "${AAR_PATH}" DESTINATION "${EXTRACT_DIR}")
    endif()

    if(EXISTS "${LIB_PATH}" AND EXISTS "${INC_DIR}")
        add_library(${TARGET_NAME} SHARED IMPORTED GLOBAL)
        set_target_properties(${TARGET_NAME} PROPERTIES
            IMPORTED_LOCATION "${LIB_PATH}"
            INTERFACE_INCLUDE_DIRECTORIES "${INC_DIR}"
        )
        set(DAINSLEIF_HAS_${PACKAGE_NAME} TRUE PARENT_SCOPE)
        message(STATUS "[Dainsleif] Imported ${TARGET_NAME} for ABI ${ANDROID_ABI} from ${LIB_PATH}")
    else()
        message(STATUS "[Dainsleif] ${PACKAGE_NAME} does not provide ABI ${ANDROID_ABI}; enabling graceful fallback")
        set(DAINSLEIF_HAS_${PACKAGE_NAME} FALSE PARENT_SCOPE)
    endif()
endfunction()

function(dainsleif_resolve_android_deps)
    if(NOT ANDROID)
        return()
    endif()

    # 1. ShadowHook (arm64-v8a / armeabi-v7a only; gracefully omitted on x86_64)
    find_package(shadowhook QUIET CONFIG)
    if(TARGET shadowhook::shadowhook)
        set(DAINSLEIF_HAVE_SHADOWHOOK TRUE PARENT_SCOPE)
    elseif(DAINSLEIF_FETCH_ANDROID_PREFAB)
        _dainsleif_import_prefab_aar(
            SHADOWHOOK
            shadowhook::shadowhook
            "https://repo1.maven.org/maven2/com/bytedance/android/shadowhook/${DAINSLEIF_SHADOWHOOK_VERSION}/shadowhook-${DAINSLEIF_SHADOWHOOK_VERSION}.aar"
            shadowhook
        )
        set(DAINSLEIF_HAVE_SHADOWHOOK ${DAINSLEIF_HAS_SHADOWHOOK} PARENT_SCOPE)
    else()
        set(DAINSLEIF_HAVE_SHADOWHOOK FALSE PARENT_SCOPE)
    endif()

    # 2. ByteHook (arm64-v8a + x86_64)
    find_package(bytehook QUIET CONFIG)
    if(TARGET bytehook::bytehook)
        set(DAINSLEIF_HAVE_BYTEHOOK TRUE PARENT_SCOPE)
    elseif(DAINSLEIF_FETCH_ANDROID_PREFAB)
        _dainsleif_import_prefab_aar(
            BYTEHOOK
            bytehook::bytehook
            "https://repo1.maven.org/maven2/com/bytedance/bytehook/${DAINSLEIF_BYTEHOOK_VERSION}/bytehook-${DAINSLEIF_BYTEHOOK_VERSION}.aar"
            bytehook
        )
        set(DAINSLEIF_HAVE_BYTEHOOK ${DAINSLEIF_HAS_BYTEHOOK} PARENT_SCOPE)
    else()
        set(DAINSLEIF_HAVE_BYTEHOOK FALSE PARENT_SCOPE)
    endif()

    # 3. LSPlant standalone (arm64-v8a + x86_64, stl=none)
    find_package(lsplant QUIET CONFIG)
    if(TARGET lsplant::lsplant)
        set(DAINSLEIF_HAVE_LSPLANT TRUE PARENT_SCOPE)
    elseif(DAINSLEIF_FETCH_ANDROID_PREFAB)
        _dainsleif_import_prefab_aar(
            LSPLANT
            lsplant::lsplant
            "https://repo1.maven.org/maven2/org/lsposed/lsplant/lsplant-standalone/${DAINSLEIF_LSPLANT_VERSION}/lsplant-standalone-${DAINSLEIF_LSPLANT_VERSION}.aar"
            lsplant
        )
        set(DAINSLEIF_HAVE_LSPLANT ${DAINSLEIF_HAS_LSPLANT} PARENT_SCOPE)
    else()
        set(DAINSLEIF_HAVE_LSPLANT FALSE PARENT_SCOPE)
    endif()
endfunction()
