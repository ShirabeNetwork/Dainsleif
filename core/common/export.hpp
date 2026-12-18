// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Standalone Android TLS Trust-Policy Testing Toolkit

#pragma once

#if defined(__GNUC__) || defined(__clang__)
#define DAINSLEIF_API __attribute__((visibility("default")))
#else
#define DAINSLEIF_API
#endif

namespace dainsleif {

inline constexpr const char* kVersionString = "0.1.0";

enum class ErrorCode {
    Ok = 0,
    InvalidArgument,
    InvalidConfig,
    SecurityPolicyViolation,
    InvalidState,
    AlreadyInitialized,
    NotInitialized,
    NotSupported,
    EngineUnavailable,
    HookFailed,
    SymbolNotFound,
    IoError,
    ProtocolError,
    SizeLimitExceeded,
    InternalError,
};

DAINSLEIF_API const char* ErrorCodeToString(ErrorCode code) noexcept;

struct DAINSLEIF_API Status {
    ErrorCode code = ErrorCode::Ok;
    const char* detail = "";

    [[nodiscard]] constexpr bool ok() const noexcept { return code == ErrorCode::Ok; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return ok(); }

    static constexpr Status Ok() noexcept { return {ErrorCode::Ok, ""}; }
    static constexpr Status Error(ErrorCode c, const char* msg = "") noexcept {
        return {c, msg ? msg : ""};
    }
};

}  // namespace dainsleif
