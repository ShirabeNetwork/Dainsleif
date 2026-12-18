// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Structured thread-safe logger

#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

#include "core/common/export.hpp"

namespace dainsleif {

enum class LogLevel : uint8_t {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Off = 5,
};

struct DAINSLEIF_API LogRecord {
    LogLevel level = LogLevel::Info;
    std::string component;
    std::string message;
    uint64_t timestamp_ms = 0;
};

using LogSink = std::function<void(const LogRecord&)>;

class DAINSLEIF_API Logger {
public:
    static Logger& Instance();

    void SetMinLevel(LogLevel level) noexcept;
    [[nodiscard]] LogLevel MinLevel() const noexcept;

    void SetSink(LogSink sink);
    void ResetDefaultSink();

    void Log(LogLevel level, std::string_view component, std::string_view message);

    void Trace(std::string_view component, std::string_view message) {
        Log(LogLevel::Trace, component, message);
    }
    void Debug(std::string_view component, std::string_view message) {
        Log(LogLevel::Debug, component, message);
    }
    void Info(std::string_view component, std::string_view message) {
        Log(LogLevel::Info, component, message);
    }
    void Warn(std::string_view component, std::string_view message) {
        Log(LogLevel::Warn, component, message);
    }
    void Error(std::string_view component, std::string_view message) {
        Log(LogLevel::Error, component, message);
    }

private:
    Logger();
    ~Logger() = default;

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;
};

DAINSLEIF_API const char* LogLevelToString(LogLevel level) noexcept;

}  // namespace dainsleif
