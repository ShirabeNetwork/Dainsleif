// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Structured thread-safe logger implementation

#include "core/logging/logger.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>

#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace dainsleif {

namespace {

struct LoggerState {
    std::mutex mu;
    std::atomic<LogLevel> min_level{LogLevel::Info};
    LogSink custom_sink;
};

LoggerState& GetState() {
    static LoggerState state;
    return state;
}

uint64_t NowMillis() noexcept {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

void DefaultEmit(const LogRecord& rec) {
#if defined(__ANDROID__)
    int prio = ANDROID_LOG_INFO;
    switch (rec.level) {
        case LogLevel::Trace: prio = ANDROID_LOG_VERBOSE; break;
        case LogLevel::Debug: prio = ANDROID_LOG_DEBUG; break;
        case LogLevel::Info:  prio = ANDROID_LOG_INFO; break;
        case LogLevel::Warn:  prio = ANDROID_LOG_WARN; break;
        case LogLevel::Error: prio = ANDROID_LOG_ERROR; break;
        case LogLevel::Off:   return;
    }
    __android_log_print(prio, "Dainsleif", "[%s] %s",
                        rec.component.c_str(), rec.message.c_str());
#else
    std::fprintf(stderr, "[Dainsleif][%s][%s] %s\n",
                 LogLevelToString(rec.level),
                 rec.component.c_str(),
                 rec.message.c_str());
#endif
}

}  // namespace

const char* ErrorCodeToString(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Ok: return "Ok";
        case ErrorCode::InvalidArgument: return "InvalidArgument";
        case ErrorCode::InvalidConfig: return "InvalidConfig";
        case ErrorCode::SecurityPolicyViolation: return "SecurityPolicyViolation";
        case ErrorCode::InvalidState: return "InvalidState";
        case ErrorCode::AlreadyInitialized: return "AlreadyInitialized";
        case ErrorCode::NotInitialized: return "NotInitialized";
        case ErrorCode::NotSupported: return "NotSupported";
        case ErrorCode::EngineUnavailable: return "EngineUnavailable";
        case ErrorCode::HookFailed: return "HookFailed";
        case ErrorCode::SymbolNotFound: return "SymbolNotFound";
        case ErrorCode::IoError: return "IoError";
        case ErrorCode::ProtocolError: return "ProtocolError";
        case ErrorCode::SizeLimitExceeded: return "SizeLimitExceeded";
        case ErrorCode::InternalError: return "InternalError";
    }
    return "Unknown";
}

const char* LogLevelToString(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::Trace: return "TRACE";
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info:  return "INFO";
        case LogLevel::Warn:  return "WARN";
        case LogLevel::Error: return "ERROR";
        case LogLevel::Off:   return "OFF";
    }
    return "UNKNOWN";
}

Logger::Logger() = default;

Logger& Logger::Instance() {
    static Logger instance;
    return instance;
}

void Logger::SetMinLevel(LogLevel level) noexcept {
    GetState().min_level.store(level, std::memory_order_relaxed);
}

LogLevel Logger::MinLevel() const noexcept {
    return GetState().min_level.load(std::memory_order_relaxed);
}

void Logger::SetSink(LogSink sink) {
    auto& s = GetState();
    std::lock_guard<std::mutex> lock(s.mu);
    s.custom_sink = std::move(sink);
}

void Logger::ResetDefaultSink() {
    auto& s = GetState();
    std::lock_guard<std::mutex> lock(s.mu);
    s.custom_sink = nullptr;
}

void Logger::Log(LogLevel level, std::string_view component, std::string_view message) {
    auto& s = GetState();
    if (level == LogLevel::Off ||
        static_cast<uint8_t>(level) <
            static_cast<uint8_t>(s.min_level.load(std::memory_order_relaxed))) {
        return;
    }

    LogRecord rec;
    rec.level = level;
    rec.component = std::string(component);
    rec.message = std::string(message);
    rec.timestamp_ms = NowMillis();

    LogSink sink_copy;
    {
        std::lock_guard<std::mutex> lock(s.mu);
        sink_copy = s.custom_sink;
    }

    if (sink_copy) {
        sink_copy(rec);
    } else {
        DefaultEmit(rec);
    }
}

}  // namespace dainsleif
