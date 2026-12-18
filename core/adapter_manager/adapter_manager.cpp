// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Adapter Manager fail-safe implementation

#include "core/adapter_manager/adapter_manager.hpp"

#include <algorithm>
#include <exception>

#include "core/logging/logger.hpp"

namespace dainsleif {

const char* AdapterTierToString(AdapterTier tier) noexcept {
    switch (tier) {
        case AdapterTier::Tier1: return "Tier1";
        case AdapterTier::Tier2: return "Tier2";
    }
    return "Unknown";
}

AdapterManager::~AdapterManager() {
    DeactivateAll();
}

Status AdapterManager::RegisterAdapter(std::unique_ptr<IAdapter> adapter) {
    if (!adapter || adapter->Name().empty()) {
        return Status::Error(ErrorCode::InvalidArgument, "adapter and name must be non-empty");
    }
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& entry : entries_) {
        if (entry.adapter->Name() == adapter->Name()) {
            return Status::Error(ErrorCode::InvalidArgument, "duplicate adapter name");
        }
    }
    entries_.push_back(Entry{std::move(adapter), false});
    return Status::Ok();
}

AdapterActivationSummary AdapterManager::ActivateAll(const AdapterContext& ctx) {
    AdapterActivationSummary summary;
    std::lock_guard<std::mutex> lock(mu_);

    // Build deterministic activation order: Tier1 before Tier2, then lower Priority first.
    std::vector<size_t> indices(entries_.size());
    for (size_t i = 0; i < entries_.size(); ++i) {
        indices[i] = i;
    }
    std::stable_sort(indices.begin(), indices.end(), [&](size_t a, size_t b) {
        const auto& ea = entries_[a].adapter;
        const auto& eb = entries_[b].adapter;
        if (ea->Tier() != eb->Tier()) {
            return static_cast<uint8_t>(ea->Tier()) < static_cast<uint8_t>(eb->Tier());
        }
        return ea->Priority() < eb->Priority();
    });

    for (size_t idx : indices) {
        Entry& entry = entries_[idx];
        const std::string name(entry.adapter->Name());

        if (entry.active) {
            ++summary.active;
            continue;
        }

        if (entry.adapter->Tier() == AdapterTier::Tier2 &&
            !ctx.target_policy.enable_tier2_adapters) {
            ++summary.skipped;
            if (ctx.diagnostics) {
                ctx.diagnostics->UpdateComponentHealth(
                    name, ComponentHealth::Skipped, "Tier 2 adapters disabled by policy");
            }
            continue;
        }

        bool applicable = false;
        try {
            applicable = entry.adapter->IsApplicable(ctx);
        } catch (const std::exception& ex) {
            Logger::Instance().Warn(name, std::string("IsApplicable threw exception: ") + ex.what());
            ++summary.degraded;
            if (ctx.diagnostics) {
                ctx.diagnostics->UpdateComponentHealth(
                    name, ComponentHealth::Degraded, "probe threw exception");
                ctx.diagnostics->RecordEvent(name, ErrorCode::InternalError, ex.what());
            }
            continue;
        } catch (...) {
            Logger::Instance().Warn(name, "IsApplicable threw unknown exception; isolating");
            ++summary.degraded;
            if (ctx.diagnostics) {
                ctx.diagnostics->UpdateComponentHealth(
                    name, ComponentHealth::Degraded, "probe threw unknown exception");
                ctx.diagnostics->RecordEvent(name, ErrorCode::InternalError, "unknown exception");
            }
            continue;
        }

        if (!applicable) {
            ++summary.skipped;
            if (ctx.diagnostics) {
                ctx.diagnostics->UpdateComponentHealth(
                    name, ComponentHealth::Skipped, "backend not applicable in process");
            }
            continue;
        }

        ++summary.attempted;
        Status st = Status::Ok();
        try {
            st = entry.adapter->Activate(ctx);
        } catch (const std::exception& ex) {
            st = Status::Error(ErrorCode::InternalError, "exception during adapter Activate");
            Logger::Instance().Error(name, std::string("Activate exception isolated: ") + ex.what());
            if (ctx.diagnostics) {
                ctx.diagnostics->RecordEvent(name, ErrorCode::InternalError, ex.what());
            }
        } catch (...) {
            st = Status::Error(ErrorCode::InternalError, "unknown exception during Activate");
            Logger::Instance().Error(name, "Activate unknown exception isolated");
            if (ctx.diagnostics) {
                ctx.diagnostics->RecordEvent(name, ErrorCode::InternalError, "unknown exception");
            }
        }

        if (st.ok()) {
            entry.active = true;
            activation_order_.push_back(idx);
            ++summary.active;
            Logger::Instance().Info(name, "adapter activated");
            if (ctx.diagnostics) {
                ctx.diagnostics->UpdateComponentHealth(name, ComponentHealth::Active, "active");
            }
        } else {
            // Tier 2 failures always degrade silently; Tier 1 failures are also isolated
            // so the host application never crashes.
            const bool is_tier2 = (entry.adapter->Tier() == AdapterTier::Tier2);
            if (is_tier2 || st.code == ErrorCode::EngineUnavailable ||
                st.code == ErrorCode::NotSupported || st.code == ErrorCode::SymbolNotFound) {
                ++summary.degraded;
                if (ctx.diagnostics) {
                    ctx.diagnostics->UpdateComponentHealth(
                        name, ComponentHealth::Degraded, st.detail);
                    ctx.diagnostics->RecordEvent(name, st.code, st.detail);
                }
                Logger::Instance().Warn(
                    name, std::string("adapter safely degraded: ") + st.detail);
            } else {
                ++summary.failed;
                if (ctx.diagnostics) {
                    ctx.diagnostics->UpdateComponentHealth(
                        name, ComponentHealth::Failed, st.detail);
                    ctx.diagnostics->RecordEvent(name, st.code, st.detail);
                }
                Logger::Instance().Error(
                    name, std::string("adapter failed (isolated): ") + st.detail);
            }
        }
    }

    return summary;
}

void AdapterManager::DeactivateAll() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = activation_order_.rbegin(); it != activation_order_.rend(); ++it) {
        Entry& entry = entries_[*it];
        if (!entry.active) continue;
        try {
            (void)entry.adapter->Deactivate();
        } catch (...) {
            // Deactivation must never propagate exceptions during rollback.
        }
        entry.active = false;
    }
    activation_order_.clear();
}

size_t AdapterManager::RegisteredCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return entries_.size();
}

size_t AdapterManager::ActiveCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    size_t n = 0;
    for (const auto& entry : entries_) {
        if (entry.active) ++n;
    }
    return n;
}

std::vector<std::string> AdapterManager::ActiveAdapterNames() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> names;
    for (size_t idx : activation_order_) {
        if (entries_[idx].active) {
            names.emplace_back(entries_[idx].adapter->Name());
        }
    }
    return names;
}

}  // namespace dainsleif
