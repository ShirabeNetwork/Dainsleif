// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Default Tier 1 and Tier 2 Adapter Registration helper

#pragma once

#include "core/adapter_manager/adapter_manager.hpp"
#include "core/common/export.hpp"

namespace dainsleif {

// Registers all official Tier 1 (Conscrypt, OkHttp, Cronet Official) and
// Tier 2 (Flutter, .NET MAUI, WebView) adapters into `manager`.
DAINSLEIF_API void RegisterDefaultAdapters(AdapterManager& manager);

}  // namespace dainsleif
