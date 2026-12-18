// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Default Adapter Registration implementation

#include "adapters/registry.hpp"

#include <memory>

#include "adapters/conscrypt/conscrypt_adapter.hpp"
#include "adapters/cronet_official/cronet_adapter.hpp"
#include "adapters/flutter/flutter_adapter.hpp"
#include "adapters/maui/maui_adapter.hpp"
#include "adapters/okhttp/okhttp_adapter.hpp"
#include "adapters/webview/webview_adapter.hpp"

namespace dainsleif {

void RegisterDefaultAdapters(AdapterManager& manager) {
    // Tier 1 (Full Support)
    (void)manager.RegisterAdapter(std::make_unique<ConscryptAdapter>());
    (void)manager.RegisterAdapter(std::make_unique<OkHttpAdapter>());
    (void)manager.RegisterAdapter(std::make_unique<CronetOfficialAdapter>());

    // Tier 2 (Best-Effort, silent safe degradation)
    (void)manager.RegisterAdapter(std::make_unique<FlutterAdapter>());
    (void)manager.RegisterAdapter(std::make_unique<MauiAdapter>());
    (void)manager.RegisterAdapter(std::make_unique<WebViewAdapter>());
}

}  // namespace dainsleif
