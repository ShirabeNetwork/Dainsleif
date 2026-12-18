// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Self-contained RFC 6234 SHA-256 for X.509 DER & SPKI fingerprint matching

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "core/common/export.hpp"

namespace dainsleif {

inline constexpr size_t kSha256DigestSize = 32;
inline constexpr size_t kSha256HexSize = 64;

using Sha256Digest = std::array<uint8_t, kSha256DigestSize>;

DAINSLEIF_API Sha256Digest ComputeSha256(std::span<const uint8_t> data) noexcept;
DAINSLEIF_API std::string Sha256ToLowerHex(const Sha256Digest& digest);
DAINSLEIF_API std::string ComputeSha256Hex(std::span<const uint8_t> data);

// Normalizes a SHA-256 fingerprint string (accepts optional "sha256/" prefix and
// optional ':' separators, uppercase or lowercase) into canonical 64-char lowercase hex.
// Returns empty string if invalid.
DAINSLEIF_API std::string NormalizeSha256Fingerprint(std::string_view input);

// Constant-time comparison of two equal-length canonical hex fingerprints.
DAINSLEIF_API bool ConstantTimeEquals(std::string_view a, std::string_view b) noexcept;

}  // namespace dainsleif
