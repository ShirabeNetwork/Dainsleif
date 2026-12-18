// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Self-contained RFC 6234 SHA-256 implementation

#include "core/policy/sha256.hpp"

#include <cstring>

namespace dainsleif {

namespace {

constexpr uint32_t kRoundConstants[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
    0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
    0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
    0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
    0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
    0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
    0xc67178f2U,
};

inline constexpr uint32_t RotR(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32U - n));
}

void CompressBlock(uint32_t state[8], const uint8_t block[64]) noexcept {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24U) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16U) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8U) |
               static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = RotR(w[i - 15], 7) ^ RotR(w[i - 15], 18) ^ (w[i - 15] >> 3U);
        uint32_t s1 = RotR(w[i - 2], 17) ^ RotR(w[i - 2], 19) ^ (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = RotR(e, 6) ^ RotR(e, 11) ^ RotR(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kRoundConstants[i] + w[i];
        uint32_t S0 = RotR(a, 2) ^ RotR(a, 13) ^ RotR(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

}  // namespace

Sha256Digest ComputeSha256(std::span<const uint8_t> data) noexcept {
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };

    size_t offset = 0;
    while (data.size() - offset >= 64) {
        CompressBlock(state, data.data() + offset);
        offset += 64;
    }

    uint8_t tail[128];
    std::memset(tail, 0, sizeof(tail));
    const size_t rem = data.size() - offset;
    if (rem > 0) {
        std::memcpy(tail, data.data() + offset, rem);
    }
    tail[rem] = 0x80;

    const size_t total_blocks = (rem < 56) ? 1 : 2;
    const uint64_t bit_len = static_cast<uint64_t>(data.size()) * 8ULL;
    const size_t len_pos = total_blocks * 64 - 8;
    for (int i = 0; i < 8; ++i) {
        tail[len_pos + i] = static_cast<uint8_t>((bit_len >> (56U - i * 8U)) & 0xFFU);
    }

    CompressBlock(state, tail);
    if (total_blocks == 2) {
        CompressBlock(state, tail + 64);
    }

    Sha256Digest out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4] = static_cast<uint8_t>((state[i] >> 24U) & 0xFFU);
        out[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16U) & 0xFFU);
        out[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8U) & 0xFFU);
        out[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFU);
    }
    return out;
}

std::string Sha256ToLowerHex(const Sha256Digest& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(kSha256HexSize);
    for (uint8_t b : digest) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

std::string ComputeSha256Hex(std::span<const uint8_t> data) {
    return Sha256ToLowerHex(ComputeSha256(data));
}

std::string NormalizeSha256Fingerprint(std::string_view input) {
    if (input.size() >= 7 &&
        (input.substr(0, 7) == "sha256/" || input.substr(0, 7) == "SHA256/" ||
         input.substr(0, 7) == "sha256:" || input.substr(0, 7) == "SHA256:")) {
        input.remove_prefix(7);
    }

    std::string out;
    out.reserve(kSha256HexSize);
    for (char ch : input) {
        if (ch == ':' || ch == ' ') {
            continue;
        }
        if (ch >= '0' && ch <= '9') {
            out.push_back(ch);
        } else if (ch >= 'a' && ch <= 'f') {
            out.push_back(ch);
        } else if (ch >= 'A' && ch <= 'F') {
            out.push_back(static_cast<char>(ch - 'A' + 'a'));
        } else {
            return {};
        }
    }

    if (out.size() != kSha256HexSize) {
        return {};
    }
    return out;
}

bool ConstantTimeEquals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]);
    }
    return diff == 0;
}

}  // namespace dainsleif
