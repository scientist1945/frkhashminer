// wasm_bridge.cpp
#include <cstdint>
#include <cstring>
#include <emscripten/emscripten.h>
#include <frkhash/frkhash.hpp>

extern "C" {

EMSCRIPTEN_KEEPALIVE
int mine_batch(
    const uint8_t* header_bytes,   // 32 bytes
    const uint8_t* target_bytes,   // 32 bytes (boundary)
    uint64_t start_nonce,
    uint32_t iterations,
    uint64_t* found_nonce_out,     // 8 bytes salida
    uint8_t* found_mix_out         // 32 bytes salida
) {
    const auto header = frkhash::hash256_from_bytes(header_bytes);
    const auto boundary = frkhash::hash256_from_bytes(target_bytes);

    const auto res = frkhash::search(header, boundary, start_nonce, static_cast<size_t>(iterations));

    if (res.solution_found) {
        *found_nonce_out = res.nonce;
        std::memcpy(found_mix_out, res.mix_hash.bytes, 32);
        return 1;
    }

    return 0;
}

}
