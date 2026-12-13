#include <assert.h>
#include <stdint.h>
#include <stdio.h>

uint32_t method_nuw(uint32_t x);
uint32_t method_nsw(uint32_t x);
uint32_t method_both(uint32_t x);
uint64_t method_nuw64(uint64_t x);
uint64_t method_nsw64(uint64_t x);
uint64_t method_vector(uint64_t x);

int main(void) {
  uint64_t state = 0x23e20d81adaedLLU;
  for (unsigned i = 0; i < 100000; i++) {
    state = state * 6364136223846793005ULL + 1;
    uint32_t u = (uint32_t) (state >> 32) & 0x07ffffffU;
    uint32_t s = (u & 0x04000000U) ? u | 0xf8000000U : u;
    uint32_t both = u & 0x03ffffffU;
    uint64_t wide_u = state & 1U;
    uint64_t wide_s = (state & 2U) ? (state & 3U) | ~3ULL : state & 3U;
    uint64_t lanes = state & 0x07ff00000fffffffULL;
    uint64_t expected = (lanes & 0xffffU) | ((lanes & 0x0fff0000ULL) << 3) |
        ((lanes & 0x07ff000000000000ULL) << 4);
    assert(method_nuw(u) == u << 5);
    assert(method_nsw(s) == s << 5);
    assert(method_both(both) == both << 5);
    assert(method_nuw64(wide_u) == wide_u << 63);
    assert(method_nsw64(wide_s) == wide_s << 62);
    assert(method_vector(lanes) == expected);
  }
  puts("600000 defined-result checks passed");
}
