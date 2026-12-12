#include <stdint.h>
#include <stdio.h>

extern uint32_t scalar(uint32_t, uint32_t, uint32_t);
extern uint32_t boolean_select(uint32_t, uint32_t, uint32_t);
extern uint32_t float_select(uint32_t, uint32_t, uint32_t);
extern void vector_double_select(uint32_t, const uint64_t *, const uint64_t *, uint64_t *);
extern void vector(uint32_t, const uint32_t *, const uint32_t *, uint32_t *, uint32_t *);
extern void vector_arith(const uint32_t *, const uint32_t *, uint32_t *);
extern uint32_t method_chain(uint32_t, uint32_t, uint32_t);
extern int method_switch(uint32_t);
extern int method_switch_loop(uint32_t);
extern int switch_narrow(uint32_t);
extern int method_switch_wide(uint64_t);

static uint32_t random_step(uint32_t *state) {
    *state = *state * UINT32_C(1664525) + UINT32_C(1013904223);
    return *state;
}

int main(void) {
    for (unsigned bits = 0; bits < 8; ++bits) {
        unsigned a = (bits >> 1) & 1U;
        unsigned b = bits >> 2;
        if (boolean_select(bits, a, b) != ((bits & 1U) ? a : b)) return 12;
    }

    static const uint32_t float_bits[] = {
        0, UINT32_C(0x80000000), UINT32_C(0x7fc12345), UINT32_C(0xff800123),
        UINT32_C(0x7f800000), 1,
    };
    static const uint64_t double_bits[] = {
        0, UINT64_C(0x8000000000000000), UINT64_C(0x7ff8abcdef012345),
        UINT64_C(0xfff0000000000123), UINT64_C(0x7ff0000000000000), 1,
    };
    for (unsigned i = 0; i < sizeof float_bits / sizeof float_bits[0]; i += 2) {
        for (unsigned mask = 0; mask < 4; ++mask) {
            uint32_t a = float_bits[i], b = float_bits[i + 1];
            if (float_select(mask, a, b) != ((mask & 1U) ? a : b)) return 13;
            uint64_t left[2] = {double_bits[i], double_bits[i + 1]};
            uint64_t right[2] = {left[1], left[0]}, result[2];
            vector_double_select(mask, left, right, result);
            for (unsigned lane = 0; lane < 2; ++lane) {
                if (result[lane] != ((mask & (1U << lane)) ? left[lane] : right[lane])) return 14;
            }
        }
    }

    uint32_t state = UINT32_C(912283);
    for (unsigned trial = 0; trial < 10000; ++trial) {
        uint32_t a = random_step(&state);
        uint32_t b = random_step(&state);
        uint32_t c = random_step(&state);
        unsigned mask = trial & 15U;
        if (scalar(mask, a, b) != ((mask & 1U) ? a : b)) return 1;
        if (float_select(mask, a, b) != ((mask & 1U) ? a : b)) return 13;
        uint32_t a_lanes[4] = {a, b, c, UINT32_MAX};
        uint32_t b_lanes[4] = {b, c, a, 0};
        uint32_t result[4], uniform[4], arithmetic[4];
        vector(mask, a_lanes, b_lanes, result, uniform);
        vector_arith(a_lanes, b_lanes, arithmetic);
        for (unsigned lane = 0; lane < 4; ++lane) {
            if (result[lane] != ((mask & (1U << lane)) ? a_lanes[lane] : b_lanes[lane])) return 2;
            if (uniform[lane] != ((mask & 1U) ? a_lanes[lane] : b_lanes[lane])) return 3;
            if (arithmetic[lane] != (a_lanes[lane] + b_lanes[lane]) * (a_lanes[lane] - b_lanes[lane])) return 11;
        }
        uint32_t previous = a < b ? a : b;
        uint32_t middle = b < c ? previous : c;
        if (method_chain(a, b, c) != (c < a ? middle : a)) return 4;
        unsigned count = a & 127U;
        unsigned expected = count * (count - 1) / 2 + 17 * (count > 1) + 17 * (count > 2);
        if ((unsigned)method_switch_loop(count) != expected) return 5;
        if (method_switch(a) != 0) return 6;
        if (method_switch_wide(((uint64_t)a << 32) | b) != 250) return 7;
    }
    static const uint32_t keys[] = {18, 19, UINT32_MAX, UINT32_C(2147483648), UINT32_C(2147483647), 0, 20};
    static const int values[] = {1, 1, 2, 3, 3, 0, 0};
    static const uint64_t wide_keys[] = {UINT64_C(9223372036854775808), UINT64_C(9223372036854775807), UINT64_MAX, 6, 0};
    static const int wide_values[] = {201, 202, 203, 204, 250};
    for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; ++i) {
        if (method_switch(keys[i]) != values[i]) return 8;
    }
    for (unsigned i = 0; i < sizeof wide_keys / sizeof wide_keys[0]; ++i) {
        if (method_switch_wide(wide_keys[i]) != wide_values[i]) return 9;
    }
    for (unsigned i = 0; i < 32; ++i) {
        static const int expected[] = {25, 7, 7, 7, 7, 18, 7, 7, 19, 7, 7, 7, 7, 7, 7, 32};
        if (switch_narrow(i) != expected[i & 15U]) return 10;
    }
    puts("10000 seeded cases, boolean and floating-point bit patterns, and every narrow switch value matched");
    return 0;
}
