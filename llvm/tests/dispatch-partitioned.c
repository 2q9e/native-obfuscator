#include <stdbool.h>
#include <stdint.h>

extern uint32_t method_irreducible(uint32_t, uint32_t, bool);
extern uint32_t method_nested(uint32_t, uint32_t);
extern uint32_t method_partition_switch(uint32_t *, int32_t);
extern uint32_t method_disconnected(bool);
extern uint32_t method_direct_arithmetic(uint32_t, uint32_t);

static uint32_t irreducible(uint32_t length, uint32_t current, bool left) {
    uint32_t i = 0;
    do {
        current = left ? current + i : current ^ i;
        left = !left;
    } while (++i < length);
    return current;
}

static uint32_t nested(uint32_t limit, uint32_t value) {
    for (uint32_t i = 0; i < limit; i++)
        for (uint32_t j = 0; j <= i; j++)
            value += i ^ j;
    return value;
}

static uint32_t check_switch(uint32_t value, int32_t key) {
    uint32_t before = value;
    uint32_t result = method_partition_switch(&value, key);
    switch (key) {
    case -7: case 11:
        return value == before - 3 && result == value;
    case 1: case 2:
        return value == before + 13 && result == value;
    case 3:
        return value == before && result == 17;
    default:
        return value == ~before && result == value;
    }
}

int main(void) {
    if (method_disconnected(true) != 39 || method_disconnected(false) != 71)
        return 3;
    uint32_t seed = UINT32_C(0x6bca2a47);
    for (uint32_t length = 0; length < 65; length++) {
        for (uint32_t i = 0; i < 256; i++) {
            seed = seed * UINT32_C(1664525) + UINT32_C(1013904223);
            if (method_direct_arithmetic(seed, length) != (seed + length) * 5u - length ||
                method_irreducible(length, seed, false) != irreducible(length, seed, false) ||
                method_irreducible(length, seed, true) != irreducible(length, seed, true) ||
                method_nested(length, seed) != nested(length, seed))
                return 1;
            for (int32_t key = -8; key <= 12; key++)
                if (!check_switch(seed, key))
                    return 2;
        }
    }
    return 0;
}
