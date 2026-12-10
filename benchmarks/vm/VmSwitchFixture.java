final class VmSwitchFixture {
    static int switches(int value, int salt) {
        switch (salt & 7) {
            case 0 -> value += salt;
            case 1 -> value ^= salt;
            case 2 -> value -= salt;
            case 3 -> value *= 33;
            default -> value ^= value >>> 11;
        }
        return switch ((salt >>> 8) & 0x55) {
            case 0 -> value ^ 0x9e3779b9;
            case 5 -> value + (salt << 3);
            case 64 -> value - (salt >>> 1);
            case 85 -> value * 17;
            default -> value ^ (value << 9);
        };
    }
}
