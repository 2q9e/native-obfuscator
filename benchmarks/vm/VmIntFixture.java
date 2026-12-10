final class VmIntFixture {
    static int branchLoop(int value, int salt) {
        int limit = 4 + (salt & 7);
        for (int i = 0; i < limit; i++) {
            if ((value & 1) == 0) {
                value = (value * 33) ^ (salt >>> i);
            } else {
                value = (value + salt) ^ (value >>> 7);
            }
        }
        return value ^ (value << 11);
    }
}
