final class VmLongFixture {
    static long mixedLong(long value, long other, int salt) {
        long mixed = (value ^ (long) salt) * 0x9e3779b97f4a7c15L + other;
        int distance = (int) (mixed >>> 32) ^ salt;
        if (mixed < value) {
            mixed ^= value >>> distance;
        } else {
            mixed += value << distance;
        }
        return mixed ^ (long) (distance + salt);
    }
}
