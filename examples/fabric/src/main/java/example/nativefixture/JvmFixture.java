package example.nativefixture;

final class JvmFixture {
    private JvmFixture() {}

    static long checksum(int salt) {
        return Long.rotateLeft(Integer.toUnsignedLong(salt ^ word()) ^ wide(), 7) + label().length();
    }

    static String label() {
        return "fabric-jvm-fixture-\uD83C\uDF0C";
    }

    private static int word() {
        return 0x4257_31AB;
    }

    private static long wide() {
        return 0x0765_4321_0FED_CBA9L;
    }
}
