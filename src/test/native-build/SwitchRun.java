public class SwitchRun {
    private static int dense(int choice, int value) {
        return switch (choice) {
            case 0, 1 -> value / 11;
            case 2 -> value % 17;
            case 3 -> value ^ 63;
            case 4 -> value >>> 9;
            default -> value | 64;
        };
    }

    private static int sparse(int choice, int value) {
        return switch (choice) {
            case -160089, 113 -> value << 9;
            case 1900077 -> value % 23;
            case 17291143 -> value / 27;
            default -> value >> 11;
        };
    }

    public static void main(String[] args) {
        long digest = 0;
        for (int value : new int[] { Integer.MIN_VALUE, -199, -1, 0, 19, 123487, Integer.MAX_VALUE }) {
            for (int choice : new int[] { -160089, -1, 0, 1, 2, 3, 4, 5, 113, 1900077, 17291143 }) {
                digest = digest * 31 + dense(choice, value);
                digest = digest * 31 + sparse(choice, value);
            }
        }
        System.out.println(digest);
    }
}
