public final class IntrinsicFixture {
    static int initializations;
    static int intCalls;
    static int wideCalls;

    public static void main(String[] arguments) {
        int[] inputs = {-1, 1, 13, Integer.MAX_VALUE, 7};
        long result = hot(inputs);
        result = 31 * result + hot(inputs);
        result = 31 * result + cold(2);
        if (initializations != 1) throw new AssertionError("Target class initialization count: " + initializations);
        System.out.println(result);
        System.out.println(intCalls + " " + wideCalls);
    }

    static long hot(int[] inputs) {
        long hash = 1;
        for (int input : inputs) {
            try {
                hash = hash * 31 + IntrinsicLibrary.mix(input, 13);
            } catch (ArithmeticException failure) {
                hash = hash * 31 - 123;
            }
            hash = hash * 31 + IntrinsicLibrary.mix((long) input, 7.0);
        }
        return hash;
    }

    static int cold(int input) {
        return IntrinsicLibrary.mix(input, 13);
    }
}

final class IntrinsicLibrary {
    static {
        IntrinsicFixture.initializations++;
    }

    static int mix(int input, int salt) {
        IntrinsicFixture.intCalls++;
        if (input == -1) throw new ArithmeticException("fixture");
        return input * 17 + salt;
    }

    static long mix(long input, double offset) {
        IntrinsicFixture.wideCalls++;
        return input * 3 + (long) offset;
    }
}
