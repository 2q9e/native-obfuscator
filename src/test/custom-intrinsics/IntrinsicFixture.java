public final class IntrinsicFixture {
    static int initializations;
    static int intCalls;
    static int wideCalls;
    static int envCalls;
    static int callbacks;
    private static final ArithmeticException JNI_FAILURE = new ArithmeticException("JNI fixture");

    public static void main(String[] arguments) {
        int[] inputs = {-1, 1, 13, Integer.MAX_VALUE, 7};
        long result = hot(inputs);
        result = 31 * result + hot(inputs);
        result = 31 * result + cold(2);
        if (initializations != 1) throw new AssertionError("Target class initialization count: " + initializations);
        System.out.println(result);
        System.out.println(intCalls + " " + wideCalls);
        System.out.println(hotJni());
        try {
            hotJniUncaught();
            throw new AssertionError("Expected an uncaught JNI exception");
        } catch (ArithmeticException failure) {
            if (failure != JNI_FAILURE) throw new AssertionError("Wrong escaped JNI exception", failure);
        }
        System.out.println(envCalls + " " + callbacks);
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

    static int hotJni() {
        int sum = 0;
        for (int input = 0; input < 1024; input++) {
            try {
                sum += IntrinsicLibrary.env(input);
            } catch (ArithmeticException failure) {
                if (failure != JNI_FAILURE) throw new AssertionError("Wrong caught JNI exception", failure);
                sum -= 123;
            }
        }
        return sum;
    }

    static int hotJniUncaught() {
        int sum = 0;
        for (int input = 0; input < 8; input++) sum += IntrinsicLibrary.env(input);
        return sum;
    }

    static int jniCallback(int input) {
        callbacks++;
        if ((input & 63) == 5) throw JNI_FAILURE;
        return input * 3;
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

    static int env(int input) {
        IntrinsicFixture.envCalls++;
        return IntrinsicFixture.jniCallback(input);
    }
}
