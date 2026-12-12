public final class IntrinsicFixture {
    static int initializations;
    static int intCalls;
    static int wideCalls;
    static int envCalls;
    static int callbacks;
    static int arrayCalls;
    static int borrowCalls;
    static int objectCalls;
    static int matrixCalls;
    static int interfaceInitializations;
    static int tickCalls;
    static int recordCalls;
    static int records;
    private static final ArithmeticException JNI_FAILURE = new ArithmeticException("JNI fixture");
    private static final IllegalArgumentException ARRAY_FAILURE = new IllegalArgumentException("JNI array fixture");
    private static final IllegalStateException VOID_FAILURE = new IllegalStateException("JNI void fixture");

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

        int[] array = {41};
        System.out.println(hotArrays(array) + " " + hotArrays(null));
        try {
            hotUncaughtReference(array);
            throw new AssertionError("Expected an uncaught array exception");
        } catch (IllegalArgumentException failure) {
            if (failure != ARRAY_FAILURE) throw new AssertionError("Wrong escaped array exception", failure);
        }
        System.out.println(arrayCalls + " " + borrowCalls);

        String[] objects = {"object"};
        int[][] matrix = {array};
        if (hotObjects(objects, matrix) != matrix || hotObjects(null, matrix) != matrix)
            throw new AssertionError("Wrong object return");
        System.out.println(objectCalls + " " + matrixCalls + " " + interfaceInitializations);
        System.out.println(hotVoid(array) + " " + hotVoid(array) + " " + records);
        System.out.println(tickCalls + " " + recordCalls);
        System.out.println(hotBrokenLinkage());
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

    static int hotArrays(int[] input) {
        int[] previous = input;
        int sum = 0;
        for (int index = 0; index < 1024; index++) {
            try {
                int[] result = IntrinsicLibrary.array(input, index);
                if ((index & 7) == 0) throw new AssertionError("Missing array exception");
                switch (index & 3) {
                    case 0 -> {
                        if (result[0] != index + 11) throw new AssertionError("Wrong new array");
                    }
                    case 1 -> {
                        if (result != input) throw new AssertionError("Wrong array identity");
                    }
                    default -> {
                        if (result != null) throw new AssertionError("Wrong nullable array result");
                    }
                }
                sum += previous == null ? -1 : previous[0];
                previous = IntrinsicLibrary.borrow(result);
                if (previous != result) throw new AssertionError("Wrong borrowed array identity");
            } catch (IllegalArgumentException failure) {
                if (failure != ARRAY_FAILURE) throw new AssertionError("Wrong caught array exception", failure);
                sum -= 31;
            }
        }
        return sum;
    }

    static void hotUncaughtReference(int[] input) {
        for (int index = 1; index <= 8; index++) IntrinsicLibrary.array(input, index);
    }

    static Object hotObjects(String[] objects, int[][] matrix) {
        Object result = null;
        for (int index = 0; index < 1024; index++) {
            int[][] same = IntrinsicInterface.matrix(matrix);
            if (same != matrix) throw new AssertionError("Wrong multidimensional array identity");
            result = IntrinsicLibrary.choose(objects, same, (byte) index);
            if (result != ((index & 1) == 0 ? objects : matrix))
                throw new AssertionError("Wrong object identity");
        }
        return result;
    }

    static int hotVoid(Object marker) {
        int caught = 0;
        for (int index = 0; index < 1024; index++) {
            try {
                IntrinsicLibrary.tick();
                IntrinsicLibrary.record((index & 1) == 0 ? marker : null, (short) index);
            } catch (IllegalStateException failure) {
                if (failure != VOID_FAILURE) throw new AssertionError("Wrong caught void exception", failure);
                caught++;
            }
        }
        return caught;
    }

    static int hotBrokenLinkage() {
        int errors = 0;
        for (int index = 0; index < 3; index++) {
            try {
                IntrinsicBroken.array();
                throw new AssertionError("Expected class initialization failure");
            } catch (ExceptionInInitializerError failure) {
                if (index != 0) throw failure;
                errors += 1;
            } catch (NoClassDefFoundError failure) {
                if (index == 0) throw failure;
                errors += 10;
            }
        }
        return errors;
    }

    static int[] jniArray(int[] input, int index) {
        if ((index & 7) == 0) throw ARRAY_FAILURE;
        return switch (index & 3) {
            case 0 -> new int[] {index + 11};
            case 1 -> input;
            default -> null;
        };
    }

    static void jniRecord(Object marker, short index) {
        if ((index & 63) == 5) throw VOID_FAILURE;
        records += marker == null ? -index : index;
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

    static int[] array(int[] input, int index) {
        IntrinsicFixture.arrayCalls++;
        return IntrinsicFixture.jniArray(input, index);
    }

    static int[] borrow(int[] input) {
        IntrinsicFixture.borrowCalls++;
        return input;
    }

    static Object choose(Object[] objects, int[][] matrix, byte index) {
        IntrinsicFixture.objectCalls++;
        return (index & 1) == 0 ? objects : matrix;
    }

    static void tick() {
        IntrinsicFixture.tickCalls++;
    }

    static void record(Object marker, short index) {
        IntrinsicFixture.recordCalls++;
        IntrinsicFixture.jniRecord(marker, index);
    }
}

interface IntrinsicInterface {
    int INITIALIZATIONS = ++IntrinsicFixture.interfaceInitializations;

    static int[][] matrix(int[][] array) {
        IntrinsicFixture.matrixCalls++;
        return array;
    }
}

final class IntrinsicBroken {
    static {
        if (IntrinsicFixture.initializations > 0) throw new IllegalStateException("Broken intrinsic class");
    }

    static int[] array() {
        return null;
    }
}
