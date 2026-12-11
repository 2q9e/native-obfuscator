package modern;

import java.lang.constant.ClassDesc;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.function.Supplier;

public final class VerifyModern {
    private static int staticFinalInitializations;
    private static int failedStaticFinalInitializations;
    private static int customEnumClassCalls;

    public static void main(String[] args) throws ReflectiveOperationException {
        boolean protectedJar = args[0].equals("protected");
        Class<?> fixture = Class.forName("modern.CondyFixture");
        Class<?> marker = Class.forName("modern.Marker_\uD801\uDC00");
        var condy = fixture.getDeclaredMethod("calcCondy");
        var counter = fixture.getDeclaredField("bootstrapCalls");
        var candidate = fixture.getDeclaredMethod("calc\u03bb\uD801\uDC00", int.class, long.class, marker);
        check(!Modifier.isNative(condy.getModifiers()), "ConstantDynamic method retained in Java");
        check(Modifier.isNative(candidate.getModifiers()) == protectedJar, "Unicode signature JNI flag");
        check(counter.getInt(null) == 0, "bootstrap did not run eagerly");
        Object argument = marker.getDeclaredConstructor().newInstance();
        check((long) candidate.invoke(null, 4, 79L, argument) == 75L, "JNI Unicode signature value");
        check((long) candidate.invoke(null, 4, 79L, null) == 76L, "JNI Unicode signature null reference");
        check((int) condy.invoke(null) == 42 && (int) condy.invoke(null) == 42, "dynamic constant value");
        check(counter.getInt(null) == 1, "same-class bootstrap resolved once");

        for (String name : new String[]{"calcNull", "calcNullArray"}) {
            var method = fixture.getDeclaredMethod(name);
            check(Modifier.isNative(method.getModifiers()) == protectedJar, "dynamic null JNI flag");
            check(method.invoke(null) == null && method.invoke(null) == null, "dynamic null value");
        }
        var missingNull = fixture.getDeclaredMethod("calcMissingNull", boolean.class);
        check(Modifier.isNative(missingNull.getModifiers()) == protectedJar, "missing dynamic type JNI flag");
        check(missingNull.invoke(null, false) == null, "missing dynamic type resolved only when used");
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                missingNull.invoke(null, true);
                throw new AssertionError("Missing type unexpectedly resolved");
            } catch (InvocationTargetException failure) {
                check(failure.getCause() instanceof NoClassDefFoundError, "missing dynamic type failure");
            }
        }
        var badNull = fixture.getDeclaredMethod("calcPrimitiveNull");
        check(!Modifier.isNative(badNull.getModifiers()), "primitive dynamic null retained in Java");
        try {
            badNull.invoke(null);
            throw new AssertionError("Primitive dynamic null unexpectedly resolved");
        } catch (InvocationTargetException failure) {
            check(failure.getCause() instanceof BootstrapMethodError, "primitive dynamic null failure");
        }

        var castString = fixture.getDeclaredMethod("calcCastString");
        check(Modifier.isNative(castString.getModifiers()) == protectedJar, "dynamic string JNI flag");
        check(castString.invoke(null) == "identity-cast-bootstrap-literal", "dynamic string interning");
        var castLong = fixture.getDeclaredMethod("calcCastLong");
        var badCast = fixture.getDeclaredMethod("calcBadCast");
        check(Modifier.isNative(castLong.getModifiers()) == protectedJar, "primitive dynamic cast JNI flag");
        check(Modifier.isNative(badCast.getModifiers()) == protectedJar, "reference dynamic cast JNI flag");
        check(castLong.invoke(null).equals(42L), "primitive dynamic cast value");
        for (int i = 0; i < 2; i++) {
            try {
                badCast.invoke(null);
                throw new AssertionError("Invalid dynamic cast unexpectedly resolved");
            } catch (InvocationTargetException failure) {
                check(failure.getCause() instanceof BootstrapMethodError, "dynamic cast linkage failure");
            }
        }
        var nestedCast = fixture.getDeclaredMethod("calcNestedCast");
        var missingNestedCast = fixture.getDeclaredMethod("calcNestedCastMissing");
        var depthLimit = fixture.getDeclaredMethod("calcCastDepthLimit");
        var tooDeep = fixture.getDeclaredMethod("calcCastTooDeep");
        for (var method : new Method[]{nestedCast, missingNestedCast, depthLimit}) {
            check(Modifier.isNative(method.getModifiers()) == protectedJar, method.getName() + " JNI flag");
        }
        check(!Modifier.isNative(tooDeep.getModifiers()), "over-limit dynamic cast chain retained");
        check(nestedCast.invoke(null).equals(42) && depthLimit.invoke(null).equals(42L)
            && tooDeep.invoke(null).equals(42L), "nested primitive cast values");
        for (int attempt = 0; attempt < 2; attempt++) {
            checkLinkageFailure(missingNestedCast, NoClassDefFoundError.class);
        }
        var primitive = fixture.getDeclaredMethod("calcPrimitiveClassI");
        check(Modifier.isNative(primitive.getModifiers()) == protectedJar, "primitive class JNI flag");
        check(primitive.invoke(null) == int.class, "primitive class value");
        var invalidPrimitive = fixture.getDeclaredMethod("calcPrimitiveClassinvalid");
        check(Modifier.isNative(invalidPrimitive.getModifiers()) == protectedJar, "invalid primitive class JNI flag");
        try {
            invalidPrimitive.invoke(null);
            throw new AssertionError("Invalid primitive class unexpectedly resolved");
        } catch (InvocationTargetException failure) {
            check(failure.getCause() instanceof BootstrapMethodError, "primitive class linkage failure");
        }
        var concatClass = fixture.getDeclaredMethod("calcConcatClass");
        check(Modifier.isNative(concatClass.getModifiers()) == protectedJar, "concat with Class bootstrap JNI flag");
        check(concatClass.invoke(null).equals("class java.lang.String"), "concat with Class bootstrap argument");

        var monday = fixture.getDeclaredMethod("calcMonday");
        var missing = fixture.getDeclaredMethod("calcMissing");
        var concatDay = fixture.getDeclaredMethod("calcConcatDay");
        for (var method : new java.lang.reflect.Method[]{monday, missing, concatDay})
            check(Modifier.isNative(method.getModifiers()) == protectedJar, "enum bootstrap JNI flag");
        check(monday.invoke(null) == java.time.DayOfWeek.MONDAY, "enum constant identity");
        for (int i = 0; i < 2; i++) {
            try {
                missing.invoke(null);
                throw new AssertionError("invalid enum constant resolved");
            } catch (InvocationTargetException failure) {
                check(failure.getCause() instanceof BootstrapMethodError, "enum constant linkage failure");
            }
        }
        check(concatDay.invoke(null).equals("day=MONDAY"), "enum constant concat argument");

        String initFailureReplay = verifyStaticFinal(fixture, protectedJar);
        verifyQualifiedEnumSwitch(fixture, protectedJar);

        check(BridgeFixture.class.isRecord(), "record metadata");
        check(BridgeFixture.class.getRecordComponents().length == 1
                && BridgeFixture.class.getRecordComponents()[0].getName().equals("value"), "record component");
        var recordMethod = BridgeFixture.class.getDeclaredMethod("calcRecord", int.class);
        check(Modifier.isNative(recordMethod.getModifiers()) == protectedJar, "record method JNI flag");
        var bridge = Arrays.stream(BridgeFixture.class.getDeclaredMethods())
                .filter(method -> method.isBridge() && method.getName().equals("get"))
                .findFirst().orElseThrow();
        check(bridge.isSynthetic() && Modifier.isNative(bridge.getModifiers()) == protectedJar, "synthetic bridge JNI flag");
        var concreteGetter = Arrays.stream(BridgeFixture.class.getDeclaredMethods())
                .filter(method -> method.getName().equals("get") && method.getReturnType() == Integer.class)
                .findFirst().orElseThrow();
        check(Modifier.isNative(concreteGetter.getModifiers()) == protectedJar, "reference getter JNI flag");
        var record = new BridgeFixture(12);
        Supplier<?> supplier = record;
        check(supplier.get().equals(12) && bridge.invoke(record).equals(12), "bridge dispatch");
        check(record.calcRecord(41) == 48, "record native result");
        System.out.println("condy=42, bootstrapCalls=1, dynamicNull=2, missingType=2, staticFinalInit=1, "
                + "initFailureReplay=" + initFailureReplay + ", enumLabels=ok, unicode=75/76, record=48, bridge=12");
    }

    private static void verifyQualifiedEnumSwitch(Class<?> fixture, boolean protectedJar)
            throws ReflectiveOperationException {
        var qualified = VerifyModern.class.getDeclaredMethod("calcQualifiedEnum", SwitchLabel.class);
        check(Modifier.isNative(qualified.getModifiers()) == protectedJar, "qualified enum switch JNI flag");
        check(calcQualifiedEnum(Priority.HIGH) == 1 && calcQualifiedEnum(Tier.HIGH) == 2,
            "same-named enum constants from different types");
        check(calcQualifiedEnum(Priority.LOW) == 3 && calcQualifiedEnum(Tier.LOW) == 4
            && calcQualifiedEnum(null) == -1, "type, default, and null switch labels");

        var invalid = fixture.getDeclaredMethod("calcInvalidEnumLabel", boolean.class, Object.class);
        check(Modifier.isNative(invalid.getModifiers()) == protectedJar, "invalid enum label switch JNI flag");
        check(invalid.invoke(null, false, Priority.HIGH).equals(-5), "skipped enum label was not linked");
        for (int attempt = 0; attempt < 2; attempt++) {
            Throwable failure = invocationFailure(invalid, true, Priority.HIGH);
            if (!(failure instanceof BootstrapMethodError)) throw new AssertionError("enum descriptor linkage", failure);
        }
        check(invalid.invoke(null, false, Priority.HIGH).equals(-5), "failure did not affect the skipped path");

        var custom = fixture.getDeclaredMethod("calcCustomEnumLabel", boolean.class, Object.class);
        check(!Modifier.isNative(custom.getModifiers()), "custom nested enum descriptor factory remained in Java");
        check(custom.invoke(null, false, java.time.DayOfWeek.MONDAY).equals(-5) && customEnumClassCalls == 0,
            "skipped custom enum descriptor factory");
        check(custom.invoke(null, true, java.time.DayOfWeek.MONDAY).equals(0)
            && custom.invoke(null, true, java.time.DayOfWeek.TUESDAY).equals(1) && customEnumClassCalls == 1,
            "retained enum label resolved and cached once");
    }

    private interface SwitchLabel {}
    private enum Priority implements SwitchLabel { HIGH, LOW }
    private enum Tier implements SwitchLabel { HIGH, LOW }

    private static int calcQualifiedEnum(SwitchLabel label) {
        return switch (label) {
            case null -> -1;
            case Priority.HIGH -> 1;
            case Tier.HIGH -> 2;
            case Priority priority -> 3;
            default -> 4;
        };
    }

    public static ClassDesc customEnumClass(String name) {
        customEnumClassCalls++;
        return ClassDesc.of(name);
    }

    private static String verifyStaticFinal(Class<?> fixture, boolean protectedJar) throws ReflectiveOperationException {
        var value = fixture.getDeclaredMethod("calcStaticFinalValue", boolean.class);
        var number = fixture.getDeclaredMethod("calcStaticFinalNumber");
        var linkedHolder = fixture.getDeclaredMethod("calcStaticFinalLinkedHolder");
        var implicit = fixture.getDeclaredMethod("calcStaticFinalImplicit");
        var primitive = fixture.getDeclaredMethod("calcStaticFinalPrimitive");
        var missing = fixture.getDeclaredMethod("calcStaticFinalMissing");
        var inaccessible = fixture.getDeclaredMethod("calcStaticFinalPrivate");
        var mutable = fixture.getDeclaredMethod("calcStaticFinalMutable");
        var initFailure = fixture.getDeclaredMethod("calcStaticFinalInitFailure");
        var nested = fixture.getDeclaredMethod("calcNestedStaticFinal");
        var concat = fixture.getDeclaredMethod("calcConcatStaticFinal");
        var customCalls = fixture.getDeclaredField("declaringClassBootstrapCalls");
        for (Method method : new Method[]{value, number, linkedHolder, implicit, primitive, missing, inaccessible, mutable,
                initFailure}) {
            check(Modifier.isNative(method.getModifiers()) == protectedJar, method.getName() + " JNI flag");
        }
        check(!Modifier.isNative(nested.getModifiers()), "custom declaring-class bootstrap retained in Java");
        check(!Modifier.isNative(concat.getModifiers()), "concat with static final bootstrap retained in Java");
        check(value.invoke(null, false) == null && staticFinalInitializations == 0,
                "skipped dynamic constant did not initialize the field holder");
        for (int attempt = 0; attempt < 2; attempt++) {
            checkLinkageFailure(missing, NoSuchFieldError.class);
            checkLinkageFailure(inaccessible, IllegalAccessError.class);
            checkLinkageFailure(mutable, IncompatibleClassChangeError.class);
        }
        check(staticFinalInitializations == 0, "field linkage errors did not initialize the holder");
        check(customCalls.getInt(null) == 0, "custom declaring-class bootstrap did not run eagerly");
        Object resolved = value.invoke(null, true);
        check(staticFinalInitializations == 1, "first dynamic field load initialized the holder once");
        check(resolved == StaticFinalValue.VALUE && value.invoke(null, true) == resolved
                && implicit.invoke(null) == resolved, "static final reference identity through both overloads");
        long expectedNumber = 0x1234_5678_9abc_def0L;
        check(number.invoke(null).equals(expectedNumber), "explicit static final long value");
        check(linkedHolder.invoke(null).equals(expectedNumber), "dynamic declaring class for the static final value");
        check(primitive.invoke(null).equals(Integer.MAX_VALUE), "implicit static final primitive wrapper field");
        check(nested.invoke(null).equals(expectedNumber) && nested.invoke(null).equals(expectedNumber)
                && customCalls.getInt(null) == 1, "retained custom bootstrap linked lazily once");
        check(concat.invoke(null).equals("value=static-final"), "retained concat used the resolved field value");
        check(staticFinalInitializations == 1, "repeated dynamic field loads did not rerun initialization");
        check(failedStaticFinalInitializations == 0, "failing holder was not initialized eagerly");
        checkLinkageFailure(initFailure, ExceptionInInitializerError.class);
        // Compare the JVM's replay behavior between the original and protected JARs.
        Throwable replay = invocationFailure(initFailure);
        check(failedStaticFinalInitializations == 1, "failed dynamic field linkage did not retry initialization");
        return replay.getClass().getSimpleName();
    }

    private static void checkLinkageFailure(Method method, Class<? extends LinkageError> expected)
            throws ReflectiveOperationException {
        Throwable failure = invocationFailure(method);
        if (failure.getClass() != expected) {
            throw new AssertionError(method.getName() + " expected " + expected.getSimpleName(), failure);
        }
    }

    private static Throwable invocationFailure(Method method, Object... arguments) throws ReflectiveOperationException {
        try {
            method.invoke(null, arguments);
            throw new AssertionError(method.getName() + " unexpectedly resolved");
        } catch (InvocationTargetException failure) {
            return failure.getCause();
        }
    }

    public static final class StaticFinalValue {
        public static final StaticFinalValue VALUE = new StaticFinalValue();
        public static final long NUMBER = 0x1234_5678_9abc_def0L;
        private static final StaticFinalValue PRIVATE = VALUE;
        public static long MUTABLE;

        static {
            staticFinalInitializations++;
        }

        @Override
        public String toString() {
            return "static-final";
        }
    }

    public static final class FailingStaticFinal {
        public static final Object VALUE = fail();

        private static Object fail() {
            failedStaticFinalInitializations++;
            throw new IllegalStateException("static final holder initialization failed");
        }
    }

    public record BridgeFixture(int value) implements Supplier<Integer> {
        @Override
        public Integer get() {
            return value;
        }

        public int calcRecord(int operand) {
            return operand + 7;
        }
    }

    private static void check(boolean condition, String detail) {
        if (!condition) {
            throw new AssertionError(detail);
        }
    }
}
