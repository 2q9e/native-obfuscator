package modern;

import java.lang.reflect.Modifier;
import java.lang.reflect.InvocationTargetException;
import java.util.Arrays;
import java.util.function.Supplier;

public final class VerifyModern {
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
        System.out.println("condy=42, bootstrapCalls=1, dynamicNull=2, missingType=2, unicode=75/76, record=48, bridge=12");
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
