#!/usr/bin/env bash
set -euo pipefail
tool=$1
jdk=${JAVA_HOME:?Set JAVA_HOME to the JDK under test}/bin
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/InitCases.java" <<'JAVA'
public final class InitCases {
    private static int parentRuns;
    public static class Parent { static { parentRuns++; } }
    public static class Safe extends Parent {
        private static int value;
        private static long wide;
        static { int n = 5; value = n * 7; wide = -9L; }
        public static long read() { return value + wide + parentRuns; }
    }
    public static class Fails {
        private static long value;
        static { long divisor = 0; value = 1L / divisor; }
    }
    public static class Primitive {
        private static int before;
        private static short after;
        private static float fraction;
        private static double negativeZero;
        static {
            float divisor = 4.0f;
            before = after;
            after = (short) 0x1ff02;
            fraction = after / divisor;
            negativeZero = -0.0d;
        }
        public static boolean values() {
            return before == 0 && after == -254 && fraction == -63.5f
                && Double.doubleToRawLongBits(negativeZero) == Long.MIN_VALUE;
        }
    }
    public static class Branch {
        private static int first;
        private static int result;
        static {
            first = first == 0 ? 7 : 100;
            int divisor = 0;
            if (first == 7 && first < 10) {
                result = first * 2;
            } else {
                result = first / divisor;
            }
            result += first < 0 ? first / divisor : 3;
        }
        public static int read() { return result; }
    }
    public static class Loop {
        private static int value;
        static { for (int i = 0; i < 4; i++) value += i; }
        public static int read() { return value; }
    }
    public static class Final {
        public static final int value;
        static { int n = 6; value = n * 7; }
    }
    public static class CycleA {
        static int value = CycleB.value + 3;
        public static int read() { return value; }
    }
    public static class CycleB { static int value = CycleA.value + 1; }
}
JAVA
cat > "$work/Harness.java" <<'JAVA'
import java.net.*;
import java.nio.file.*;
import java.lang.reflect.*;
import java.util.*;
import java.util.concurrent.*;
public class Harness {
    static void check(boolean value) { if (!value) throw new AssertionError(); }
    static Class<?> load(ClassLoader loader, String name, boolean initialize) throws Exception {
        return Class.forName("InitCases$" + name, initialize, loader);
    }
    static void inspect(Path jar, boolean converted) throws Exception {
        try (var loader = new URLClassLoader(new URL[]{jar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            var safe = load(loader, "Safe", false);
            for (String name : new String[]{"Safe", "Fails", "Primitive", "Branch", "Loop", "Final", "CycleA", "CycleB", "Parent"}) {
                var nested = load(loader, name, false);
                boolean helper = Arrays.stream(nested.getDeclaredMethods())
                    .anyMatch(m -> m.getName().equals("$$native$initialize")
                        && Modifier.isNative(m.getModifiers()) && Modifier.isPrivate(m.getModifiers()));
                check(helper == (converted && (name.equals("Safe") || name.equals("Fails") || name.equals("Primitive") || name.equals("Branch"))));
            }
            var read = safe.getMethod("read");
            check(Modifier.isNative(read.getModifiers()) == converted);
            try (var pool = Executors.newFixedThreadPool(4)) {
                List<Callable<Long>> calls = Collections.nCopies(20, () -> (long) read.invoke(null));
                for (var value : pool.invokeAll(calls)) check(value.get() == 27);
            }
            try {
                load(loader, "Fails", true);
                throw new AssertionError();
            } catch (ExceptionInInitializerError expected) {
                check(expected.getCause() instanceof ArithmeticException);
                check(expected.getCause().getMessage().equals("/ by zero"));
            }
            try {
                load(loader, "Fails", true);
                throw new AssertionError();
            } catch (NoClassDefFoundError expected) {
                check(expected.getCause() instanceof ExceptionInInitializerError);
            }
            check((boolean) load(loader, "Primitive", true).getMethod("values").invoke(null));
            check((int) load(loader, "Branch", true).getMethod("read").invoke(null) == 17);
            check((int) load(loader, "Loop", true).getMethod("read").invoke(null) == 6);
            check(load(loader, "Final", true).getField("value").getInt(null) == 42);
            check((int) load(loader, "CycleA", true).getMethod("read").invoke(null) == 4);
        }
    }
    public static void main(String[] args) throws Exception {
        for (int i = 0; i < 2; i++) {
            inspect(Path.of(args[0]), false);
            inspect(Path.of(args[1]), true);
        }
    }
}
JAVA
"$jdk/javac" --release 21 -d "$work/classes" "$work/InitCases.java"
"$jdk/javac" --release 21 -d "$work/harness" "$work/Harness.java"
"$jdk/jar" --create --file "$work/original.jar" -C "$work/classes" .
selection=(--input "$work/original.jar" --include 'InitCases$*#<clinit>()V' --include 'InitCases$Safe#read()J' --unsupported retain --padding off)
"$tool" harden "${selection[@]}" --output "$work/staged.jar" > "$work/report"
"$tool" verify "${selection[@]}" --staged "$work/staged.jar" > "$work/verify"
"$jdk/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED -cp "$work/harness" Harness "$work/original.jar" "$work/staged.jar" > "$work/runtime"
if [[ -s "$work/runtime" ]]; then cat "$work/runtime"; exit 1; fi
python3 - "$work/report" "$work/verify" <<'PY'
import json, sys
with open(sys.argv[1]) as file:
    records = [json.loads(line) for line in file]
selected = {r["method"] for r in records if r.get("result") == "selected"}
assert selected == {"InitCases$Safe#<clinit>()V", "InitCases$Safe#read()J", "InitCases$Fails#<clinit>()V", "InitCases$Primitive#<clinit>()V",
                    "InitCases$Branch#<clinit>()V"}, selected
assert any(r.get("method") == "InitCases$Loop#<clinit>()V" and r.get("result") == "retained"
           and "later instruction" in r["reason"] for r in records)
assert any(r.get("method") == "InitCases$Final#<clinit>()V" and r.get("result") == "retained"
           and "mutable" in r["reason"] for r in records)
with open(sys.argv[2]) as file:
    assert [json.loads(line) for line in file][-1]["status"] == "verified"
PY
echo 'Static initializer subset matched JVM behavior'
