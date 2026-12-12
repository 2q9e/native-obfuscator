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
    public static class Switches {
        private static int value;
        static {
            for (int i = -1; i < 5; i++) {
                switch (i) {
                    case 0, 1 -> value += 3;
                    case 2 -> value *= 2;
                    case 3 -> value += 10;
                    default -> value -= 4;
                }
            }
            for (int i = 0; i < 4; i++) {
                switch (i * 1000) {
                    case 0 -> value += 10;
                    case 1000, 3000 -> value += 100;
                    default -> value -= 5;
                }
            }
        }
        public static int read() { return value; }
    }
    public static class StackValues {
        private static int narrow;
        private static long wide;
        private static long first;
        private static long second;
        static {
            narrow = 7;
            wide = 19L;
            first = second = ((long)narrow++ << 32) | wide++;
        }
        public static boolean values() {
            return narrow == 8 && wide == 20L && first == 0x700000013L && first == second;
        }
    }
    public static class Reference {
        private static String name;
        private static int[] counts;
        static {
            name = new StringBuilder(Dependency.start()).append("ed").toString();
            counts = new int[] {name.length(), 0};
            try {
                counts[1] = Integer.parseInt(name);
            } catch (NumberFormatException expected) {
                counts[1] = name.indexOf('e');
            }
        }
        public static String read() { return name + ":" + counts[0] + ":" + counts[1]; }
    }
    public static class Dependency {
        private static String base = "initializ";
        public static String start() { return base; }
    }
    public static class Volatile {
        private static volatile int value;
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
            var nativeInitializers = Set.of("Safe", "Fails", "Primitive", "Branch", "Loop", "Switches", "StackValues",
                    "Reference", "Dependency");
            for (String name : new String[]{"Safe", "Fails", "Primitive", "Branch", "Loop", "Switches", "StackValues",
                    "Reference", "Dependency", "Volatile", "Final", "CycleA", "CycleB", "Parent"}) {
                var nested = load(loader, name, false);
                boolean helper = Arrays.stream(nested.getDeclaredMethods())
                    .anyMatch(m -> m.getName().equals("$$native$initialize")
                        && Modifier.isNative(m.getModifiers()) && Modifier.isPrivate(m.getModifiers()));
                check(helper == (converted && nativeInitializers.contains(name)));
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
            check((int) load(loader, "Switches", true).getMethod("read").invoke(null) == 215);
            check((boolean) load(loader, "StackValues", true).getMethod("values").invoke(null));
            check(load(loader, "Reference", true).getMethod("read").invoke(null).equals("initialized:11:9"));
            check((int) load(loader, "Volatile", true).getMethod("read").invoke(null) == 6);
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
"$jdk/javap" -p -c "$work/classes/InitCases\$Switches.class" > "$work/switches"
grep -Fq tableswitch "$work/switches"
grep -Fq lookupswitch "$work/switches"
"$jdk/javap" -p -c "$work/classes/InitCases\$StackValues.class" > "$work/stack-values"
grep -Eq '[[:space:]]dup2[[:space:]]*$' "$work/stack-values"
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
                    "InitCases$Branch#<clinit>()V", "InitCases$Loop#<clinit>()V", "InitCases$Switches#<clinit>()V",
                    "InitCases$StackValues#<clinit>()V", "InitCases$Reference#<clinit>()V",
                    "InitCases$Dependency#<clinit>()V"}, selected
for name in ("Volatile", "Final", "CycleA", "CycleB"):
    assert any(r.get("method") == f"InitCases${name}#<clinit>()V" and r.get("result") == "retained"
               and "mutable" in r["reason"] for r in records), name
assert all(r["jvmBridges"]["instructions"] == 0 for r in records
           if r.get("result") == "selected" and r["method"].endswith("#<clinit>()V")
           and r["method"] not in {"InitCases$Reference#<clinit>()V", "InitCases$Dependency#<clinit>()V"})
assert any(r.get("method") == "InitCases$Reference#<clinit>()V" and r.get("result") == "selected"
           and r["jvmBridges"]["instructions"] > 0 for r in records)
with open(sys.argv[2]) as file:
    assert [json.loads(line) for line in file][-1]["status"] == "verified"
PY
echo 'Static initializer subset matched JVM behavior'
