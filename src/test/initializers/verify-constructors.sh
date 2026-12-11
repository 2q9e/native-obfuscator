#!/usr/bin/env bash
set -euo pipefail

tool=${1:?Pass the installed CLI path}
shift
jdk=${JAVA_HOME:?Set JAVA_HOME to the fixture JDK}/bin
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

cat > "$work/Fixture.java" <<'JAVA'
class Parent {
    static int sequence;
    final int parentValue;

    Parent(int number) {
        parentValue = number;
        sequence = sequence * 10 + 1;
    }
}

public final class Fixture extends Parent {
    private final int immutable;
    private int mutable;
    private long wide;

    public Fixture(int value, long weight) {
        super(value);
        this.immutable = value + 10;
        sequence = sequence * 10 + 2;
        for (int i = 0; i < 3; i++) mutable += i;
        try {
            mutable += 9 / value;
        } catch (ArithmeticException expected) {
            mutable -= 50;
        }
        wide = weight * 5;
    }

    public Fixture(int value) {
        this(value, 8);
        sequence = sequence * 10 + 3;
        mutable += 10;
    }

    public Fixture(int value, long weight, boolean alternate) {
        super(120 / value + (int) (weight << 1));
        if (alternate) immutable = value + 20;
        else immutable = value - 20;
        for (int i = 0; i < 3; i++) mutable += value;
        wide = weight + parentValue;
        sequence = sequence * 10 + 4;
    }

    public Fixture(int value, char choice) {
        super(value * 3);
        switch (choice) {
            case 'a' -> immutable = value + 1;
            case 'b' -> immutable = value + 2;
            default -> immutable = value - 1;
        }
        mutable = immutable * 7;
        sequence = sequence * 10 + 5;
    }

    private void show() {
        System.out.println(parentValue + ":" + immutable + ":" + mutable + ":" + wide + ":" + sequence);
    }

    public static void main(String[] args) throws ReflectiveOperationException {
        boolean helperExpected = args[0].equals("native");
        long helpers = java.util.Arrays.stream(Fixture.class.getDeclaredMethods())
            .filter(m -> m.isSynthetic() && java.lang.reflect.Modifier.isNative(m.getModifiers())).count();
        if (helpers != (helperExpected ? 4 : 0)) throw new AssertionError(helpers);
        for (int value : new int[]{0, -7, 3}) {
            sequence = 0;
            new Fixture(value).show();
        }
        for (boolean alternate : new boolean[]{false, true}) {
            sequence = 0;
            new Fixture(-3, 7L, alternate).show();
        }
        for (char choice : new char[]{'a', 'b', 'z'}) {
            sequence = 0;
            new Fixture(7, choice).show();
        }
        sequence = 0;
        try {
            new Fixture(0, 7L, true);
            throw new AssertionError("super argument computation did not throw");
        } catch (ArithmeticException expected) {
            System.out.println(expected.getClass().getName() + ":" + sequence);
        }
    }
}

final class Crossing extends Parent {
    final int immutable;
    int mutable;

    Crossing(int input) {
        super(input);
        if (input < 0) {
            immutable = 7;
            mutable = 21;
        } else {
            immutable = 9;
            mutable = 22;
        }
        mutable++;
    }
}
JAVA
cat > "$work/Unsupported.java" <<'JAVA'
final class Unsupported extends Parent {
    final int immutable;
    int mutable;

    Unsupported(int input) {
        super(input);
        int local = input + 3;
        immutable = local;
        mutable = local * 7;
    }
}
JAVA
"$jdk/javac" --release 21 -Xlint:all,-auxiliaryclass -Werror -d "$work/classes" "$work/Fixture.java" "$work/Unsupported.java"
"$jdk/jar" --create --file "$work/input.jar" --main-class Fixture -C "$work/classes" .
selection=(--input "$work/input.jar" --include 'Fixture#<init>*' --padding-count 1 --padding-seed 51)
"$jdk/java" -Xverify:all -jar "$work/input.jar" original > "$work/expected"
if "$tool" analyze "${selection[@]}" > "$work/default.jsonl" 2>&1; then
    echo 'Constructor candidates unexpectedly accepted without opt-in' >&2
    exit 1
fi
"$tool" harden "${selection[@]}" --outline-constructors --output "$work/native.jar" "$@" > "$work/staged.jsonl"
test "$(grep -c '"result":"native-constructor"' "$work/staged.jsonl")" = 4
"$tool" verify "${selection[@]}" --outline-constructors --staged "$work/native.jar" > "$work/verify.jsonl"
if "$tool" verify "${selection[@]}" --staged "$work/native.jar" > "$work/no-outline.jsonl" 2>&1; then
    echo 'Staged verification unexpectedly accepted a constructor outline without the option' >&2
    exit 1
fi
"$jdk/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED -jar "$work/native.jar" native > "$work/actual"
cmp "$work/expected" "$work/actual"
"$tool" analyze --input "$work/input.jar" --include 'Unsupported#<init>*' --outline-constructors --unsupported retain > "$work/retain.jsonl"
grep -q 'cannot change local variables' "$work/retain.jsonl"
"$tool" analyze --input "$work/input.jar" --include 'Crossing#<init>*' --outline-constructors --unsupported retain > "$work/crossing.jsonl"
grep -q 'a branch or exception handler crosses the split' "$work/crossing.jsonl"
printf '%s\n' 'Constructor outlines matched delegation, computed super arguments, branching final assignments, loops and exceptions.'
