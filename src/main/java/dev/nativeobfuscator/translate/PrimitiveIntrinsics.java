package dev.nativeobfuscator.translate;

import org.objectweb.asm.tree.MethodInsnNode;

import static org.objectweb.asm.Opcodes.INVOKESTATIC;

/** Exact static calls whose bodies can be evaluated after the JVM links the site. */
final class PrimitiveIntrinsics {
    private PrimitiveIntrinsics() {}

    record Lowering(String code, String guard) {}

    static Lowering lower(MethodInsnNode call, String first, String second, String third) {
        if (call.getOpcode() != INVOKESTATIC || call.itf) return null;
        boolean math = call.owner.equals("java/lang/Math") || call.owner.equals("java/lang/StrictMath");
        if (call.owner.equals("java/lang/Math")) {
            if (call.name.equals("clamp") && call.desc.equals("(JII)I")) {
                return new Lowering(first + ".i = " + first + ".j < " + second + ".i ? " + second + ".i : "
                    + first + ".j > " + third + ".i ? " + third + ".i : (jint)" + first + ".j;",
                    second + ".i <= " + third + ".i");
            }
            if (call.name.equals("clamp") && call.desc.equals("(JJJ)J")) {
                return new Lowering(first + ".j = " + first + ".j < " + second + ".j ? " + second + ".j : "
                    + first + ".j > " + third + ".j ? " + third + ".j : " + first + ".j;",
                    second + ".j <= " + third + ".j");
            }
        }
        Floating floating = switch (call.owner) {
            case "java/lang/Float" -> Floating.FLOAT;
            case "java/lang/Double" -> Floating.DOUBLE;
            case "java/lang/Math", "java/lang/StrictMath" -> switch (call.desc.charAt(1)) {
                case 'F' -> Floating.FLOAT;
                case 'D' -> Floating.DOUBLE;
                default -> null;
            };
            default -> null;
        };
        if (floating != null) {
            String code = floating.lower(call, first, second, math);
            return code == null ? null : new Lowering(code, floating.guard(call, first, second));
        }
        if (math) {
            var checked = checkedArithmetic(call, first, second);
            if (checked != null) return checked;
        }
        String code = switch (call.owner) {
            case "java/lang/Integer", "java/lang/Long" ->
                integral(call, first, second, call.owner.equals("java/lang/Long"), false);
            case "java/lang/Math", "java/lang/StrictMath" -> switch (call.desc.charAt(1)) {
                case 'I' -> integral(call, first, second, false, true);
                case 'J' -> integral(call, first, second, true, true);
                default -> null;
            };
            default -> null;
        };
        return code == null ? null : new Lowering(code, null);
    }

    private static Lowering checkedArithmetic(MethodInsnNode call, String first, String second) {
        boolean wide = call.desc.charAt(1) == 'J';
        String atom = wide ? "J" : "I";
        String field = wide ? ".j" : ".i";
        String minimum = wide ? "INT64_MIN" : "INT32_MIN";
        String maximum = wide ? "INT64_MAX" : "INT32_MAX";
        String type = wide ? "jlong" : "jint";
        String a = first + field;
        String b = second + field;
        if (call.desc.equals("(" + atom + atom + ")" + atom)) {
            return switch (call.name) {
                case "addExact" -> checkedBinary(a, b, type, "add", "+");
                case "subtractExact" -> checkedBinary(a, b, type, "sub", "-");
                case "multiplyExact" -> checkedBinary(a, b, type, "mul", "*");
                case "divideExact" -> checkedDivision(a, b, minimum, Rounding.TRUNCATE);
                case "floorDivExact" -> checkedDivision(a, b, minimum, Rounding.FLOOR);
                case "ceilDivExact" -> checkedDivision(a, b, minimum, Rounding.CEIL);
                default -> null;
            };
        }
        if (call.desc.equals("(" + atom + ")" + atom)) {
            return switch (call.name) {
                case "incrementExact" -> new Lowering(assign(a, a + " + 1"), a + " != " + maximum);
                case "decrementExact" -> new Lowering(assign(a, a + " - 1"), a + " != " + minimum);
                case "negateExact" -> new Lowering(assign(a, "-" + a), a + " != " + minimum);
                case "absExact" -> new Lowering(assign(a, a + " < 0 ? -" + a + " : " + a), a + " != " + minimum);
                default -> null;
            };
        }
        if (call.name.equals("multiplyExact") && call.desc.equals("(JI)J"))
            return checkedBinary(a, second + ".i", "jlong", "mul", "*");
        if (call.name.equals("toIntExact") && call.desc.equals("(J)I"))
            return new Lowering(assign(first + ".i", "(jint)" + a), a + " >= INT32_MIN && " + a + " <= INT32_MAX");
        return null;
    }

    private static Lowering checkedBinary(String a, String b, String type, String operation, String operator) {
        // The guard writes to a temporary so the original operands remain available to the Java bridge.
        String guard = "!__builtin_" + operation + "_overflow(" + a + ", " + b + ", &(" + type + "){0})";
        return new Lowering(assign(a, a + " " + operator + " " + b), guard);
    }

    private enum Rounding { TRUNCATE, FLOOR, CEIL }

    private static Lowering checkedDivision(String a, String b, String minimum, Rounding rounding) {
        String guard = b + " != 0 && (" + a + " != " + minimum + " || " + b + " != -1)";
        String quotient = a + " / " + b;
        if (rounding != Rounding.TRUNCATE) {
            boolean floor = rounding == Rounding.FLOOR;
            String adjusts = a + " % " + b + " != 0 && (" + a + " < 0) " + (floor ? "!=" : "==") + " (" + b + " < 0)";
            quotient += (floor ? " - (" : " + (") + adjusts + ")";
        }
        return new Lowering(assign(a, quotient), guard);
    }

    private static String integral(MethodInsnNode call, String first, String second, boolean wide, boolean math) {
        String atom = wide ? "J" : "I";
        String field = wide ? ".j" : ".i";
        String a = first + field;
        String b = second + field;
        String unsigned = wide ? "(uint64_t)" : "(uint32_t)";
        String fromBits = wide ? "bits_j" : "bits_i";
        String ua = unsigned + a;
        String ub = unsigned + b;
        if (call.desc.equals("(" + atom + atom + ")" + atom)) {
            String operation = switch (call.name) {
                case "min" -> assign(a, a + " <= " + b + " ? " + a + " : " + b);
                case "max" -> assign(a, a + " >= " + b + " ? " + a + " : " + b);
                case "sum" -> math ? null : assign(a, fromBits + "(" + ua + " + " + ub + ")");
                default -> null;
            };
            if (operation != null) return operation;
        }
        if (math) {
            if (call.name.equals("abs") && call.desc.equals("(" + atom + ")" + atom))
                return assign(a, fromBits + "(" + a + " < 0 ? 0U - " + ua + " : " + ua + ")");
            return null;
        }
        if (call.desc.equals("(" + atom + atom + ")I")) {
            return switch (call.name) {
                case "compare" -> assign(first + ".i", compare(a, b));
                case "compareUnsigned" -> assign(first + ".i", compare(ua, ub));
                default -> null;
            };
        }
        if (call.name.equals("signum") && call.desc.equals("(" + atom + ")I"))
            return assign(first + ".i", compare(a, "0"));
        if (!call.desc.equals("(" + atom + ")" + atom)) return null;
        return switch (call.name) {
            case "lowestOneBit" -> assign(a, fromBits + "(" + ua + " & (0U - " + ua + "))");
            case "highestOneBit" -> {
                int shift = wide ? 63 : 31;
                String count = wide ? "__builtin_clzll" : "__builtin_clz";
                yield assign(a, ua + " == 0 ? 0 : " + fromBits + "(" + unsigned + "1U << ("
                    + shift + " - " + count + "(" + ua + ")))");
            }
            default -> null;
        };
    }

    private static String compare(String a, String b) {
        return "(" + a + " > " + b + ") - (" + a + " < " + b + ")";
    }

    private static String assign(String destination, String expression) {
        return destination + " = " + expression + ";";
    }

    private enum Floating {
        FLOAT("F", ".f", "I", ".i", "bits_f", "bits_i", "uint32_t", "UINT32_C", "80000000", "7f800000", "7fc00000",
            "3f800000", 23, 127),
        DOUBLE("D", ".d", "J", ".j", "bits_d", "bits_j", "uint64_t", "UINT64_C", "8000000000000000", "7ff0000000000000",
            "7ff8000000000000", "3ff0000000000000", 52, 1023);

        private static final String A = "intrinsic_a";
        private static final String B = "intrinsic_b";
        private static final String RESULT = "intrinsic_bits";
        private final String descriptor;
        private final String field;
        private final String intDescriptor;
        private final String intField;
        private final String fromBits;
        private final String integer;
        private final String unsigned;
        private final String sign;
        private final String infinity;
        private final String canonicalNaN;
        private final String one;
        private final int exponentShift;
        private final int exponentBias;

        Floating(String descriptor, String field, String intDescriptor, String intField, String fromBits, String integer,
                 String unsigned, String macro, String sign, String infinity, String canonicalNaN, String one,
                 int exponentShift, int exponentBias) {
            this.descriptor = descriptor;
            this.field = field;
            this.intDescriptor = intDescriptor;
            this.intField = intField;
            this.fromBits = fromBits;
            this.integer = integer;
            this.unsigned = unsigned;
            this.sign = constant(macro, sign);
            this.infinity = constant(macro, infinity);
            this.canonicalNaN = constant(macro, canonicalNaN);
            this.one = constant(macro, one);
            this.exponentShift = exponentShift;
            this.exponentBias = exponentBias;
        }

        String lower(MethodInsnNode call, String first, String second, boolean math) {
            String a = first + field;
            String b = second + field;
            String single = "(" + descriptor + ")";
            String pair = "(" + descriptor + descriptor + ")";
            if (call.desc.equals(pair + descriptor) && (call.name.equals("min") || call.name.equals("max"))) {
                String relation = call.name.equals("min") ? "<=" : ">=";
                // Unsigned ordered keys keep negative zero below positive zero.
                return read(A, a) + read(B, b)
                    + write(a, orderedKey(A) + " " + relation + " " + orderedKey(B) + " ? " + A + " : " + B);
            }
            if (math) {
                if (call.name.equals("getExponent") && call.desc.equals(single + "I")) {
                    return read(A, a) + assign(first + ".i", "(jint)((" + A + " & " + infinity + ") >> "
                        + exponentShift + ") - " + exponentBias);
                }
                if (call.name.equals("copySign") && call.desc.equals(pair + descriptor)) {
                    return read(A, a) + read(B, b) + write(a, magnitude(A) + " | (" + B + " & " + sign + ")");
                }
                if (call.desc.equals(single + descriptor)) {
                    if (call.name.equals("nextUp")) {
                        return read(A, a) + write(a, magnitude(A) + " == 0 ? (" + unsigned + ")1 : (" + A + " & "
                            + sign + ") != 0 ? " + A + " - 1 : " + A + " == " + infinity + " ? " + A + " : " + A + " + 1");
                    }
                    if (call.name.equals("nextDown")) {
                        return read(A, a) + write(a, magnitude(A) + " == 0 ? (" + sign + " | (" + unsigned
                            + ")1) : (" + A + " & " + sign + ") != 0 ? " + magnitude(A) + " == " + infinity
                            + " ? " + A + " : " + A + " + 1 : " + A + " - 1");
                    }
                    if (call.name.equals("ulp")) {
                        String exponent = "((" + A + " & " + infinity + ") >> " + exponentShift + ")";
                        return read(A, a) + write(a, exponent + " == 0 ? (" + unsigned + ")1 : " + exponent + " <= "
                            + exponentShift + " ? (" + unsigned + ")1 << (" + exponent + " - 1) : " + exponent + " == "
                            + (2 * exponentBias + 1) + " ? " + infinity + " : (" + exponent + " - " + exponentShift
                            + ") << " + exponentShift);
                    }
                }
                if (!call.desc.equals(single + descriptor)) return null;
                return switch (call.name) {
                    case "abs" -> read(A, a) + write(a, magnitude(A));
                    case "signum" -> read(A, a) + write(a, magnitude(A) + " == 0 ? " + A + " : (" + A + " & " + sign + ") | " + one);
                    default -> null;
                };
            }
            if (call.name.equals("compare") && call.desc.equals(pair + "I")) {
                // Java compares every NaN as the same value above positive infinity.
                return read(A, a) + read(B, b) + "if (" + isNaN(A) + ") " + assign(A, canonicalNaN) + "\n"
                    + "if (" + isNaN(B) + ") " + assign(B, canonicalNaN) + "\n"
                    + assign(first + ".i", compare(orderedKey(A), orderedKey(B)));
            }
            if (call.desc.equals(single + "Z")) {
                String test = switch (call.name) {
                    case "isNaN" -> isNaN(A);
                    case "isInfinite" -> magnitude(A) + " == " + infinity;
                    case "isFinite" -> magnitude(A) + " < " + infinity;
                    default -> null;
                };
                if (test != null) return read(A, a) + assign(first + ".i", test);
            }
            String prefix = this == FLOAT ? "float" : "double";
            String cap = this == FLOAT ? "Int" : "Long";
            if (call.desc.equals(single + intDescriptor)) {
                if (call.name.equals(prefix + "ToRaw" + cap + "Bits"))
                    return read(A, a) + assign(first + intField, integer + "(" + A + ")");
                if (call.name.equals(prefix + "To" + cap + "Bits"))
                    return read(A, a) + assign(first + intField, integer + "(" + isNaN(A) + " ? " + canonicalNaN + " : " + A + ")");
            }
            if (call.name.equals((this == FLOAT ? "intBitsToFloat" : "longBitsToDouble"))
                    && call.desc.equals("(" + intDescriptor + ")" + descriptor))
                return assign(a, fromBits + "((" + unsigned + ")" + first + intField + ")");
            return null;
        }

        private String guard(MethodInsnNode call, String first, String second) {
            // Leave JDK and architecture dependent NaN payload behavior to the original call.
            String rawBits = this == FLOAT ? "raw_f_bits" : "raw_d_bits";
            String firstFiniteOrInfinite = notNaN(rawBits + "(" + first + field + ")");
            return switch (call.name) {
                case "min", "max", "copySign" -> firstFiniteOrInfinite + " && " + notNaN(rawBits + "(" + second + field + ")");
                case "abs", "signum", "nextUp", "nextDown", "ulp" -> firstFiniteOrInfinite;
                case "intBitsToFloat", "longBitsToDouble" -> notNaN("(" + unsigned + ")" + first + intField);
                default -> null;
            };
        }

        private static String constant(String macro, String hex) { return macro + "(0x" + hex + ")"; }

        private String magnitude(String bits) { return "(" + bits + " & ~" + sign + ")"; }

        private String isNaN(String bits) { return magnitude(bits) + " > " + infinity; }

        private String notNaN(String bits) { return magnitude(bits) + " <= " + infinity; }

        private String orderedKey(String bits) {
            return "((" + bits + " & " + sign + ") != 0 ? ~" + bits + " : " + bits + " ^ " + sign + ")";
        }

        private String read(String bits, String value) {
            return unsigned + " " + bits + ";\nmemcpy(&" + bits + ", &" + value + ", sizeof " + bits + ");\n";
        }

        private String write(String destination, String expression) {
            return unsigned + " " + assign(RESULT, expression) + "\nmemcpy(&" + destination + ", &"
                + RESULT + ", sizeof " + RESULT + ");";
        }
    }
}
