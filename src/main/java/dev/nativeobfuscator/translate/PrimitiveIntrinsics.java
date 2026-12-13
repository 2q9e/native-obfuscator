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
            var rounded = roundedArithmetic(call, first, second);
            if (rounded != null) return rounded;
            String product = multiply(call, first, second);
            if (product != null) return new Lowering(product, null);
        } else if (call.owner.equals("java/lang/Integer") || call.owner.equals("java/lang/Long")) {
            var division = unsignedDivision(call, first, second);
            if (division != null) return division;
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
        return new Lowering(assign(a, roundedQuotient(a, b, rounding)), guard);
    }

    private static String roundedQuotient(String a, String b, Rounding rounding) {
        String quotient = a + " / " + b;
        if (rounding == Rounding.TRUNCATE) return quotient;
        String adjusts = a + " % " + b + " != 0 && " + roundingSigns(a, b, rounding);
        return quotient + (rounding == Rounding.FLOOR ? " - (" : " + (") + adjusts + ")";
    }

    private static String roundingSigns(String a, String b, Rounding rounding) {
        return "(" + a + " < 0) " + (rounding == Rounding.FLOOR ? "!=" : "==") + " (" + b + " < 0)";
    }

    private static Lowering unsignedDivision(MethodInsnNode call, String first, String second) {
        boolean wide = call.owner.equals("java/lang/Long");
        if (!call.desc.equals(wide ? "(JJ)J" : "(II)I")) return null;
        String operator = switch (call.name) {
            case "divideUnsigned" -> " / ";
            case "remainderUnsigned" -> " % ";
            default -> null;
        };
        if (operator == null) return null;
        String a = first + (wide ? ".j" : ".i");
        String b = second + (wide ? ".j" : ".i");
        String unsigned = wide ? "(uint64_t)" : "(uint32_t)";
        String fromBits = wide ? "bits_j" : "bits_i";
        return new Lowering(assign(a, fromBits + "(" + unsigned + a + operator + unsigned + b + ")"), b + " != 0");
    }

    private static Lowering roundedArithmetic(MethodInsnNode call, String first, String second) {
        Rounding rounding = switch (call.name) {
            case "floorDiv", "floorMod" -> Rounding.FLOOR;
            case "ceilDiv", "ceilMod" -> Rounding.CEIL;
            default -> null;
        };
        if (rounding == null) return null;
        boolean modulus = call.name.endsWith("Mod");
        boolean mixed = call.desc.equals(modulus ? "(JI)I" : "(JI)J");
        boolean wide = mixed || call.desc.equals("(JJ)J");
        if (!wide && !call.desc.equals("(II)I")) return null;

        String a = first + (wide ? ".j" : ".i");
        String b = second + (wide && !mixed ? ".j" : ".i");
        String guard = b + " != 0";
        // C division and remainder are undefined for MIN_VALUE / -1. Java wraps the quotient and returns zero remainder.
        if (!modulus) {
            String minimum = wide ? "INT64_MIN" : "INT32_MIN";
            String quotient = a + " == " + minimum + " && " + b + " == -1 ? " + a + " : " + roundedQuotient(a, b, rounding);
            return new Lowering(assign(a, quotient), guard);
        }

        String remainder = "intrinsic_remainder";
        String code = (wide ? "jlong " : "jint ") + assign(remainder, b + " == -1 ? 0 : " + a + " % " + b) + "\n";
        // The adjusted remainder has magnitude below |b|, including when the mixed overload returns an int.
        String adjustment = rounding == Rounding.FLOOR ? " + " : " - ";
        code += "if (" + remainder + " != 0 && " + roundingSigns(remainder, b, rounding) + ") "
            + assign(remainder, remainder + adjustment + b) + "\n";
        return new Lowering(code + assign(mixed ? first + ".i" : a, (mixed ? "(jint)" : "") + remainder), guard);
    }

    private static String multiply(MethodInsnNode call, String first, String second) {
        if (call.name.equals("multiplyFull") && call.desc.equals("(II)J")) {
            return assign(first + ".j", "(int64_t)" + first + ".i * " + second + ".i");
        }
        boolean signed = call.name.equals("multiplyHigh");
        if (!call.desc.equals("(JJ)J") || (!signed && !call.name.equals("unsignedMultiplyHigh"))) return null;

        String a = first + ".j";
        String b = second + ".j";
        // Multiply 32-bit halves and carry into the high word using only uint64_t arithmetic.
        String code = """
            uint64_t intrinsic_x = (uint64_t)%s;
            uint64_t intrinsic_y = (uint64_t)%s;
            uint64_t intrinsic_x_low = (uint32_t)intrinsic_x;
            uint64_t intrinsic_y_low = (uint32_t)intrinsic_y;
            uint64_t intrinsic_x_high = intrinsic_x >> 32;
            uint64_t intrinsic_y_high = intrinsic_y >> 32;
            uint64_t intrinsic_middle = intrinsic_x_high * intrinsic_y_low + (intrinsic_x_low * intrinsic_y_low >> 32);
            uint64_t intrinsic_high = intrinsic_x_high * intrinsic_y_high + (intrinsic_middle >> 32)
                + ((intrinsic_x_low * intrinsic_y_high + (uint32_t)intrinsic_middle) >> 32);
            """.formatted(a, b);
        if (signed) {
            // Each negative factor is its unsigned value minus 2^64.
            code += "if (" + a + " < 0) intrinsic_high -= intrinsic_y;\n"
                + "if (" + b + " < 0) intrinsic_high -= intrinsic_x;\n";
        }
        return code + assign(a, "bits_j(intrinsic_high)");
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
                case "compress", "expand" -> math ? null : permuteBits(a, b, wide, call.name.equals("expand"));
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

    private static String permuteBits(String value, String mask, boolean wide, boolean expand) {
        String type = wide ? "uint64_t" : "uint32_t";
        String fromBits = wide ? "bits_j" : "bits_i";
        String sourceBit = expand ? "intrinsic_packed_bit" : "intrinsic_mask_bit";
        String resultBit = expand ? "intrinsic_mask_bit" : "intrinsic_packed_bit";
        // Pair each set mask bit with the next low-order bit. Unsigned shifts also cover the sign bit.
        return """
            %1$s intrinsic_input = (%1$s)%2$s;
            %1$s intrinsic_mask = (%1$s)%3$s;
            %1$s intrinsic_result = 0;
            %1$s intrinsic_packed_bit = 1;
            while (intrinsic_mask != 0) {
                %1$s intrinsic_mask_bit = intrinsic_mask & (0U - intrinsic_mask);
                if ((intrinsic_input & %4$s) != 0) intrinsic_result |= %5$s;
                intrinsic_mask &= intrinsic_mask - 1;
                intrinsic_packed_bit <<= 1;
            }
            %2$s = %6$s(intrinsic_result);
            """.formatted(type, value, mask, sourceBit, resultBit, fromBits);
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
