import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.net.http.HttpConnectTimeoutException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.function.Function;
import java.util.function.IntUnaryOperator;
import java.util.function.LongSupplier;
import java.util.function.LongUnaryOperator;
import javax.management.Attribute;
import javax.management.AttributeList;

/** Differential fixture: helper targets remain Java unless explicitly selected. */
public class Coverage {
    private int count = 7;
    private long wide = Long.MIN_VALUE;
    private Object object;
    private static long total = 9;
    private static Object shared;
    private static int effects;
    private byte signedByte;
    private char unsignedChar;
    private short signedShort;
    private boolean flag;
    private float fraction;
    private double precise;

    public static long covSummary(int[] values) {
        long sum = 0;
        for (int i = 0; i < values.length; i++) sum += values[i];
        return sum;
    }
    public static int covInt(int[] a, int i, int v) { a[i] = v; return a[i]; }
    public static long covLong(long[] a, int i, long v) { return a[i] += v; }
    public static float covFloat(float[] a, int i, float v) { a[i] = v; return a[i]; }
    public static double covDouble(double[] a, int i, double v) { return a[i] += v; }
    public static int covByte(byte[] a, int i, int v) { a[i] = (byte)v; return a[i]; }
    public static int covBoolean(boolean[] a, int i, boolean v) { a[i] = v; return a[i] ? 1 : 0; }
    public static int covChar(char[] a, int i, int v) { a[i] = (char)v; return a[i]; }
    public static int covShort(short[] a, int i, int v) { a[i] = (short)v; return a[i]; }
    public static boolean covReference(Object[] a, int i, Object v) { a[i] = v; return a[i] == v; }
    public static boolean covNested(int[][] a, int i, int[] v) { a[i] = v; return a[i] == v; }
    public static int covLength(Object[] a) { return a.length; }
    public int covFields(Object v, int delta) { object = v; count += delta; wide += delta; return object == v ? count + (int)wide : -1; }
    public static boolean covStaticFields(Object v, long delta) { shared = v; total += delta; return shared == v && total != 0; }
    private static final class StaticStateSubclass extends Coverage {
        static Object shared = new Object();
        static long total = 160;
    }
    public static int covReceiverField(Coverage receiver) { return receiver.count; }
    public double covTypedFields(byte b, char c, short s, boolean z, float f, double d) {
        signedByte = b; unsignedChar = c; signedShort = s; flag = z; fraction = f; precise = d;
        return signedByte + unsignedChar + signedShort + (flag ? 1 : 0) + fraction + precise;
    }
    public static int covNarrowCalls(byte b, char c, short s, boolean z) { return byteCall(b) + charCall(c) + shortCall(s) + (booleanCall(z) ? 1 : 0); }
    private static byte byteCall(byte b) { return b; }
    private static char charCall(char c) { return c; }
    private static short shortCall(short s) { return s; }
    private static boolean booleanCall(boolean z) { return z; }
    public static float covFloatCall(float f) { return floatCall(f); }
    private static float floatCall(float f) { return f; }
    public static double covDoubleCall(double d) { return doubleCall(d); }
    private static double doubleCall(double d) { return d; }
    public static long covStaticCall(long a, double b, byte c, char d, short e, boolean f) { return helper(a, b, c, d, e, f); }
    private static long helper(long a, double b, byte c, char d, short e, boolean f) { return a + (long)b + c + d + e + (f ? 1 : 0); }
    public int covVirtualCall(Coverage receiver, int a) { return receiver.dispatch(a); }
    public int dispatch(int a) { return count + a; }
    public int covPrivateCall(int a) { return privateCall(a); }
    private int privateCall(int a) { return count - a; }
    public static int covCallArray(int[] v, int i) { return arrayIdentity(v)[i]; }
    private static int[] arrayIdentity(int[] v) { return v; }
    public static boolean covCallIdentity(Object v) { return identity(v) == v; }
    private static Object identity(Object v) { return v; }
    public Coverage covReturnThis() { return this; }
    public static String covReturnString(String value, boolean keep) { return keep ? value : null; }
    public static Object[][] covReturnCovariant(String[][] value) { return value; }
    public static int[] covReturnArray(int[][] value, int index) { return value[index]; }
    public static Object covReturnMerged(boolean chooseLeft, String left, Integer right) {
        return chooseLeft ? left : right;
    }
    public static Object covReturnCall(Object value, int denominator) { return StaticPeer.identity(value, denominator); }
    public static String[][] covCheckedArray(Object value) { return (String[][]) value; }
    public static boolean covInstanceOfArray(Object value) { return value instanceof String[][]; }
    public static int covPrimitiveArrayTypes(Object value) {
        int bits = value instanceof int[] ? 1 : 0;
        if (value instanceof long[][]) bits |= 2;
        if (value instanceof boolean[]) bits |= 4;
        return bits;
    }
    public static int[] covPrimitiveArrayClone(int[] values) { return values.clone(); }
    public static long[][] covPrimitiveMatrixClone(long[][] values) { return values.clone(); }
    public static String[] covReferenceArrayClone(String[] values) { return values.clone(); }
    public static int covPrimitiveCloneLoop(int[] values, int count) {
        int total = 0;
        for (int i = 0; i < count; i++) total += values.clone()[0];
        return total;
    }
    public static int covPrimitiveCloneHandler(int[] values) {
        try { return values.clone().length; }
        catch (NullPointerException expected) { return -1; }
    }
    public static int covDirectTypeTests(Object value) {
        int any = value instanceof Object ? 4 : 0;
        return any + (value instanceof Coverage ? 1 : 0);
    }

    private int covInstanceTypeTest(Object value) { return value instanceof Coverage ? 1 : 0; }

    public static byte[] covAllocatePrimitiveArray(int length) { return new byte[length]; }
    public static int[] covAllocateFixedIntArray() { return new int[127]; }
    public static boolean[] covAllocateFixedBooleanArray() { return new boolean[5]; }
    public static String[][] covAllocateReferenceArray(int length) { return new String[length][]; }
    public static long[][][] covAllocateDimensions(int a, int b) { return new long[a][b][]; }
    public static int covAllocationLoop(int count) {
        int size = 0;
        for (int i = 0; i < count; i++) size += new int[i].length;
        return size;
    }
    public static int covCastLoop(Object value, int count) {
        int nonNull = 0;
        for (int i = 0; i < count; i++) if ((String) value != null) nonNull++;
        return nonNull;
    }
    private static int literalInitializations;
    private static final class LazyLiteral {
        static { literalInitializations++; }
        static int initialize() { return literalInitializations; }
    }
    public static String covStringLiteral() { return "jni\0\uD83D\uDE00"; }
    public static Class<?> covClassLiteral() { return LazyLiteral.class; }
    public static Class<?> covArrayLiteral() { return LazyLiteral[][].class; }
    public static int covLiteralLoop(int steps) {
        int matches = 0;
        for (int i = 0; i < steps; i++) if (LazyLiteral.class == covClassLiteral()) matches++;
        return matches;
    }
    private static int linkState;
    private static class StaticBase {
        static { linkState += 1; }
        static int inherited(int value) { return value + 5; }
    }
    private static final class StaticChild extends StaticBase {
        static { linkState += 10; }
        static int own(int value) { return value - 3; }
    }
    private interface StaticInterface {
        static long combine(long value, double fraction, int[] data) { return value + (long)fraction + data[0]; }
    }
    private static class StaticPeer {
        private static Object identity(Object value, int denominator) {
            int ignored = 1 / denominator;
            return value;
        }
        static int inspect(DispatchPeer peer, VirtualPeer[] values) {
            return (int) peer.fold(13, 4) + (values == null ? 0 : values.length);
        }
    }
    private static class StaticFail {
        static { fail(); }
        private static void fail() { linkState += 100; throw new IllegalStateException(); }
        static void run() {}
    }
    public static int covLinkageLazy(boolean take, int value) { return take ? StaticChild.inherited(value) : value; }
    public static int covLinkageOwn(int value) { return StaticChild.own(value); }
    public static long covLinkageInterface(long value, double fraction, int[] data) {
        return StaticInterface.combine(value, fraction, data);
    }
    public static boolean covLinkagePrivate(Object value, int denominator) {
        Object returned = StaticPeer.identity(value, denominator);
        effects++;
        return returned == value;
    }
    public static void covLinkageFailedInit() { StaticFail.run(); effects++; }
    public static int covPending(int denominator) { throwing(denominator); effects++; return effects; }
    private static void throwing(int denominator) { effects += 10 / denominator; }
    public static int covPendingArray(int[] a, int i) { int value = a[i]; effects++; return value; }

    // These must be retained, with explicit diagnostics.
    private static int fieldState;
    private static class FieldBase {
        static { fieldState += 1; }
        static int count = 12;
    }
    private static final class FieldChild extends FieldBase {
        static { fieldState += 10; }
    }
    private static final class FieldPeer {
        private Object reference;
        private volatile VirtualPeer subtype;
        private long wide;
        private volatile int published;
    }
    public static int covExternalSystemField() { return System.out == null ? 0 : 1; }
    public static int covExternalStaticField(boolean read) {
        if (!read) return 0;
        FieldChild.count += 5;
        return FieldChild.count;
    }
    private static long covExternalInstanceFields(FieldPeer peer, Object token, long delta) {
        peer.reference = token;
        peer.wide += delta;
        effects++;
        return peer.reference == token ? peer.wide : 0;
    }
    private static int covExternalVolatile(FieldPeer peer, int value) {
        peer.published = value;
        return peer.published;
    }
    private static class VirtualPeer {
        int scale(int value) { return value * 2; }
        protected Object echo(Object value, RuntimeException failure) {
            if (failure != null) throw failure;
            return value;
        }
    }
    private static final class VirtualChild extends VirtualPeer {
        @Override int scale(int value) { return value * 3; }
    }
    private VirtualPeer subtype;
    private static VirtualPeer subtypeStatic;
    private static List<Integer> platformField;
    private static List<Object> unknownField;

    private static VirtualPeer covReturnSubtype(VirtualChild value) { return value; }
    private static VirtualPeer[] covReturnArraySubtype(VirtualChild[] value) { return value; }
    private static VirtualPeer covJoinSuperclass(boolean chooseLeft, VirtualChild left, SuperDispatch right) {
        return chooseLeft ? left : right;
    }
    private static VirtualPeer covJoinArrayElement(boolean chooseLeft, VirtualChild[][] left, SuperDispatch[][] right) {
        return (chooseLeft ? left : right)[0][0];
    }
    private static Cloneable covArrayCloneable(int[] value) { return value; }
    private static Serializable[] covArraySerializable(int[][] value) { return value; }
    private static void covStoreSubtype(Coverage receiver, VirtualChild value) {
        receiver.subtype = value;
        subtypeStatic = value;
    }
    private static void covStoreSubtypeBridge(FieldPeer receiver, VirtualChild value) { receiver.subtype = value; }
    public static List<Integer> covPlatformReturn(ArrayList<Integer> value) { return value; }
    public static List<?>[] covPlatformArrayReturn(ArrayList<?>[] value) { return value; }
    public static void covPlatformField(ArrayList<Integer> value) { platformField = value; }
    public static List<Object> rejectUnknownReturn(AttributeList value) { return value; }
    public static void rejectUnknownField(AttributeList value) { unknownField = value; }

    private static int inheritedInitializations;

    private interface LazyInheritedField {
        int INHERITED = initializeInheritedField();
    }

    private static int initializeInheritedField() { return ++inheritedInitializations; }

    private static class InheritedBase {
        int instanceValue = 13;
        static int staticValue = 7;

        static int inheritedStatic(int value) { return value * 2; }
        int inheritedInstance(int value) { return value * 3; }
    }

    private static class InheritedOwner extends InheritedBase implements LazyInheritedField {
        static int covInheritedLazy(boolean read) { return read ? INHERITED : 0; }
        static int covInheritedStatic(int delta) {
            staticValue += delta;
            return inheritedStatic(staticValue);
        }
        static int covInheritedInstance(InheritedOwner receiver, int delta) {
            receiver.instanceValue += delta;
            return receiver.inheritedInstance(receiver.instanceValue);
        }
    }

    private static final class InheritedOverride extends InheritedOwner {
        @Override int inheritedInstance(int value) { return value * 5; }
    }

    private interface DispatchPeer {
        default long fold(long value, double fraction) { return value + (long)fraction; }
    }
    private static class DefaultDispatch implements DispatchPeer {}
    private static final class InheritedDispatch extends DefaultDispatch {}
    private static final class OverrideDispatch implements DispatchPeer {
        @Override public long fold(long value, double fraction) { return value - (long)fraction; }
    }
    private interface LeftMetric { int metric(); }
    private interface RightMetric { int weight(); }
    private record FirstMetric(int metric, int weight) implements LeftMetric, RightMetric {}
    private record SecondMetric(int metric, int weight) implements RightMetric, LeftMetric {}
    private record MetricBox(LeftMetric value) {}
    private static final class MetricSink {
        private volatile RightMetric metric;
        static int read(LeftMetric metric) { return metric.metric(); }
    }
    private static int covInterfaceChoiceDispatch(boolean first, FirstMetric left, SecondMetric right) {
        LeftMetric metric = first ? left : right;
        return metric.metric();
    }
    private static int covInterfaceChoiceArgument(boolean first, FirstMetric left, SecondMetric right) {
        return MetricSink.read(first ? left : right);
    }
    private static int localAcceptsMetric(LeftMetric metric) { return metric == null ? -1 : metric.metric(); }
    private static int covSameClassInterfaceChoice(boolean first, FirstMetric left, SecondMetric right) {
        return localAcceptsMetric(first ? left : right);
    }
    private static RightMetric covInterfaceChoiceReturn(boolean first, FirstMetric left, SecondMetric right) {
        return first ? left : right;
    }
    private static void covInterfaceChoiceField(MetricSink sink, boolean first, FirstMetric left, SecondMetric right) {
        sink.metric = first ? left : right;
    }
    private static RightMetric[] covInterfaceChoiceArray(boolean first, FirstMetric[] left, SecondMetric[] right) {
        return first ? left : right;
    }
    private static LeftMetric covInterfaceChoiceConstructor(boolean first, FirstMetric left, SecondMetric right) {
        LeftMetric value = first ? left : right;
        return new MetricBox(value).value();
    }
    private static int covInterfaceChoiceElement(boolean first, FirstMetric[][] left, SecondMetric[][] right) {
        RightMetric[][] values = first ? left : right;
        return values[0][0].weight();
    }
    private static int covInterfaceChoiceLoop(FirstMetric left, SecondMetric right, int count) {
        LeftMetric metric = left;
        for (int i = 0; i < count; i++) metric = (i & 1) == 0 ? right : left;
        return metric.metric();
    }
    private static int covPlatformInterfaceChoice(boolean first, String value, StringBuilder builder) {
        CharSequence text = first ? value : builder;
        return text.length();
    }
    private static final class SuperDispatch extends VirtualPeer implements DispatchPeer {
        @Override int scale(int value) { return value * 7; }
        @Override public long fold(long value, double fraction) { return value - (long) fraction; }
        int covClassSuper(int value) { return super.scale(value); }
        long covInterfaceSuper(long value, double fraction) { return DispatchPeer.super.fold(value, fraction); }
        Object covClassSuperCatch(Object token, RuntimeException failure) {
            try { return super.echo(token, failure); }
            catch (RuntimeException caught) { return caught; }
        }
    }
    public static int covExternalVirtual(String value) { return value.length(); }
    private static int covExternalOverride(VirtualPeer peer, int value) { return peer.scale(value); }
    private static long covInterfaceDispatch(DispatchPeer peer, long value, double fraction) {
        return peer.fold(value, fraction);
    }
    private static int covHierarchyReceiver(VirtualChild peer, int value) {
        VirtualPeer receiver = peer;
        return receiver.scale(value);
    }
    private static long covHierarchyInterface(InheritedDispatch peer, long value, double fraction) {
        DispatchPeer receiver = peer;
        return receiver.fold(value, fraction);
    }
    private static int covHierarchyArguments(InheritedDispatch peer, VirtualChild[] values) {
        return StaticPeer.inspect(peer, values);
    }
    private static DispatchPeer covHierarchyJoin(boolean chooseLeft, InheritedDispatch left, DefaultDispatch right) {
        return chooseLeft ? left : right;
    }
    private static DispatchPeer covHierarchyAlternatives(boolean chooseLeft, InheritedDispatch left, OverrideDispatch right) {
        return chooseLeft ? left : right;
    }
    private static int localAcceptsParent(VirtualPeer peer) { return peer.scale(5); }
    private static int covSameClassSubtype(VirtualChild peer) { return localAcceptsParent(peer); }
    public static void covPlatformArgument(ArrayList<Integer> values) { Collections.reverse(values); }
    public static int covPlatformReceiver(ArrayList<Integer> values) {
        Collection<Integer> receiver = values;
        return receiver.size();
    }
    public static void rejectUnknownHierarchy(AttributeList values) { Collections.reverse(values); }
    private static int covPlatformModuleDesktop(boolean first, java.awt.Rectangle rectangle, java.awt.geom.Path2D.Float path) {
        java.awt.Shape shape = first ? rectangle : path;
        return shape.getBounds().width;
    }
    private static java.util.Date covPlatformModuleSql(boolean first, java.sql.Timestamp timestamp, java.sql.Date date) {
        return first ? timestamp : date;
    }
    private static java.io.IOException covPlatformModuleHttp(HttpConnectTimeoutException failure) {
        return failure;
    }
    private static class AllocationPeer {
        final long amount;
        final String label;
        static { fieldState += 100; }
        AllocationPeer(long amount, String label) {
            if (amount == 0) throw new IllegalArgumentException();
            this.amount = amount;
            this.label = label;
        }
    }
    public static Object covAllocateObject() { return new Object(); }
    private static AllocationPeer covConstruct(long amount, String label, boolean allocate) {
        if (!allocate) return null;
        AllocationPeer built = new AllocationPeer(amount, label);
        effects++;
        return built;
    }
    private static int constructionTrace;
    private static int constructorLiteralInitializations;
    private static int constructionAdjustment = 17;

    private record ExpressionAllocation(int value, String label, long offset) {
        static { constructionTrace = constructionTrace * 10 + 1; }
        private ExpressionAllocation { constructionTrace = constructionTrace * 10 + 4; }
    }

    static final class LiteralConstruction {
        static { constructorLiteralInitializations++; }
        LiteralConstruction(Class<?> type) {
            throw new AssertionError("Missing constructor argument unexpectedly resolved: " + type);
        }
    }

    private static int constructionArgument(int value, RuntimeException failure) {
        constructionTrace = constructionTrace * 10 + 2;
        if (failure != null) throw failure;
        return value * 3;
    }

    private static long constructionOffset(long value) {
        constructionTrace = constructionTrace * 10 + 3;
        return value + 11;
    }

    @java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)
    private @interface ConstructorLabel {
        String value();
    }

    @ConstructorLabel("method")
    private static ExpressionAllocation covConstructExpression(boolean take, @ConstructorLabel("argument") int value,
                                                               long offset, RuntimeException failure) {
        if (!take) return null;
        return new ExpressionAllocation(
            constructionArgument(value, failure) + constructionAdjustment,
            "jni-construction",
            constructionOffset(offset + offset));
    }

    private static String covConstructFromArray(double[] values, int index, CharSequence text) {
        return new StringBuilder(
            ((int) (values[index] * 2.5) & 127) + text.length())
            .append(text)
            .toString();
    }

    private static int dynamicConstructionTrace;

    private record DynamicAllocation(String label, LongSupplier supplier) {
        static { recordDynamicStep(1); }
        private DynamicAllocation { recordDynamicStep(3); }
    }

    private static void recordDynamicStep(int step) {
        dynamicConstructionTrace = dynamicConstructionTrace * 10 + step;
    }

    private static Object dynamicConstructionArgument(Object value) {
        recordDynamicStep(2);
        return value;
    }

    private static DynamicAllocation covConstructDynamic(boolean take, Object value, long amount) {
        if (!take) return null;
        return new DynamicAllocation("dynamic:" + dynamicConstructionArgument(value), () -> amount + 11);
    }

    private long covConstructField(int divisor) {
        try { return 41L + new ExpressionAllocation(count / divisor, "field", wide + 11L).value(); }
        catch (ArithmeticException failure) { return -1; }
    }

    public static Object covConditionalAllocation(int size) { return new StringBuilder(size < 0 ? -size : size); }

    private record ReferenceAllocation(String text) {}

    private static String covReferenceBranchAllocation(boolean present, String text) {
        return new ReferenceAllocation(present ? text : null).text();
    }

    private static String covConstructorSubtype(String text) {
        return new StringBuilder(new StringBuffer(text)).toString();
    }

    private static int nestedConstructionTrace;
    private static IllegalStateException nestedConstructionFailure;

    private record NestedBranchOuter(long prefix, NestedBranchInner inner) {
        static { nestedConstructionTrace = nestedConstructionTrace * 10 + 1; }
        private NestedBranchOuter { nestedConstructionTrace = nestedConstructionTrace * 10 + 6; }
    }

    private record NestedBranchInner(String text, double amount) {
        static { nestedConstructionTrace = nestedConstructionTrace * 10 + 2; }
        private NestedBranchInner { nestedConstructionTrace = nestedConstructionTrace * 10 + 5; }
    }

    private static String nestedBranchArgument(int step, String text, IllegalStateException failure) {
        nestedConstructionTrace = nestedConstructionTrace * 10 + step;
        if (failure != null) throw failure;
        return text;
    }

    private static NestedBranchOuter covNestedBranchConstruction(boolean first, int key, String text,
                                                                 IllegalStateException failure) {
        try {
            return new NestedBranchOuter(17L, new NestedBranchInner(
                first ? nestedBranchArgument(3, text, failure) : nestedBranchArgument(4, null, null),
                switch (key) { case 0 -> 2.5; case 1 -> 4.5; default -> 6.5; }));
        } catch (IllegalStateException caught) {
            nestedConstructionFailure = caught;
            return null;
        }
    }

    private record StackArgumentAllocation(int narrow, long wide) {}

    private static StackArgumentAllocation covConstructorPostIncrement(Coverage target) {
        return new StackArgumentAllocation(target.count++, target.wide++);
    }

    private record BranchAllocation(long first, double second) {
        static { constructionTrace = constructionTrace * 10 + 5; }
        private BranchAllocation { constructionTrace = constructionTrace * 10 + 6; }
        long total() { return first + (long) second; }
    }

    private static long covBranchAllocation(boolean positive, int key, long value, RuntimeException failure) {
        try {
            return 41L + new BranchAllocation(
                positive ? value + constructionArgument(4, failure) : value - 2,
                switch (key) { case 0 -> 2.5; case 1 -> 4.5; default -> 6.5; }).total();
        } catch (IllegalStateException caught) {
            if (caught != failure) throw caught;
            return -1;
        }
    }

    private static String covArrayInitializer(char first, char second) {
        return new String(new char[]{first, second});
    }

    static class FieldReceiver {
        int value = 19;
    }

    static final class FieldReceiverChild extends FieldReceiver {}

    private static int covFieldReceiver(FieldReceiverChild receiver) {
        FieldReceiver parent = receiver;
        return parent.value;
    }

    private static boolean covReferenceMonitor(Object lock, Object[] values, Object token) {
        synchronized (lock) {
            return Thread.holdsLock(lock)
                && values[0] == token && values[1] == token && values[2] == token && values[3] == token
                && values[4] == token && values[5] == token && values[6] == token && values[7] == token
                && values[8] == token && values[9] == token && values[10] == token && values[11] == token
                && values[12] == token && values[13] == token && values[14] == token && values[15] == token
                && values[16] == token;
        }
    }

    private static boolean covNestedMonitor(Object first, Object second) {
        synchronized (first) {
            synchronized (second) {
                return Thread.holdsLock(first) && Thread.holdsLock(second);
            }
        }
    }
    private static void covNestedMonitorFailure(Object first, Object second, RuntimeException failure) {
        synchronized (first) {
            synchronized (second) {
                if (failure != null) throw failure;
            }
        }
    }

    private static void checkSpecialDispatch() {
        if (new RawOps().covOwnNonPrivateSpecial(41) != 42)
            throw new AssertionError("Same-class invokespecial dispatched incorrectly");
    }

    private static String covNestedConstruction(String value, int size) {
        return new String(new String(new char[size])).concat(value);
    }
    public static String covConcat(String name, int count, long offset) { return name + "=" + count + "/" + offset; }
    public static String covConcatObject(Object token, int value) {
        String result = token + ":" + value;
        effects++;
        return result;
    }
    public static String covConcatLoop(String name, int count) {
        for (int i = 0; i < count; i++) name = name + i;
        return name;
    }
    public static LongUnaryOperator covLambdaCapture(Object token, long offset, int scale) {
        return value -> token == null ? value - offset : (value + offset) * scale;
    }
    private static int lambdaTarget(int value) { return value ^ 53; }
    public static IntUnaryOperator covLambdaSite(boolean first) {
        if (first) return Coverage::lambdaTarget;
        return Coverage::lambdaTarget;
    }
    private interface AllocationFactory {
        AllocationPeer create(long amount, String label);
    }
    private static AllocationPeer covLambdaConstructor(long amount, String label) {
        AllocationFactory factory = AllocationPeer::new;
        return factory.create(amount, label);
    }
    public static LongSupplier covBoundLambda(String value) {
        return value::length;
    }
    public static long covLambdaLoop(int repeats, long seed) {
        LongUnaryOperator prior = value -> value;
        long total = 0;
        for (int i = 0; i < repeats; i++) {
            int capture = i;
            LongUnaryOperator current = value -> value + capture;
            total += prior.applyAsLong(seed);
            prior = current;
        }
        return total + prior.applyAsLong(seed);
    }
    public static long covBoxedWide(Function<Object, Object> callback, long offset, long input) {
        return offset + ((Number) callback.apply(Long.valueOf(input))).longValue();
    }
    public static char covBoxedChar(Function<Object, Object> callback, char input) {
        return ((Character) callback.apply(Character.valueOf(input))).charValue();
    }
    public static int covBoxedCatch(Function<Object, Object> callback, int input) {
        try {
            return ((Number) callback.apply(Integer.valueOf(input))).intValue();
        } catch (ClassCastException wrongType) {
            return -31;
        } catch (NullPointerException missing) {
            return -37;
        }
    }
    public static IntUnaryOperator covSerializableReference() {
        return (IntUnaryOperator & Serializable) Coverage::lambdaTarget;
    }
    public static IntUnaryOperator covSerializableCapture(int offset) {
        return (IntUnaryOperator & Serializable) value -> lambdaTarget(value) + offset;
    }
    private interface LambdaMarker {}
    public static IntUnaryOperator covLambdaMarkers() {
        return (IntUnaryOperator & Serializable & LambdaMarker) value -> lambdaTarget(value);
    }
    interface StringFunction {
        String apply(String input);
    }
    public static int covThrow(Throwable failure, boolean fail) throws Throwable {
        if (fail) throw failure;
        return 17;
    }
    public static void covThrowAlways(Throwable failure) throws Throwable { throw failure; }
    private static boolean storesThrownIdentity(Throwable failure) {
        try {
            covThrowAlways(failure);
            return false;
        } catch (Throwable received) {
            return received == failure;
        }
    }
    public static int covCatchArray(int[] data, int index) {
        try { return data[index]; }
        catch (NullPointerException failure) { return 31; }
        catch (IndexOutOfBoundsException failure) { return 32; }
    }
    public static int covCatchIdentity(Throwable failure) throws Throwable {
        int before = effects;
        try {
            covThrowAlways(failure);
            effects++;
            return 71;
        } catch (IllegalStateException original) {
            return original == failure && effects == before ? 72 : 73;
        }
    }
    public static int covNestedCatch(Throwable failure, int[] data, boolean direct) throws Throwable {
        int before = effects;
        try {
            try {
                if (direct) covThrowAlways(failure);
                return data[1];
            } catch (ArrayIndexOutOfBoundsException miss) {
                effects += 4;
                covThrowAlways(failure);
                return -7;
            }
        } catch (IllegalArgumentException original) {
            return original == failure ? effects - before : -19;
        }
    }
    public static int covFinally(int[] data, int index) {
        try { return data[index]; }
        finally { effects += 9; }
    }
    public static long covCatchConstruct(long amount, String label) {
        try { return new AllocationPeer(amount, label).amount; }
        catch (IllegalArgumentException rejected) { return Long.MIN_VALUE; }
    }
    public static int covCatchLinkage() {
        try { return RawOps.covLinkageMissing(); }
        catch (NoSuchMethodError missing) { return 91; }
    }
    public static int covCatchLoop(int denominator, int steps) {
        int total = 0;
        for (int i = 0; i < steps; i++) {
            try { total += i / denominator; }
            catch (ArithmeticException ignored) { total--; }
        }
        return total;
    }
    public static int covLiveHandlerLoop(Throwable failure, int steps) throws Throwable {
        int total = 0;
        for (int i = 0; i < steps; i++) {
            try { covThrowAlways(failure); }
            catch (IllegalStateException observed) {
                if (observed == failure) total++;
            }
        }
        return total;
    }
    public static int covReferenceLoop(Object[] a) { int n = 0; for (int i = 0; i < a.length; i++) if (a[i] != null) n++; return n; }
    public Object covFieldLoop(Object[] values, int repeats) {
        Object current = object;
        for (int i = 0; i < repeats; i++) {
            Object next = values[i & 3];
            if ((i & 1) == 0) object = next;
            if (next != null) current = object;
        }
        return current;
    }
    public static long covConstructorLoop(long amount, String label, int repeats) {
        long sum = 0;
        for (int i = 0; i < repeats; i++) sum += new AllocationPeer(amount, label).amount;
        return sum;
    }
    private static Object elementOrThrow(Object[] source, int index, Throwable failure) throws Throwable {
        if ((index & 3) == 0) throw failure;
        return source[index & 3];
    }
    public static Object covCallWithCatchLoop(Object[] source, Throwable failure, int repeats) throws Throwable {
        Object result = null;
        for (int i = 0; i < repeats; i++) {
            try { result = elementOrThrow(source, i, failure); }
            catch (IllegalStateException caught) {
                if (caught != failure) return null;
                result = caught;
            }
        }
        return result;
    }

    interface Attempt { Object run() throws Throwable; }
    private static void show(Attempt attempt) {
        try { System.out.println("value:" + attempt.run() + ":effects=" + effects); }
        catch (Throwable error) { System.out.println("exception:" + error.getClass().getName() + ":effects=" + effects); }
    }
    private static String linkageFailure(Attempt attempt) throws Throwable {
        try { attempt.run(); return "none"; }
        catch (LinkageError error) { return error.getClass().getSimpleName(); }
    }
    private static String serializableRoundTrip(IntUnaryOperator function, int expected) throws Exception {
        if (!(function instanceof Serializable) || function.applyAsInt(127) != expected)
            throw new AssertionError("Original lambda has incorrect behavior");
        var bytes = new ByteArrayOutputStream();
        try (var output = new ObjectOutputStream(bytes)) {
            output.writeObject(function);
        }
        byte[] serialized = bytes.toByteArray();
        try (var input = new ObjectInputStream(new ByteArrayInputStream(serialized))) {
            var restored = (IntUnaryOperator) input.readObject();
            if (restored.applyAsInt(127) != expected) throw new AssertionError("Restored lambda has incorrect behavior");
            if ((restored instanceof LambdaMarker) != (function instanceof LambdaMarker))
                throw new AssertionError("Restored lambda has different marker interface");
        }
        return expected + ":" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(serialized));
    }
    public static void main(String[] args) throws Exception {
        Object token = new Object();
        Coverage instance = new Coverage();
        Coverage child = new Coverage() {
            @Override public int dispatch(int a) { return 100 + a; }
            public int privateCall(int a) { return 200 + a; }
        };
        show(() -> covSummary(new int[]{Integer.MIN_VALUE, -7, 0, Integer.MAX_VALUE}));
        show(() -> covSummary(null));
        show(() -> covSummary(new int[0]));
        for (int index : new int[]{-1, 0, 1, Integer.MAX_VALUE}) {
            show(() -> covInt(new int[1], index, Integer.MIN_VALUE));
            show(() -> covLong(new long[]{Long.MAX_VALUE}, index, 1));
            show(() -> covFloat(new float[1], index, Float.NaN));
            show(() -> covDouble(new double[]{-0.0}, index, -0.0));
            show(() -> covByte(new byte[1], index, 255));
            show(() -> covBoolean(new boolean[1], index, true));
            show(() -> covChar(new char[1], index, -1));
            show(() -> covShort(new short[1], index, 65535));
            show(() -> covReference(new Object[1], index, token));
            show(() -> covNested(new int[1][], index, new int[]{1}));
        }
        show(() -> covInt(null, 0, 1));
        show(() -> covLong(null, 0, 1));
        show(() -> covFloat(null, 0, 1));
        show(() -> covDouble(null, 0, 1));
        show(() -> covByte(null, 0, 1));
        show(() -> covBoolean(null, 0, true));
        show(() -> covChar(null, 0, 1));
        show(() -> covShort(null, 0, 1));
        show(() -> covReference(null, 0, token));
        show(() -> covNested(null, 0, null));
        show(() -> covReference(new String[1], 0, token));
        show(() -> covReference(new String[0], 0, token));
        show(() -> covReference(new String[1], 0, null));
        show(() -> covLength(null));
        show(() -> covLength(new Object[4]));
        show(() -> instance.covFields(token, Integer.MAX_VALUE));
        show(() -> instance.covFields(null, 1));
        show(() -> covStaticFields(token, Long.MAX_VALUE));
        show(() -> covStaticFields(null, 1));
        Object subclassField = StaticStateSubclass.shared;
        show(() -> StaticStateSubclass.covStaticFields(token, -9));
        show(() -> StaticStateSubclass.shared == subclassField && StaticStateSubclass.total == 160);
        show(() -> covReceiverField(null));
        show(() -> covReceiverField(instance));
        show(() -> covStaticCall(Long.MAX_VALUE, Double.NaN, (byte)-128, (char)65535, (short)-32768, true));
        show(() -> instance.covVirtualCall(child, 4));
        show(() -> instance.covVirtualCall(null, 4));
        show(() -> instance.covPrivateCall(10));
        show(() -> child.covPrivateCall(10));
        show(() -> RawOps.covReferenceCapacity(new Object[]{token}));
        show(() -> RawOps.covReferenceCapacity(null));
        show(() -> RawOps.covReferenceCapacity(new Object[0]));
        Object[] monitorValues = new Object[17];
        java.util.Arrays.fill(monitorValues, token);
        show(() -> {
            boolean matched = covReferenceMonitor(token, monitorValues, token);
            try { covReferenceMonitor(token, new Object[]{token}, token); }
            catch (ArrayIndexOutOfBoundsException failure) {
                return "reference-monitor:" + matched + "/" + !Thread.holdsLock(token);
            }
            throw new AssertionError("Expected a bounds failure in the monitor");
        });
        checkSpecialDispatch();
        RawOps.covDiscardedAllocation(4);
        try {
            RawOps.covDiscardedAllocation(-1);
            throw new AssertionError("Expected discarded constructor to throw");
        } catch (NegativeArraySizeException expected) {
            // The constructor runs even when no object result is left on the stack.
        }
        show(() -> new RawOps().covSpecial(Integer.MIN_VALUE));
        show(() -> "raw-narrow-call:" + RawOps.covRawCall(257) + "/" + RawOps.covRawCall(-257));
        show(() -> covCallArray(new int[]{-17}, 0));
        show(() -> covCallArray(null, 0));
        show(() -> covCallArray(new int[0], 0));
        show(() -> covLinkageLazy(false, 42));
        System.out.println("linkage-skipped:" + linkState);
        show(() -> covLinkageLazy(true, 42));
        System.out.println("linkage-inherited:" + linkState);
        show(() -> covLinkageOwn(42));
        System.out.println("linkage-child:" + linkState);
        show(() -> covLinkageInterface(Long.MAX_VALUE, -12.0, new int[]{17}));
        show(() -> covLinkageInterface(5, 12.0, null));
        show(() -> covLinkagePrivate(token, 1));
        show(() -> covLinkagePrivate(null, 1));
        show(() -> covLinkagePrivate(token, 0));
        show(() -> { covLinkageFailedInit(); return null; });
        show(() -> { covLinkageFailedInit(); return null; });
        System.out.println("linkage-failed:" + linkState);
        show(() -> RawOps.covLinkageRaw(257));
        show(RawOps::covLinkageMissing);
        show(RawOps::covExternalNull);
        show(() -> RawOps.covExternalProtected(new RawOps()));
        show(() -> RawOps.covExternalProtected(null));
        show(() -> "interned-literal:" + (covStringLiteral() == "jni\0\uD83D\uDE00"));
        show(() -> "class-literals:" + (covClassLiteral() == LazyLiteral.class && covArrayLiteral() == LazyLiteral[][].class));
        show(() -> "literal-loop:" + covLiteralLoop(8192));
        show(() -> "literal-initializations:" + literalInitializations + "/" + LazyLiteral.initialize());
        show(() -> "missing-literals:" + RawOps.covMissingLiteral(false) + "/" + RawOps.covMissingLiteral(true)
            + "/" + RawOps.covMissingLiteral(true));
        show(() -> "method-type:" + RawOps.covMethodTypeLiteral().toMethodDescriptorString());
        show(() -> {
            var handle = RawOps.covHandleLiteral();
            int result = (int) handle.invokeExact(0x12345678);
            return "method-handle:" + (result == 0x12345678 && handle == RawOps.covHandleLiteral());
        });
        show(RawOps::covMissingHandle);
        show(() -> covExternalVirtual("native"));
        show(() -> covExternalVirtual(null));
        show(() -> covExternalOverride(new VirtualPeer(), 7));
        show(() -> covExternalOverride(new VirtualChild(), 7));
        show(() -> covExternalOverride(null, 7));
        show(() -> covInterfaceDispatch(new DefaultDispatch(), Long.MAX_VALUE, 12.0));
        show(() -> covInterfaceDispatch(new OverrideDispatch(), Long.MAX_VALUE, 12.0));
        show(() -> covInterfaceDispatch(null, 7, 12.0));
        var firstMetric = new FirstMetric(13, 19);
        var secondMetric = new SecondMetric(23, 29);
        var firstMetrics = new FirstMetric[]{firstMetric};
        var secondMetrics = new SecondMetric[]{secondMetric};
        var sink = new MetricSink();
        show(() -> {
            covInterfaceChoiceField(sink, false, firstMetric, secondMetric);
            return "interface-join:" + covInterfaceChoiceDispatch(true, firstMetric, secondMetric) + "/"
                + covInterfaceChoiceDispatch(false, firstMetric, secondMetric) + "/"
                + covInterfaceChoiceArgument(false, firstMetric, secondMetric) + "/"
                + (covInterfaceChoiceReturn(true, firstMetric, secondMetric) == firstMetric) + "/"
                + (sink.metric == secondMetric) + "/"
                + (covInterfaceChoiceArray(false, firstMetrics, secondMetrics) == secondMetrics) + "/"
                + (covInterfaceChoiceConstructor(true, firstMetric, secondMetric) == firstMetric) + "/"
                + covInterfaceChoiceElement(false, new FirstMetric[][]{firstMetrics}, new SecondMetric[][]{secondMetrics}) + "/"
                + covInterfaceChoiceLoop(firstMetric, secondMetric, 2049);
        });
        show(() -> "same-class-interface-choice:" + covSameClassInterfaceChoice(true, firstMetric, secondMetric)
            + "/" + covSameClassInterfaceChoice(false, firstMetric, secondMetric)
            + "/" + covSameClassInterfaceChoice(false, firstMetric, null));
        show(() -> covInterfaceChoiceDispatch(false, firstMetric, null));
        show(() -> covPlatformInterfaceChoice(false, "yes", new StringBuilder("joined")));
        var dispatch = new SuperDispatch();
        var dispatchFailure = new IllegalStateException();
        show(() -> dispatch.covClassSuper(-7));
        show(() -> dispatch.covInterfaceSuper(Long.MAX_VALUE, 12.0));
        show(() -> dispatch.covClassSuperCatch(token, null) == token);
        show(() -> dispatch.covClassSuperCatch(token, dispatchFailure) == dispatchFailure);
        show(() -> new RawOps().covAncestorSuper(7));
        show(() -> RawOps.covNullSuper(null));
        show(() -> RawOps.covMissingSuper(null));
        show(() -> "own-inherited-special:" + new RawOps().covOwnInheritedSpecial(7));
        show(() -> "own-linkage-errors:" + linkageFailure(RawOps::covOwnMissingMethod)
            + "/" + linkageFailure(RawOps::covOwnMissingField) + "/" + linkageFailure(RawOps::covOwnInheritedWrongCall)
            + "/" + linkageFailure(RawOps::covOwnInheritedWrongField)
            + "/" + linkageFailure(() -> { RawOps.covOwnInheritedFinalWrite(); return null; }));
        show(() -> covHierarchyReceiver(new VirtualChild(), 7));
        show(() -> covHierarchyReceiver(null, 7));
        show(() -> covHierarchyInterface(new InheritedDispatch(), Long.MAX_VALUE, 1.0));
        show(() -> covHierarchyInterface(null, 7, 12.0));
        show(() -> covHierarchyArguments(new InheritedDispatch(), new VirtualChild[3]));
        show(() -> covHierarchyArguments(new InheritedDispatch(), null));
        show(() -> covHierarchyArguments(null, new VirtualChild[3]));
        var inherited = new InheritedDispatch();
        var defaultDispatch = new DefaultDispatch();
        var overrideDispatch = new OverrideDispatch();
        show(() -> "joined-dispatch:" + (covHierarchyJoin(true, inherited, defaultDispatch) == inherited)
            + "/" + (covHierarchyJoin(false, inherited, defaultDispatch) == defaultDispatch)
            + "/" + (covHierarchyAlternatives(true, inherited, overrideDispatch) == inherited)
            + "/" + (covHierarchyAlternatives(false, inherited, overrideDispatch) == overrideDispatch));
        show(() -> "same-class-subtype:" + covSameClassSubtype(new VirtualChild()));
        show(() -> {
            var values = new ArrayList<>(List.of(1, 3, 7));
            covPlatformArgument(values);
            return "platform-call:" + covPlatformReceiver(values) + "/" + values;
        });
        show(() -> covPlatformReceiver(null));
        show(() -> {
            var rectangle = new java.awt.Rectangle(1, 2, 7, 11);
            var path = new java.awt.geom.Path2D.Float();
            path.moveTo(0, 0);
            path.lineTo(12, 13);
            var timestamp = new java.sql.Timestamp(314159L);
            var date = new java.sql.Date(271828L);
            var failure = new HttpConnectTimeoutException("timeout");
            return "platform-modules:" + covPlatformModuleDesktop(true, rectangle, path) + "/"
                + covPlatformModuleDesktop(false, rectangle, path) + "/"
                + (covPlatformModuleSql(true, timestamp, date) == timestamp) + "/"
                + (covPlatformModuleSql(false, timestamp, date) == date) + "/"
                + (covPlatformModuleHttp(failure) == failure);
        });
        show(() -> {
            var values = new AttributeList(List.of(new Attribute("first", 1), new Attribute("last", 7)));
            rejectUnknownHierarchy(values);
            return "unknown-call:" + values.asList().getFirst().getName();
        });
        var subtype = new VirtualChild();
        var subtypes = new VirtualChild[]{subtype};
        var subtypePeer = new FieldPeer();
        show(() -> "subtype-returns:" + (covReturnSubtype(subtype) == subtype)
            + "/" + (covReturnArraySubtype(subtypes) == subtypes) + "/" + (covReturnSubtype(null) == null));
        var leftMatrix = new VirtualChild[][]{subtypes};
        var rightMatrix = new SuperDispatch[][]{{dispatch}};
        show(() -> "joined-references:" + (covJoinSuperclass(true, subtype, dispatch) == subtype)
            + "/" + (covJoinSuperclass(false, subtype, dispatch) == dispatch)
            + "/" + (covJoinSuperclass(true, null, dispatch) == null)
            + "/" + (covJoinArrayElement(true, leftMatrix, rightMatrix) == subtype)
            + "/" + (covJoinArrayElement(false, leftMatrix, rightMatrix) == dispatch));
        show(() -> covJoinArrayElement(false, leftMatrix, null));
        var primitiveArray = new int[]{11};
        var primitiveMatrix = new int[][]{primitiveArray};
        show(() -> "array-markers:" + (covArrayCloneable(primitiveArray) == primitiveArray)
            + "/" + (covArraySerializable(primitiveMatrix) == primitiveMatrix)
            + "/" + (covArrayCloneable(null) == null) + "/" + (covArraySerializable(null) == null));
        show(() -> {
            covStoreSubtype(instance, subtype);
            covStoreSubtypeBridge(subtypePeer, subtype);
            return "subtype-fields:" + (instance.subtype == subtype && subtypeStatic == subtype && subtypePeer.subtype == subtype);
        });
        show(() -> {
            covStoreSubtype(instance, null);
            covStoreSubtypeBridge(subtypePeer, null);
            return "subtype-null-fields:" + (instance.subtype == null && subtypeStatic == null && subtypePeer.subtype == null);
        });
        show(() -> { covStoreSubtypeBridge(null, subtype); return false; });
        show(() -> {
            var value = new ArrayList<Integer>();
            var array = new ArrayList<?>[]{value};
            covPlatformField(value);
            boolean storesValue = platformField == value;
            covPlatformField(null);
            return "platform-assignments:" + (covPlatformReturn(value) == value && covPlatformArrayReturn(array) == array
                && covPlatformReturn(null) == null && storesValue && platformField == null);
        });
        show(() -> {
            var value = new AttributeList();
            rejectUnknownField(value);
            return "unknown-assignments:" + (rejectUnknownReturn(value) == value && unknownField == value);
        });
        show(() -> "inherited-initialization:" + InheritedOwner.covInheritedLazy(false) + "/" + inheritedInitializations
            + "/" + InheritedOwner.covInheritedLazy(true) + "/" + inheritedInitializations);
        show(() -> "inherited-static:" + InheritedOwner.covInheritedStatic(5));
        show(() -> "inherited-instance:" + InheritedOwner.covInheritedInstance(new InheritedOwner(), 2)
            + "/" + InheritedOwner.covInheritedInstance(new InheritedOverride(), 2));
        show(() -> InheritedOwner.covInheritedInstance(null, 2));
        show(() -> covExternalStaticField(false));
        System.out.println("field-skipped:" + fieldState);
        show(() -> covExternalStaticField(true));
        System.out.println("field-inherited:" + fieldState);
        show(Coverage::covExternalSystemField);
        FieldPeer fieldPeer = new FieldPeer();
        show(() -> covExternalInstanceFields(fieldPeer, token, Long.MAX_VALUE));
        show(() -> covExternalInstanceFields(fieldPeer, null, 1));
        show(() -> covExternalInstanceFields(null, token, 1));
        show(() -> covExternalVolatile(fieldPeer, Integer.MIN_VALUE));
        ConcurrentCoverage.run();
        show(RawOps::covExternalMissingField);
        show(() -> covCallIdentity(token));
        show(() -> covCallIdentity(null));
        show(() -> instance.covReturnThis() == instance);
        String sameString = new String("same");
        show(() -> covReturnString(sameString, true) == sameString);
        show(() -> covReturnString(sameString, false) == null);
        String[][] strings = {{"value"}};
        show(() -> covReturnCovariant(strings) == strings);
        int[] ints = {17};
        show(() -> covReturnArray(new int[][]{ints}, 0) == ints);
        show(() -> covReturnArray(new int[][]{null}, 0) == null);
        show(() -> covReturnArray(new int[0][], 0));
        show(() -> covReturnArray(null, 0));
        Integer sameNumber = 25;
        show(() -> covReturnMerged(true, sameString, sameNumber) == sameString);
        show(() -> covReturnMerged(false, sameString, sameNumber) == sameNumber);
        show(() -> covReturnCall(token, 1) == token);
        show(() -> covReturnCall(token, 0));
        show(() -> covCheckedArray(strings) == strings);
        show(() -> covCheckedArray(null) == null);
        show(() -> covCheckedArray(new Object[1][]));
        show(() -> covInstanceOfArray(strings));
        show(() -> covInstanceOfArray(new Object[1][]));
        show(() -> covInstanceOfArray(null));
        show(() -> covPrimitiveArrayTypes(null) + "/" + covPrimitiveArrayTypes(new int[0])
            + "/" + covPrimitiveArrayTypes(new long[0][]) + "/" + covPrimitiveArrayTypes(new boolean[0])
            + "/" + covPrimitiveArrayTypes(new long[0]) + "/" + covPrimitiveArrayTypes(strings));
        show(() -> covCastLoop(sameString, 100_000));
        show(() -> covCastLoop(null, 9));
        show(() -> covCastLoop(token, 0));
        show(() -> covCastLoop(token, 1));
        show(() -> {
            int[] values = {9, 5};
            int[] copy = covPrimitiveArrayClone(values);
            copy[0] = 1;
            long[][] matrix = {{17}, null};
            long[][] matrixCopy = covPrimitiveMatrixClone(matrix);
            String[] reference = {"shallow"};
            String[] referenceCopy = covReferenceArrayClone(reference);
            return "array-clone:" + (copy != values && values[0] == 9 && copy[1] == 5) + "/"
                + (matrixCopy != matrix && matrixCopy[0] == matrix[0] && matrixCopy[1] == null) + "/"
                + (referenceCopy != reference && referenceCopy[0] == reference[0]) + "/"
                + covPrimitiveCloneLoop(values, 10000) + "/" + covPrimitiveCloneHandler(null) + "/"
                + covPrimitiveCloneHandler(new int[0]);
        });
        show(() -> covPrimitiveArrayClone(null));
        show(() -> RawOps.covCastMissing(null));
        show(() -> RawOps.covCastMissing(token));
        show(() -> {
            var subject = new Coverage();
            return "direct-type-tests:" + covDirectTypeTests(null) + "/" + covDirectTypeTests(new Object())
                + "/" + covDirectTypeTests(subject) + "/" + subject.covInstanceTypeTest(subject)
                + "/" + subject.covInstanceTypeTest(null);
        });
        show(() -> "reference-branch:" + covReferenceBranchAllocation(true, "yes") + "/"
            + covReferenceBranchAllocation(false, "no") + "/" + covConstructorSubtype("subtype"));
        show(() -> {
            var failure = new IllegalStateException();
            if (covNestedBranchConstruction(true, 0, null, failure) != null || nestedConstructionTrace != 123
                || nestedConstructionFailure != failure)
                throw new AssertionError("Unexpected nested construction after a failed argument");
            String text = new String("nested branch");
            var first = covNestedBranchConstruction(true, 1, text, null);
            var second = covNestedBranchConstruction(false, -1, text, failure);
            return "nested-constructor-branches:" + first.prefix() + "/" + (first.inner().text() == text) + "/"
                + first.inner().amount() + "/" + (second.inner().text() == null) + "/" + second.inner().amount()
                + "/" + nestedConstructionTrace;
        });
        var arrayList = new ArrayList<>();
        var linkedList = new java.util.LinkedList<>();
        show(() -> "wide-constructor-frame:" + (RawConstructorFrame.covWidenedConstructorStack(true, arrayList, linkedList) == arrayList)
            + "/" + (RawConstructorFrame.covWidenedConstructorStack(false, arrayList, linkedList) == linkedList));
        show(() -> "crossed-nested-allocation:" + (RawConstructorFrame.rejectCrossedNestedAllocation(true, arrayList) == null)
            + "/" + (RawConstructorFrame.rejectCrossedNestedAllocation(false, arrayList) == arrayList));
        show(() -> covAllocatePrimitiveArray(5).length);
        show(() -> covAllocatePrimitiveArray(5)[4]);
        show(() -> {
            int[] first = covAllocateFixedIntArray();
            int[] second = covAllocateFixedIntArray();
            boolean[] flags = covAllocateFixedBooleanArray();
            return "fixed-arrays:" + first.length + "/" + first[126] + "/" + (first != second)
                + "/" + flags.length + "/" + flags[4];
        });
        show(() -> covAllocatePrimitiveArray(-1));
        show(() -> covAllocateReferenceArray(2)[1] == null);
        show(() -> covAllocateReferenceArray(-1));
        show(() -> covAllocateDimensions(2, 3)[1].length);
        show(() -> covAllocateDimensions(2, 3)[1][2] == null);
        show(() -> covAllocateDimensions(0, -1));
        show(() -> covAllocateDimensions(-1, 0));
        show(() -> covAllocateDimensions(0, 0).length);
        show(() -> covAllocationLoop(128));
        show(() -> RawOps.covAllocateMissingArray(1));
        show(() -> RawOps.covAllocateMissingArray(-1));
        show(() -> covAllocateObject() != covAllocateObject());
        show(() -> covConstruct(1, sameString, false) == null);
        System.out.println("allocation-skipped:" + fieldState);
        show(() -> covConstruct(0, sameString, true));
        System.out.println("allocation-started:" + fieldState);
        show(() -> covConstruct(Long.MIN_VALUE, sameString, true).amount);
        show(() -> covConstruct(Long.MAX_VALUE, sameString, true).label == sameString);
        show(() -> covConstruct(5, null, true).label == null);
        show(() -> "constructor-skipped:" + (covConstructExpression(false, 7, 11, null) == null) + "/" + constructionTrace);
        show(() -> {
            var argumentFailure = new IllegalStateException();
            try { covConstructExpression(true, 7, 11, argumentFailure); }
            catch (IllegalStateException caught) {
                return "constructor-argument-failure:" + (caught == argumentFailure) + "/" + constructionTrace;
            }
            throw new AssertionError("Expected constructor argument failure");
        });
        show(() -> {
            var result = covConstructExpression(true, 7, 11, null);
            return "constructor-expression:" + result.value() + "/" + (result.label() == "jni-construction")
                + "/" + result.offset() + "/" + constructionTrace;
        });
        show(() -> {
            var fields = new Coverage();
            return "constructor-field-handler:" + fields.covConstructField(0) + "/" + fields.covConstructField(2)
                + "/" + constructionTrace;
        });
        show(() -> "constructor-literal-skipped:" + (RawOps.covMissingConstructorLiteral(false) == null)
            + "/" + constructorLiteralInitializations);
        show(() -> "constructor-array:" + covConstructFromArray(new double[]{3.5}, 0, "array"));
        show(() -> {
            var target = new Coverage();
            target.count = Integer.MAX_VALUE;
            target.wide = Long.MAX_VALUE;
            var value = covConstructorPostIncrement(target);
            return value.narrow() + "/" + value.wide() + "/" + target.count + "/" + target.wide;
        });
        show(() -> "constructor-dynamic-skipped:" + (covConstructDynamic(false, null, 7) == null)
            + "/" + dynamicConstructionTrace);
        show(() -> {
            var failure = new IllegalArgumentException();
            Object cannotConvert = new Object() {
                @Override public String toString() { throw failure; }
            };
            try { covConstructDynamic(true, cannotConvert, 7); }
            catch (IllegalArgumentException caught) {
                return "constructor-dynamic-failure:" + (caught == failure) + "/" + dynamicConstructionTrace;
            }
            throw new AssertionError("Expected string conversion to fail");
        });
        show(() -> {
            var result = covConstructDynamic(true, null, Long.MAX_VALUE);
            return "constructor-dynamic:" + result.label() + "/" + result.supplier().getAsLong()
                + "/" + dynamicConstructionTrace;
        });
        show(() -> {
            Object first = new Object();
            Object second = new Object();
            boolean held = covNestedMonitor(first, second) && covNestedMonitor(first, first);
            var failure = new IllegalStateException("nested monitor failure");
            try {
                covNestedMonitorFailure(first, second, failure);
                throw new AssertionError("Expected a body exception");
            } catch (IllegalStateException caught) {
                if (caught != failure || Thread.holdsLock(first) || Thread.holdsLock(second))
                    throw new AssertionError("Nested monitors did not release on throw", caught);
            }
            try {
                covNestedMonitorFailure(first, null, failure);
                throw new AssertionError("Expected a null lock exception");
            } catch (NullPointerException caught) {
                if (Thread.holdsLock(first)) throw new AssertionError("Outer monitor did not release", caught);
            }
            return "nested-monitor:" + held;
        });
        show(() -> "nested-construction:" + covNestedConstruction("nested", 0));
        show(() -> covConstructFromArray(new double[0], 1, "unused"));
        show(() -> covConstructFromArray(new double[]{3.5}, 0, null));
        show(() -> {
            var method = Coverage.class.getDeclaredMethod("covConstructExpression",
                boolean.class, int.class, long.class, RuntimeException.class);
            var argument = method.getParameters()[1];
            return "constructor-reflection:" + method.getAnnotation(ConstructorLabel.class).value()
                + "/" + argument.getAnnotation(ConstructorLabel.class).value();
        });
        show(() -> {
            int failures = 0;
            for (int call = 0; call < 2; call++) {
                try { RawOps.covMissingConstructorLiteral(true); }
                catch (NoClassDefFoundError unresolved) { failures++; }
            }
            return "constructor-literal-resolution:" + failures + "/" + constructorLiteralInitializations;
        });
        show(() -> "conditional-allocation:" + ((StringBuilder) covConditionalAllocation(-7)).capacity()
            + "/" + ((StringBuilder) covConditionalAllocation(9)).capacity());
        show(() -> {
            constructionTrace = 0;
            long failed = covBranchAllocation(true, 0, 7, new IllegalStateException());
            long first = covBranchAllocation(true, 1, 7, null);
            long second = covBranchAllocation(false, -1, 7, null);
            return "branch-allocation:" + failed + "/" + first + "/" + second + "/" + constructionTrace;
        });
        show(() -> "array-initializer:" + covArrayInitializer('o', 'k'));
        show(() -> "field-receiver:" + covFieldReceiver(new FieldReceiverChild()));
        show(() -> RawOps.rejectSplitAllocation(-7).capacity());
        show(() -> RawOps.rejectLongAllocation().capacity());
        show(() -> covConcat("score", Integer.MIN_VALUE, Long.MAX_VALUE));
        show(() -> covConcat(null, Integer.MAX_VALUE, Long.MIN_VALUE));
        show(() -> covConcatObject(null, 7));
        show(() -> covConcatObject(new Object() {
            @Override public String toString() { throw new IllegalStateException(); }
        }, 8));
        show(() -> RawOps.covPlainConcat("literal", -4));
        show(() -> covConcatLoop("loop:", 128));
        show(() -> covLambdaCapture(token, Long.MAX_VALUE, -3).applyAsLong(7));
        show(() -> covLambdaCapture(null, Long.MIN_VALUE, 5).applyAsLong(19));
        show(() -> covLambdaSite(true) == covLambdaSite(true));
        show(() -> covLambdaSite(true) == covLambdaSite(false));
        show(() -> covLambdaSite(false).applyAsInt(97));
        show(() -> covLambdaConstructor(41L, sameString).label == sameString);
        show(() -> covLambdaConstructor(0L, sameString));
        show(() -> covBoundLambda(sameString).getAsLong());
        show(() -> covBoundLambda(null));
        show(() -> covLambdaLoop(8192, Long.MIN_VALUE));
        show(() -> covBoxedWide(value -> ((Long) value) + 3, Long.MAX_VALUE, 81));
        show(() -> (int) covBoxedChar(value -> value, '\ufffe'));
        show(() -> covBoxedCatch(value -> ((Integer) value) + 1, 87));
        show(() -> covBoxedCatch(value -> sameString, 99));
        show(() -> covBoxedCatch(value -> null, 99));
        show(() -> covBoxedCatch(null, 99));
        show(() -> RawOps.covBoxedBoundary(value -> sameString, 91));
        show(() -> RawOps.covBoxedBoundary(value -> { throw new ClassCastException(); }, 91));
        show(() -> RawOps.covFailedLambda());
        show(() -> RawOps.covFailedLambda());
        System.out.println("serializable-reference:" + serializableRoundTrip(covSerializableReference(), 74));
        System.out.println("serializable-capture:" + serializableRoundTrip(covSerializableCapture(19), 93));
        show(() -> "lambda-marker:" + (covLambdaMarkers() instanceof LambdaMarker));
        System.out.println("serializable-marker:" + serializableRoundTrip(covLambdaMarkers(), 74));
        show(() -> {
            var function = RawOps.covLambdaBridge();
            return "lambda-bridge:" + ((StringFunction) function).apply("bridge") + "/" + ((Function<?, ?>) function).apply(null);
        });
        show(RawOps::rejectMalformedLambdaLayout);
        Throwable failure = new IllegalStateException("identity");
        show(() -> covThrow(failure, false));
        show(() -> covThrow(failure, true));
        show(() -> covThrow(null, true));
        show(() -> covCatchArray(new int[]{44}, 0));
        show(() -> covCatchArray(new int[]{44}, 1));
        show(() -> covCatchArray(null, -1));
        show(() -> covCatchIdentity(failure));
        show(() -> covCatchIdentity(new ArithmeticException()));
        show(() -> covNestedCatch(new IllegalArgumentException(), null, true));
        show(() -> covNestedCatch(new IllegalArgumentException(), new int[0], false));
        show(() -> covNestedCatch(new IllegalArgumentException(), new int[]{3, 21}, false));
        show(() -> covNestedCatch(failure, new int[0], false));
        show(() -> covFinally(new int[]{19}, 0));
        show(() -> covFinally(null, 0));
        show(() -> covCatchConstruct(17L, "ok"));
        show(() -> covCatchConstruct(0L, "invalid"));
        show(Coverage::covCatchLinkage);
        show(() -> RawOps.covCatchTableOrder(0));
        show(() -> RawOps.covCatchTableOrder(3));
        show(() -> RawOps.covCatchCapacity(0));
        show(() -> RawOps.covCatchCapacity(3));
        show(() -> covCatchLoop(0, 4096));
        show(() -> covCatchLoop(3, 4096));
        show(() -> covLiveHandlerLoop(failure, 8192));
        show(() -> RawOps.covBackwardHandler(0));
        show(() -> RawOps.covBackwardThrowable(failure, 8192) == failure);
        show(() -> RawOps.covBackwardThrowable(null, 128) instanceof NullPointerException);
        Object[] references = {token, null, sameString, token};
        show(() -> covReferenceLoop(references));
        show(() -> instance.covFieldLoop(references, 8192) == sameString);
        show(() -> covConstructorLoop(41, sameString, 4096));
        show(() -> covCallWithCatchLoop(references, failure, 8192) == token);
        show(() -> covCallWithCatchLoop(references, failure, 8193) == failure);
        show(() -> RawOps.covStackCarry(new Object[]{sameString}, token, 8192) == sameString);
        show(() -> RawOps.covStackCarry(new Object[]{null}, token, 8192) == token);
        show(() -> storesThrownIdentity(failure));
        show(() -> covPending(0));
        show(() -> covPending(2));
        show(() -> covPendingArray(null, 0));
        show(() -> covPendingArray(new int[0], 0));
        show(() -> covPendingArray(new int[]{42}, 0));
        show(() -> instance.covTypedFields((byte)-128, (char)65535, (short)-32768, true, -0.0f, -0.0));
        show(() -> covNarrowCalls((byte)-128, (char)65535, (short)-32768, true));
        show(() -> covFloatCall(Float.NaN));
        show(() -> covDoubleCall(-0.0));
        for (int value : new int[]{0, 1, 2, 3, -1, 255, 65535, Integer.MIN_VALUE, Integer.MAX_VALUE}) {
            show(() -> RawOps.covRawZ(new boolean[1], 0, value));
            show(() -> RawOps.covRawB(new byte[1], 0, value));
            show(() -> RawOps.covRawC(new char[1], 0, value));
            show(() -> RawOps.covRawS(new short[1], 0, value));
        }
        Random random = new Random(9347351L);
        long digest = 0;
        for (int i = 0; i < 2000; i++) {
            int value = random.nextInt();
            long wideValue = random.nextLong();
            digest = digest * 31 + covInt(new int[1], 0, value);
            digest = digest * 31 + covLong(new long[]{wideValue}, 0, wideValue);
            digest = digest * 31 + RawOps.covRawZ(new boolean[1], 0, value);
            digest = digest * 31 + RawOps.covRawB(new byte[1], 0, value);
            digest = digest * 31 + RawOps.covRawC(new char[1], 0, value);
            digest = digest * 31 + RawOps.covRawS(new short[1], 0, value);
            float f = Float.intBitsToFloat(value);
            double d = Double.longBitsToDouble(wideValue);
            digest = digest * 31 + Float.floatToIntBits(covFloat(new float[1], 0, f));
            digest = digest * 31 + Double.doubleToLongBits(covDouble(new double[]{-0.0}, 0, d));
            digest = digest * 31 + (covReference(new Object[1], 0, token) ? 1 : 0);
            digest = digest * 31 + (covCallIdentity(token) ? 1 : 0);
        }
        System.out.println("random:" + Long.toHexString(digest));
        System.out.println("state:" + instance.count + ":" + instance.wide + ":" + total);
    }
}
