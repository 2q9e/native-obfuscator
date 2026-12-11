import java.io.Externalizable;
import java.io.IOException;
import java.io.ObjectInput;
import java.io.ObjectInputStream;
import java.io.ObjectOutput;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamClass;
import java.io.Serial;
import java.io.Serializable;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/** Reads streams written by the other build of the same classes. */
public final class SerializationCoverage {
    private interface Marker extends Serializable {}
    private interface Alpha extends Serializable {}
    private interface Zeta {}

    @SuppressWarnings("serial")
    private static final class DefaultPrivate implements Serializable {
        private final int value;

        DefaultPrivate(int value) { this.value = value; }

        private int rejectDefaultPrivate() { return value; }
    }

    private static class Parent implements Marker {
        @Serial private static final long serialVersionUID = 5L;
    }

    @SuppressWarnings("serial")
    private static final class Inherited extends Parent {
        private static final int STEP = Integer.parseInt("3");
        private final int value;

        Inherited(int value) { this.value = value; }

        public int rejectDefaultInherited() { return value; }

        private int covPrivateInitializer() { return value + STEP; }
    }

    private static final class Explicit implements Serializable {
        @Serial private static final long serialVersionUID = 23L;
        private final int value;

        Explicit(int value) { this.value = value; }

        public int covExplicitUid() { return value; }
    }

    @SuppressWarnings("serial")
    private static class PlatformDefault extends RuntimeException {
        private final int value;

        PlatformDefault(int value) {
            super(null, null, false, false);
            this.value = value;
        }

        public int rejectDefaultPlatformDirect() { return value; }
    }

    @SuppressWarnings("serial")
    private static final class PlatformInherited extends PlatformDefault {
        private static final int STEP = Integer.parseInt("4");
        private final int value;

        PlatformInherited(int value) { super(value); this.value = value; }

        public int rejectDefaultPlatformIndirect() { return value; }

        private int covPlatformPrivateInitializer() { return value + STEP; }
    }

    private static final class PlatformExplicit extends RuntimeException {
        @Serial private static final long serialVersionUID = 31L;
        private final int value;

        PlatformExplicit(int value) {
            super(null, null, false, false);
            this.value = value;
        }

        public int covPlatformExplicitUid() { return value; }
    }

    private record RecordValue(int value) implements Serializable {
        public int covRecordValue() { return value; }
    }

    @SuppressWarnings("serial")
    protected static final class UidShape implements Zeta, Alpha {
        private static final int OMITTED = 11;
        private transient int transientSlot = OMITTED;
        public static final int CONSTANT = 31;
        private final String[] values;
        protected transient long retainedInUid;
        static int initialized = Integer.parseInt("17");

        private UidShape() { this("unused"); }
        UidShape(String... values) { this.values = values; }
        protected UidShape(Object ignored, String[] values) { this(values); }

        public synchronized int pinUidShape() { return values.length + initialized; }
        public int \uD801\uDC00(int value) { return value; }
        public int \uD801\uDC00(String[][] value) { return value.length; }
    }

    @SuppressWarnings("serial")
    private static final class ConflictingUid implements Serializable {
        private static final String serialVersionUID = "reserved";

        public int rejectConflictingUid() { return 7; }
    }

    @SuppressWarnings("serial")
    public static final class ExternalValue implements Externalizable {
        private int value;

        public ExternalValue() {}

        ExternalValue(int value) { this.value = value; }

        @Override public void writeExternal(ObjectOutput out) throws IOException {
            out.writeInt(value);
        }

        @Override public void readExternal(ObjectInput in) throws IOException {
            value = in.readInt();
        }

        public int rejectDefaultExternal() { return value; }
    }

    public static void main(String[] args) throws Exception {
        Path stream = Path.of(args[1]);
        switch (args[0]) {
            case "write" -> {
                try (var out = new ObjectOutputStream(Files.newOutputStream(stream))) {
                    out.writeObject(new Object[]{new DefaultPrivate(9), new Inherited(12), new Explicit(17),
                        new RecordValue(22), new ExternalValue(30), new PlatformDefault(33),
                        new PlatformInherited(37), new PlatformExplicit(41), new UidShape("first", "second")});
                }
            }
            case "read" -> {
                try (var in = new ObjectInputStream(Files.newInputStream(stream))) {
                    Object[] values = (Object[]) in.readObject();
                    var inherited = (Inherited) values[1];
                    var platformInherited = (PlatformInherited) values[6];
                    int[] restored = {((DefaultPrivate) values[0]).rejectDefaultPrivate(),
                        inherited.rejectDefaultInherited(), inherited.covPrivateInitializer(),
                        ((Explicit) values[2]).covExplicitUid(), ((RecordValue) values[3]).covRecordValue(),
                        ((ExternalValue) values[4]).rejectDefaultExternal(),
                        ((PlatformDefault) values[5]).rejectDefaultPlatformDirect(),
                        platformInherited.rejectDefaultPlatformIndirect(), platformInherited.covPlatformPrivateInitializer(),
                        ((PlatformExplicit) values[7]).covPlatformExplicitUid(), ((UidShape) values[8]).pinUidShape()};
                    if (!Arrays.equals(restored, new int[]{9, 12, 15, 17, 22, 30, 33, 37, 41, 41, 19}))
                        throw new AssertionError("Incorrect restored values " + Arrays.toString(restored));
                }
            }
            case "uids", "pinned-uids" -> {
                for (Class<?> type : new Class<?>[]{DefaultPrivate.class, Inherited.class, ExternalValue.class,
                        PlatformDefault.class, PlatformInherited.class, UidShape.class}) {
                    long uid = ObjectStreamClass.lookup(type).getSerialVersionUID();
                    if (args[0].equals("pinned-uids")) {
                        var field = type.getDeclaredField("serialVersionUID");
                        int flags = Modifier.PRIVATE | Modifier.STATIC | Modifier.FINAL;
                        field.setAccessible(true);
                        if (field.getType() != long.class || (field.getModifiers() & flags) != flags || field.getLong(null) != uid)
                            throw new AssertionError("Invalid pinned UID field in " + type.getName());
                    }
                    System.out.println(type.getName() + "=" + uid);
                }
            }
            default -> throw new IllegalArgumentException("Unknown serialization operation " + args[0]);
        }
    }
}
