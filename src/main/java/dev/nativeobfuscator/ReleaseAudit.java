package dev.nativeobfuscator;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;

final class ReleaseAudit {
    private static final Pattern RESOURCE_NAMESPACE = Pattern.compile("^META-INF/Runtime[0-9a-f]{32}/");
    private static final int MAX_RULE_BYTES = 64 * 1024;
    private static final int MAX_RULES = Long.SIZE;
    private static final int MAX_LITERAL_LENGTH = 512;
    private static final int MAX_TEXT_BYTES = 8 * 1024 * 1024;
    private static final int MAX_REPORTED_ENTRIES = 4096;
    private static final int MAX_ENTRY_LABEL = 1024;
    private static final int CONSTANT_UTF8 = 1;
    private static final int CONSTANT_STRING = 8;
    private static final Set<String> TEXT_SUFFIXES = Set.of(
        "cfg", "conf", "csv", "ini", "json", "json5", "lang", "list", "mcmeta", "mf",
        "properties", "toml", "txt", "xml", "yaml", "yml", "accesswidener");

    private ReleaseAudit() {}

    record Finding(String entry, int ruleLine) {}

    record Result(int ruleCount, int classFiles, int textResources, int nativeLibraries,
                  List<String> unscannedTextEntries, List<Finding> findings) {
        Result {
            unscannedTextEntries = List.copyOf(unscannedTextEntries);
            findings = List.copyOf(findings);
        }

        boolean clean() {
            return findings.isEmpty() && unscannedTextEntries.isEmpty();
        }
    }

    static Result scan(Path jar, Path rules) throws IOException {
        return scan(jar, rules, false, false);
    }

    static Result scan(Path jar, Path rules, boolean scanNative, boolean scanPaths) throws IOException {
        Map<String, byte[]> entries;
        try {
            if (!Files.isRegularFile(jar)) throw new IOException("Expected a regular JAR file");
            Archive.checkFileSize(Files.size(jar));
            entries = Archive.readLibrary(jar);
        } catch (IOException failure) {
            // Archive diagnostics can include entry names from the artifact.
            throw new IOException("Could not read JAR for release audit");
        }

        return scan(entries, rules, scanNative, scanPaths);
    }

    static Result scan(Map<String, byte[]> entries, Path rules, boolean scanNative, boolean scanPaths) throws IOException {
        var literals = readRules(rules);
        var matcher = new LiteralMatcher(literals);
        var nativeMatcher = scanNative ? new LiteralMatcher(literals,
            StandardCharsets.UTF_8, StandardCharsets.UTF_16LE, StandardCharsets.UTF_16BE) : null;
        var findings = new ArrayList<Finding>();
        var unscannedText = new ArrayList<String>();
        int classFiles = 0;
        int textResources = 0;
        int nativeLibraries = 0;
        int entryNumber = 0;
        for (var entry : entries.entrySet()) {
            entryNumber++;
            String name = entry.getKey();
            byte[] bytes = entry.getValue();
            long matched = scanPaths ? matcher.matches(name) : 0;
            if (name.endsWith(".class")) {
                try {
                    matched |= scanPaths ? classUtf8(bytes, matcher) : classStrings(bytes, matcher);
                } catch (IOException | IllegalArgumentException | IndexOutOfBoundsException error) {
                    throw new IOException("Could not inspect JVM constants in " + entryLabel(name, entryNumber, matcher));
                }
                classFiles++;
            } else if (isText(name)) {
                String text = bytes.length <= MAX_TEXT_BYTES ? readableText(bytes) : null;
                if (text == null) {
                    unscannedText.add(entryLabel(name, entryNumber, matcher));
                    checkReportLimit(findings.size() + unscannedText.size());
                } else {
                    matched |= matcher.matches(text);
                    textResources++;
                }
            } else if (nativeMatcher != null && isNative(name)) {
                matched |= nativeMatcher.matches(bytes);
                nativeLibraries++;
            } else if (nativeMatcher != null && RESOURCE_NAMESPACE.matcher(name).find()
                    && name.endsWith("/" + NativeBundle.NAME)) {
                Map<String, byte[]> libraries;
                try {
                    libraries = NativeBundle.read(bytes);
                } catch (IOException invalid) {
                    throw new IOException("Could not inspect native bundle in " + entryLabel(name, entryNumber, matcher));
                }
                for (var library : libraries.entrySet()) {
                    long libraryMatches = nativeMatcher.matches(library.getValue());
                    if (scanPaths) libraryMatches |= matcher.matches(library.getKey());
                    addFindings(findings, literals, libraryMatches,
                        entryLabel(name + "!/" + library.getKey(), entryNumber, matcher), unscannedText.size());
                    nativeLibraries++;
                }
            }

            if (matched != 0)
                addFindings(findings, literals, matched, entryLabel(name, entryNumber, matcher), unscannedText.size());
        }
        return new Result(literals.size(), classFiles, textResources, nativeLibraries, unscannedText, findings);
    }

    private static boolean isNative(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".so") || lower.endsWith(".dll") || lower.endsWith(".dylib");
    }

    private static void addFindings(List<Finding> findings, List<Literal> literals,
                                    long matched, String label, int unscanned) throws IOException {
        while (matched != 0) {
            int index = Long.numberOfTrailingZeros(matched);
            findings.add(new Finding(label, literals.get(index).line()));
            checkReportLimit(findings.size() + unscanned);
            matched &= matched - 1;
        }
    }

    private static void checkReportLimit(int count) throws IOException {
        if (count > MAX_REPORTED_ENTRIES) throw new IOException("Release audit report exceeds its finding limit");
    }

    private static String entryLabel(String name, int entryNumber, LiteralMatcher matcher) {
        if (name.length() > MAX_ENTRY_LABEL || matcher.matches(name) != 0)
            return "[archive entry " + entryNumber + ", name withheld]";
        return name;
    }

    private static boolean isText(String name) {
        if (name.equals("mcmod.info")) return true;
        if (name.startsWith("META-INF/services/") && !name.endsWith("/")) return true;
        int separator = name.lastIndexOf('.');
        return separator > name.lastIndexOf('/')
            && TEXT_SUFFIXES.contains(name.substring(separator + 1).toLowerCase(Locale.ROOT));
    }

    private static long classStrings(byte[] bytes, LiteralMatcher matcher) {
        var reader = new ClassReader(bytes);
        var buffer = new char[reader.getMaxStringLength()];
        var scanned = new BitSet(reader.getItemCount());
        long matched = 0;
        for (int index = 1; index < reader.getItemCount(); index++) {
            int offset = reader.getItem(index);
            if (offset != 0 && reader.readByte(offset - 1) == CONSTANT_STRING) {
                int reference = reader.readUnsignedShort(offset);
                int target = reader.getItem(reference);
                if (target == 0 || reader.readByte(target - 1) != CONSTANT_UTF8)
                    throw new IllegalArgumentException("Invalid string constant");
                if (!scanned.get(reference)) {
                    matched |= matcher.matches(reader.readUTF8(offset, buffer));
                    scanned.set(reference);
                }
            }
        }
        return matched;
    }

    private static long classUtf8(byte[] bytes, LiteralMatcher matcher) throws IOException {
        var reader = new ClassReader(bytes);
        long matched = 0;
        for (int index = 1; index < reader.getItemCount(); index++) {
            int offset = reader.getItem(index);
            if (offset == 0 || reader.readByte(offset - 1) != CONSTANT_UTF8) continue;
            int length = reader.readUnsignedShort(offset);
            if (length > bytes.length - offset - 2) throw new IOException("Invalid UTF-8 constant length");
            var input = new DataInputStream(new ByteArrayInputStream(bytes, offset, length + 2));
            matched |= matcher.matches(input.readUTF());
        }
        return matched;
    }

    private record Literal(int line, String value) {}

    private static List<Literal> readRules(Path path) throws IOException {
        byte[] bytes;
        try {
            if (!Files.isRegularFile(path)) throw new IOException("Expected a regular rules file");
            try (var input = Files.newInputStream(path)) {
                bytes = input.readNBytes(MAX_RULE_BYTES + 1);
            }
        } catch (IOException error) {
            throw new IOException("Could not read release audit rules");
        }
        if (bytes.length > MAX_RULE_BYTES) throw new IOException("Release audit rules exceed size limit");

        var rules = new ArrayList<Literal>();
        String text;
        try {
            text = utf8(bytes);
        } catch (CharacterCodingException error) {
            throw new IOException("Release audit rules must be valid UTF-8");
        }
        var lines = text.lines().iterator();
        int number = 0;
        while (lines.hasNext()) {
            String line = lines.next();
            number++;
            if (line.isEmpty()) continue;
            if (line.length() > MAX_LITERAL_LENGTH)
                throw new IOException("Release audit rule is too long at line " + number);
            if (rules.size() == MAX_RULES) throw new IOException("Release audit has too many rules");
            rules.add(new Literal(number, line));
        }
        if (rules.isEmpty()) throw new IOException("Release audit requires at least one literal rule");
        return rules;
    }

    private static String readableText(byte[] bytes) {
        try {
            return utf8(bytes);
        } catch (CharacterCodingException error) {
            return null;
        }
    }

    private static String utf8(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
    }

    // Aho–Corasick searches all rules in one pass and reports overlapping matches.
    private static final class LiteralMatcher {
        private static final class State {
            final Map<Character, State> edges = new HashMap<>();
            State fallback;
            long matches;
        }

        private final State root = new State();

        LiteralMatcher(List<Literal> literals, Charset... encodings) {
            for (int index = 0; index < literals.size(); index++) {
                String value = literals.get(index).value();
                if (encodings.length == 0) {
                    add(value, index);
                } else {
                    for (var encoding : encodings)
                        add(new String(value.getBytes(encoding), StandardCharsets.ISO_8859_1), index);
                }
            }

            var pending = new ArrayDeque<State>();
            for (State child : root.edges.values()) {
                child.fallback = root;
                pending.add(child);
            }
            while (!pending.isEmpty()) {
                State state = pending.removeFirst();
                for (var edge : state.edges.entrySet()) {
                    State child = edge.getValue();
                    child.fallback = transition(state.fallback, edge.getKey());
                    child.matches |= child.fallback.matches;
                    pending.add(child);
                }
            }
        }

        private void add(String value, int index) {
            State state = root;
            for (int i = 0; i < value.length(); i++)
                state = state.edges.computeIfAbsent(value.charAt(i), ignored -> new State());
            state.matches |= 1L << index;
        }

        long matches(byte[] bytes) {
            State state = root;
            long matched = 0;
            for (byte value : bytes) {
                state = transition(state, (char) Byte.toUnsignedInt(value));
                matched |= state.matches;
            }
            return matched;
        }

        long matches(String value) {
            State state = root;
            long matched = 0;
            for (int index = 0; index < value.length(); index++) {
                state = transition(state, value.charAt(index));
                matched |= state.matches;
            }
            return matched;
        }

        private State transition(State state, char character) {
            for (;;) {
                State child = state.edges.get(character);
                if (child != null) return child;
                if (state == root) return root;
                state = state.fallback;
            }
        }
    }
}
