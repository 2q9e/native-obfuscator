package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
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
import org.objectweb.asm.ClassReader;

final class ReleaseAudit {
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

    record Result(int ruleCount, int classFiles, int textResources,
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
        var literals = readRules(rules);
        var matcher = new LiteralMatcher(literals);
        Map<String, byte[]> entries;
        try {
            if (!Files.isRegularFile(jar)) throw new IOException("Expected a regular JAR file");
            Archive.checkFileSize(Files.size(jar));
            entries = Archive.readLibrary(jar);
        } catch (IOException failure) {
            // Archive diagnostics can include entry names from the artifact.
            throw new IOException("Could not read JAR for release audit");
        }

        var findings = new ArrayList<Finding>();
        var unscannedText = new ArrayList<String>();
        int classFiles = 0;
        int textResources = 0;
        int entryNumber = 0;
        for (var entry : entries.entrySet()) {
            entryNumber++;
            String name = entry.getKey();
            byte[] bytes = entry.getValue();
            long matched;
            if (name.endsWith(".class")) {
                try {
                    matched = classStrings(bytes, matcher);
                } catch (IllegalArgumentException | IndexOutOfBoundsException error) {
                    throw new IOException("Could not inspect JVM constants in " + entryLabel(name, entryNumber, matcher));
                }
                classFiles++;
            } else if (isText(name)) {
                try {
                    if (bytes.length > MAX_TEXT_BYTES) {
                        unscannedText.add(entryLabel(name, entryNumber, matcher));
                        checkReportLimit(findings.size() + unscannedText.size());
                        continue;
                    }
                    matched = matcher.matches(utf8(bytes));
                } catch (CharacterCodingException error) {
                    unscannedText.add(entryLabel(name, entryNumber, matcher));
                    checkReportLimit(findings.size() + unscannedText.size());
                    continue;
                }
                textResources++;
            } else {
                continue;
            }

            if (matched != 0) {
                String label = entryLabel(name, entryNumber, matcher);
                while (matched != 0) {
                    int index = Long.numberOfTrailingZeros(matched);
                    findings.add(new Finding(label, literals.get(index).line()));
                    checkReportLimit(findings.size() + unscannedText.size());
                    matched &= matched - 1;
                }
            }
        }
        return new Result(literals.size(), classFiles, textResources, unscannedText, findings);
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

        LiteralMatcher(List<Literal> literals) {
            for (int index = 0; index < literals.size(); index++) {
                String value = literals.get(index).value();
                State state = root;
                for (int i = 0; i < value.length(); i++)
                    state = state.edges.computeIfAbsent(value.charAt(i), ignored -> new State());
                state.matches |= 1L << index;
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
