package dev.nativeobfuscator;

import com.google.gson.JsonElement;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Defines configuration spelling, shape, and command scope for both inputs. */
final class ConfigOptions {
    private static final int MAX_CONFIG_BYTES = 1024 * 1024;

    enum Command {
        PROTECT, ANALYZE, HARDEN, VERIFY, APPLY, RESTORE, PROTECT_JVM, VERIFY_JVM, STRIP_METADATA;

        static Command parse(String name) {
            for (Command command : values())
                if (command.name().toLowerCase(Locale.ROOT).replace('_', '-').equals(name)) return command;
            throw new IllegalArgumentException("Unknown command. See --help for supported commands.");
        }

        boolean build() {
            return this == PROTECT || this == ANALYZE || this == HARDEN;
        }

    }

    private enum Kind {
        VALUE("string or number"), LIST("array"), SWITCH("boolean");

        final String description;

        Kind(String description) {
            this.description = description;
        }
    }

    private enum Scope {
        COVERAGE, BUILD, JVM, APPLICATION, CLASS_MAP, INPUT, OUTPUT, OUTPUT_DIRECTORY, STAGED, STATE, CLANG, DRY_RUN, CONFIRM,
        ATTESTATION, CLEANUP, COMPARE_VM, PACKAGE;

        boolean accepts(Command command) {
            return switch (this) {
                case COVERAGE, BUILD -> command.build() || command == Command.VERIFY
                    || command == Command.APPLY || command == Command.RESTORE;
                case JVM -> command != Command.STRIP_METADATA;
                case APPLICATION, CLASS_MAP, INPUT -> true;
                case OUTPUT -> command != Command.VERIFY && command != Command.VERIFY_JVM;
                case OUTPUT_DIRECTORY, PACKAGE -> command == Command.PROTECT;
                case STAGED -> command == Command.VERIFY || command == Command.APPLY || command == Command.VERIFY_JVM;
                case STATE -> command == Command.APPLY || command == Command.RESTORE;
                case CLANG -> command.build() || command == Command.VERIFY || command == Command.APPLY;
                // apply and restore always perform their release operation, so a preview request (including a
                // shared config's workflow.dryRun) must be rejected rather than silently performed (#6).
                // harden implements a real preview; verify is read-only, so the switch is a harmless no-op there.
                case DRY_RUN -> command == Command.HARDEN || command == Command.VERIFY;
                case CONFIRM -> command == Command.HARDEN || command == Command.APPLY;
                case ATTESTATION -> command == Command.APPLY;
                case CLEANUP -> command == Command.STRIP_METADATA;
                case COMPARE_VM -> command == Command.ANALYZE;
            };
        }

        boolean coverage() {
            return this == COVERAGE || this == JVM || this == APPLICATION || this == CLASS_MAP || this == INPUT;
        }
    }

    private record Option(String name, String section, String key, Kind kind, Scope scope) {
        String flag() {
            return "--" + name;
        }

        String configKey() {
            return section + "." + key;
        }
    }

    static final Set<String> CONFIDENTIAL_FLAGS = Set.of("--native-key-password");

    static boolean isConfidential(String flag) {
        return CONFIDENTIAL_FLAGS.contains(flag);
    }

    // Exclude values from diagnostic serialization, including inside nested records.
    static final class Value {
        private final String flag;
        private final transient String value;

        Value(String flag, String value) {
            this.flag = flag;
            this.value = value;
        }

        String flag() { return flag; }
        String value() { return value; }

        @Override public String toString() {
            if (isConfidential(flag)) return flag + "=<redacted>";
            if (flag.equals("--native-optimization") && Set.of("speed", "size").contains(value))
                return flag + "=" + value;
            return flag;
        }
    }

    record Parsed(Command command, List<Value> values, List<Path> configs) {
        Map<String, String> scalars() {
            var scalars = new HashMap<String, String>();
            for (Value value : values)
                if (FLAGS.get(value.flag).kind != Kind.LIST && !isConfidential(value.flag))
                    scalars.put(value.flag, value.value);
            return scalars;
        }

        String literalPassphrase() {
            for (Value value : values)
                if (value.flag.equals("--native-key-password")) return value.value;
            return null;
        }

        Parsed coverage() {
            return new Parsed(Command.ANALYZE, values.stream()
                .filter(value -> FLAGS.get(value.flag).scope.coverage()).toList(), configs);
        }

        Parsed withoutVm() {
            return new Parsed(command, values.stream()
                .filter(value -> !value.flag.startsWith("--native-vm-")).toList(), configs);
        }
    }

    private static final Map<String, Option> FLAGS = new LinkedHashMap<>();
    private static final Map<String, Option> FLAT_KEYS = new HashMap<>();
    private static final Map<String, Map<String, Option>> SECTIONS = new LinkedHashMap<>();
    // Switch pairs that are one tri-state setting: a positive spelling mapped to its explicit negation.
    // A JSON boolean for either spelling resolves to the spelling matching the chosen state, so an
    // explicit false is preserved through the layer merge and can be reversed by a later layer, instead
    // of collapsing to the default as a plain false switch would (#10).
    private static final Map<String, String> NEGATABLE_SWITCHES = Map.of(
        "--native-vm-rotate-dispatch", "--native-vm-no-rotate-dispatch");

    static {
        value("files", Scope.INPUT, "input");
        value("files", Scope.OUTPUT, "output");
        value("files", Scope.OUTPUT_DIRECTORY, "output-directory");
        value("files", Scope.STAGED, "staged");
        value("files", Scope.STATE, "state-dir");

        value("application", Scope.APPLICATION, "application-profile");
        options("application", Kind.SWITCH, Scope.APPLICATION, "minecraft-keep-entrypoints");

        options("selection", Kind.LIST, Scope.COVERAGE, "include", "exclude", "include-regex", "exclude-regex", "hierarchy-jar");
        value("selection", Scope.COVERAGE, "include-annotation", "exclude-annotation", "unsupported", "min-instructions",
            "max-jvm-bridge-instructions", "annotation-match", "jnic-selection");
        value("selection", Scope.CLASS_MAP, "class-map");
        options("selection", Kind.SWITCH, Scope.COVERAGE, "allow-custom-invokedynamic", "outline-constructors", "pin-default-serial-uid");

        options("native", Kind.LIST, Scope.COVERAGE, "target");
        options("native", Kind.LIST, Scope.COVERAGE, "native-vm-include", "native-vm-exclude", "native-vm-backend");
        value("native", Scope.COVERAGE, "native-layout", "native-string-seed", "native-vm-seed", "native-vm-mode", "native-vm-fallback",
            "native-vm-ratio", "native-vm-register-ratio", "native-vm-dual-ratio", "native-intrinsics",
            "native-vm-include-annotation", "native-vm-exclude-annotation", "native-vm-annotation-match");
        options("native", Kind.SWITCH, Scope.COVERAGE, "native-vm-lazy-decrypt", "native-vm-rotate-dispatch",
            "native-vm-no-rotate-dispatch");
        value("native", Scope.BUILD, "zig", "managed-zig", "native-jobs", "native-optimization", "native-flow-seed",
            "native-anti-debug-seed", "native-anti-vm-seed", "native-anti-dump-seed",
            "max-native-bytes", "native-timeout-seconds", "native-retries");
        value("native", Scope.PACKAGE, "native-payload-seed", "native-key-password",
            "native-key-password-env", "native-key-password-file");
        options("native", Kind.SWITCH, Scope.PACKAGE, "native-key-password-stdin");
        options("native", Kind.LIST, Scope.BUILD, "native-target-optimization");
        options("native", Kind.SWITCH, Scope.BUILD, "emit-c", "report-native-sizes", "insecure-no-passphrase");

        value("llvm", Scope.CLANG, "clang");
        value("llvm", Scope.BUILD, "profile", "seed", "max-growth", "llvm-opt", "llvm-plugin", "llvm-passes");
        options("llvm", Kind.SWITCH, Scope.BUILD, "require-llvm-change");
        options("llvm", Kind.LIST, Scope.BUILD, "llvm-include", "llvm-exclude");

        value("jvm", Scope.JVM, "jvm-layout-seed", "jvm-integer-seed", "jvm-string-seed", "jvm-noise-seed", "jvm-keep",
            "jvm-private-method-seed", "jvm-private-field-seed", "jvm-branch-seed", "jvm-all-seed");

        value("analysis", Scope.COVERAGE, "analysis-resistance", "analysis-seed", "analysis-resource-budget",
            "analysis-entry-budget", "analysis-helper-methods", "analysis-helpers-per-method",
            "analysis-decoy-methods", "analysis-llvm-sites");

        option("padding", Kind.VALUE, Scope.COVERAGE, "padding", "mode");
        value("padding", Scope.COVERAGE, "padding-count", "padding-seed", "markers", "marker-seed");
        value("metadata", Scope.JVM, "metadata-decoy-seed", "metadata-decoy-count", "watermark");

        options("workflow", Kind.SWITCH, Scope.DRY_RUN, "dry-run");
        options("workflow", Kind.SWITCH, Scope.COMPARE_VM, "compare-native-vm");
        options("workflow", Kind.SWITCH, Scope.CONFIRM, "confirm-overwrite");
        value("workflow", Scope.ATTESTATION, "attestation", "public-key");
        options("cleanup", Kind.SWITCH, Scope.CLEANUP, "strict-paths");
        value("cleanup", Scope.CLEANUP, "path-rules");
    }

    private ConfigOptions() {}

    static IllegalArgumentException invalidOption(int index, String token, Set<String> allowed) {
        int equals = token.indexOf('=');
        String name = equals < 0 ? token : token.substring(0, equals);
        if (!FLAGS.containsKey(name) && !name.equals("--config") && !allowed.contains(name))
            return new IllegalArgumentException("Unrecognized argument at position " + index);
        return new IllegalArgumentException("Invalid argument " + index + " for " + name
            + (equals < 0 ? "" : " (use separate arguments)"));
    }

    static IllegalArgumentException missingValue(int index, String token, Set<String> allowed) {
        return allowed.contains(token) ? new IllegalArgumentException("Missing value for " + token)
            : invalidOption(index, token, allowed);
    }

    static void checkArgumentForms(String[] arguments) {
        for (int i = 1; i < arguments.length; i++) {
            String token = arguments[i];
            if (arguments[0].equals("launch-verified") && token.equals("--")) break;
            // Catch an attached value even when a preceding option would consume it as a path.
            if (token.startsWith("--native-key-password") && token.indexOf('=') >= 0)
                throw invalidOption(i, token, Set.of());
        }
    }

    private static void requireScope(Option option, Command command, boolean fromFile) {
        if (option.scope.accepts(command)) return;
        if (option.scope == Scope.PACKAGE) {
            String action = command.name().toLowerCase(Locale.ROOT);
            throw new IllegalArgumentException(option.flag() + " is unsupported by " + action
                + " because nothing in this build consumes it. Use protect with JAR output.");
        }
        throw new IllegalArgumentException("Unknown option " + option.flag() + " for "
            + command.name().toLowerCase(Locale.ROOT).replace('_', '-') + (fromFile ? " (from --config)" : ""));
    }

    private static void value(String section, Scope scope, String... names) {
        options(section, Kind.VALUE, scope, names);
    }

    private static void options(String section, Kind kind, Scope scope, String... names) {
        String prefix = section + "-";
        for (String name : names)
            option(section, kind, scope, name, camelCase(name.startsWith(prefix) ? name.substring(prefix.length()) : name));
    }

    // Returns {positiveFlag, negativeFlag} if the given switch flag is part of a negatable pair, else null.
    private static String[] negatablePair(String flag) {
        String negation = NEGATABLE_SWITCHES.get(flag);
        if (negation != null) return new String[] {flag, negation};
        for (var entry : NEGATABLE_SWITCHES.entrySet())
            if (entry.getValue().equals(flag)) return new String[] {entry.getKey(), entry.getValue()};
        return null;
    }

    private static void option(String section, Kind kind, Scope scope, String name, String key) {
        var option = new Option(name, section, key, kind, scope);
        FLAGS.put(option.flag(), option);
        FLAT_KEYS.put(name, option);
        FLAT_KEYS.put(camelCase(name), option);
        SECTIONS.computeIfAbsent(section, ignored -> new LinkedHashMap<>()).put(key, option);
    }

    private static String camelCase(String name) {
        var key = new StringBuilder();
        boolean upper = false;
        for (int i = 0; i < name.length(); i++) {
            char letter = name.charAt(i);
            if (letter == '-') {
                upper = true;
            } else {
                key.append(upper ? Character.toUpperCase(letter) : letter);
                upper = false;
            }
        }
        return key.toString();
    }

    static Parsed parse(String[] arguments) throws IOException {
        checkArgumentForms(arguments);
        Command command = Command.parse(arguments[0]);
        var cli = new ArrayList<Value>();
        var seen = new HashSet<Option>();
        var configs = new ArrayList<Path>();
        for (int i = 1; i < arguments.length; i++) {
            String flag = arguments[i];
            if (flag.equals("--config")) {
                if (++i == arguments.length) throw new IllegalArgumentException("Missing value for --config");
                configs.add(Path.of(arguments[i]));
                continue;
            }
            Option option = FLAGS.get(flag);
            if (option == null) throw invalidOption(i, flag, Set.of());
            requireScope(option, command, false);
            if (!seen.add(option) && option.kind != Kind.LIST)
                throw new IllegalArgumentException("Repeated option " + flag);
            if (option.kind == Kind.SWITCH) {
                cli.add(new Value(flag, "true"));
            } else {
                if (++i == arguments.length) throw new IllegalArgumentException("Missing value for " + flag);
                cli.add(new Value(flag, arguments[i]));
            }
        }

        Option literal = FLAGS.get("--native-key-password");
        boolean hasLiteral = seen.contains(literal);
        var merged = new ArrayList<Value>();
        for (Path config : configs) {
            var layer = load(config);
            if (layer.fields.contains(literal)) {
                if (hasLiteral) throw new RepeatedOption(literal.flag());
                hasLiteral = true;
            }
            // Track fields that produce no CLI value so false and [] can clear an earlier setting.
            merged.removeIf(value -> layer.fields.contains(FLAGS.get(value.flag)));
            merged.addAll(layer.values);
        }
        // The CLI replaces a layered choice even when it uses the opposite spelling.
        // Keep both explicit CLI flags so the resolver still diagnoses a conflict.
        for (var pair : NEGATABLE_SWITCHES.entrySet()) {
            var positive = FLAGS.get(pair.getKey());
            var negative = FLAGS.get(pair.getValue());
            if (seen.contains(positive) || seen.contains(negative)) {
                seen.add(positive);
                seen.add(negative);
            }
        }
        merged.removeIf(value -> seen.contains(FLAGS.get(value.flag)));
        for (Value value : merged) requireScope(FLAGS.get(value.flag), command, true);
        merged.addAll(cli);
        long sources = merged.stream().filter(value -> value.flag.startsWith("--native-key-password")).count();
        if (sources > 1)
            throw new IllegalArgumentException("Choose a single build key source. Supply only one passphrase input.");
        // Check the final output after applying overlays and CLI overrides. This
        // also protects release and cleanup commands that do not run a build.
        if (!configs.isEmpty()) {
            for (Value value : merged)
                if (value.flag.equals("--output") || value.flag.equals("--output-directory"))
                    rejectConfigOverwrite(Path.of(value.value), configs);
        }
        return new Parsed(command, List.copyOf(merged), List.copyOf(configs));
    }

    // Reject a destination that resolves to one of the configuration files, so a build never overwrites
    // the settings it just read. Compares normalized paths and existing-file identity, and names the
    // offending path without printing its contents (#14).
    static void rejectConfigOverwrite(Path output, List<Path> configs) throws IOException {
        Path target = output.toAbsolutePath().normalize();
        for (Path config : configs) {
            if (target.equals(config.toAbsolutePath().normalize())
                    || !Files.notExists(target) && Files.isSameFile(target, config))
                throw new IllegalArgumentException("Output must not replace the configuration file: " + config);
        }
    }

    private record Layer(Set<Option> fields, List<Value> values) {}

    private static Layer load(Path path) throws IOException {
        try {
            byte[] bytes;
            try (var input = Files.newInputStream(path)) {
                bytes = input.readNBytes(MAX_CONFIG_BYTES + 1);
            }
            if (bytes.length > MAX_CONFIG_BYTES)
                throw new IOException("Config file exceeds size limit");
            String content = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            try (var reader = new JsonReader(new StringReader(content))) {
                reader.setStrictness(Strictness.STRICT);
                var values = new ArrayList<Value>();
                var seen = new HashSet<Option>();
                var topLevel = new HashSet<String>();
                reader.beginObject();
                while (reader.hasNext()) {
                    String name = reader.nextName();
                    if (!topLevel.add(name)) throw new IllegalArgumentException("Duplicate config field " + name);
                    var section = SECTIONS.get(name);
                    if (section != null && reader.peek() == JsonToken.BEGIN_OBJECT) {
                        var members = new HashSet<String>();
                        reader.beginObject();
                        while (reader.hasNext()) {
                            String key = reader.nextName();
                            String field = name + "." + key;
                            if (!members.add(key)) throw new IllegalArgumentException("Duplicate config field " + field);
                            readValue(reader, section.get(key), field, seen, values);
                        }
                        reader.endObject();
                    } else {
                        readValue(reader, FLAT_KEYS.get(name), name, seen, values);
                    }
                }
                reader.endObject();
                if (reader.peek() != JsonToken.END_DOCUMENT)
                    throw new IllegalArgumentException("Trailing config data");
                return new Layer(seen, values);
            }
        } catch (RepeatedOption failure) {
            throw failure;
        } catch (IOException | RuntimeException failure) {
            throw new IOException("Invalid config " + path + ": " + failure.getMessage(), failure);
        }
    }

    // Separate colliding aliases (a usage error) from duplicate JSON members (a file error).
    private static final class RepeatedOption extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;

        RepeatedOption(String flag) {
            super("Repeated option " + flag);
        }
    }

    private static void readValue(JsonReader reader, Option option, String name, Set<Option> seen, List<Value> values) {
        if (option == null) throw new IllegalArgumentException("Unknown config field " + name);
        if (!seen.add(option)) throw new RepeatedOption(option.flag());
        JsonElement value = JsonParser.parseReader(reader);
        switch (option.kind) {
            case LIST -> {
                if (!value.isJsonArray()) throw new IllegalArgumentException(name + " must be an array");
                for (JsonElement item : value.getAsJsonArray())
                    values.add(new Value(option.flag(), stringValue(item, name)));
            }
            case SWITCH -> {
                if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isBoolean())
                    throw new IllegalArgumentException(name + " must be a boolean");
                String[] pair = negatablePair(option.flag());
                if (pair != null) {
                    Option positive = FLAGS.get(pair[0]);
                    Option negative = FLAGS.get(pair[1]);
                    Option partner = option.flag().equals(positive.flag()) ? negative : positive;
                    // Mark both spellings touched: a later layer then clears either earlier choice, and
                    // the two spellings together in one layer are rejected as contradictory.
                    if (!seen.add(partner)) throw new RepeatedOption(partner.flag());
                    boolean enabled = option.flag().equals(positive.flag()) == value.getAsBoolean();
                    values.add(new Value((enabled ? positive : negative).flag(), "true"));
                } else if (value.getAsBoolean()) {
                    values.add(new Value(option.flag(), "true"));
                }
            }
            case VALUE -> values.add(new Value(option.flag(), stringValue(value, name)));
        }
    }

    private static String stringValue(JsonElement value, String name) {
        if (!value.isJsonPrimitive() || value.getAsJsonPrimitive().isBoolean())
            throw new IllegalArgumentException(name + " must be a string or a number");
        return value.getAsString();
    }

    // Fields whose scope admits a command for shared-configuration reuse, but whose value that command
    // always rejects before any input is processed. They are kept parseable (so a shared configuration
    // layer still works) but hidden from the command's own help, which should list only usable fields;
    // the unfiltered help still shows them (#19).
    private static final Map<Command, Set<String>> INACTIVE_FLAGS = Map.of(
        Command.ANALYZE, Set.of("--output", "--emit-c", "--report-native-sizes",
            "--max-native-bytes", "--native-timeout-seconds", "--native-retries"),
        Command.HARDEN, Set.of("--emit-c", "--confirm-overwrite"),
        Command.VERIFY, Set.of("--dry-run"));

    private static boolean active(Option option, Command command) {
        if (command == null) return true;
        if (!option.scope.accepts(command) || INACTIVE_FLAGS.getOrDefault(command, Set.of()).contains(option.flag()))
            return false;
        return switch (command) {
            case RESTORE -> option.scope == Scope.OUTPUT || option.scope == Scope.STATE;
            case VERIFY, APPLY -> option.scope != Scope.BUILD;
            case ANALYZE -> option.scope.coverage() || option.scope == Scope.COMPARE_VM
                || option.name.equals("native-flow-seed") || option.name.equals("native-anti-debug-seed")
                || option.name.equals("native-anti-vm-seed") || option.name.equals("native-anti-dump-seed");
            case STRIP_METADATA, PROTECT_JVM, VERIFY_JVM -> !option.name.equals("minecraft-keep-entrypoints");
            default -> true;
        };
    }

    static String help(Command command) {
        var help = new StringBuilder("""
            Use COMMAND --config PATH [--config OVERRIDES] [CLI options].
            Later files override earlier files per field. An empty array clears a list. False disables a switch.
            CLI values override file settings. Repeatable CLI options replace their arrays.
            Legacy flat JSON keys still work. Relative paths resolve from the working directory.

            Grouped JSON fields
            """);
        for (var section : SECTIONS.entrySet()) {
            var options = section.getValue().values().stream()
                .filter(option -> active(option, command)).toList();
            if (options.isEmpty()) continue;
            help.append('\n').append(section.getKey()).append('\n');
            for (Option option : options)
                help.append("  %-34s %-34s %s%n".formatted(option.configKey(), option.flag(), option.kind.description));
        }
        return help.toString();
    }

    static Long unsignedOption(Map<String, String> options, String option) {
        String value = options.get(option);
        if (value == null) return null;
        try {
            return Long.parseUnsignedLong(value);
        } catch (NumberFormatException invalid) {
            throw new IllegalArgumentException(option + " requires an unsigned 64-bit integer");
        }
    }

    static Path path(Map<String, String> options, String key) {
        if (!options.containsKey(key)) throw new IllegalArgumentException("Required option " + key);
        return Path.of(options.get(key)).toAbsolutePath().normalize();
    }

    static Pattern glob(String input) {
        var regex = new StringBuilder();
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '*') regex.append(".*");
            else if (c == '?') regex.append('.');
            else regex.append(Pattern.quote(String.valueOf(c)));
        }
        return Pattern.compile(regex.toString());
    }
}
