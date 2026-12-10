package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

record LlvmScope(List<Pattern> includes, List<Pattern> excludes) {
    static final LlvmScope ALL = new LlvmScope(List.of(), List.of());
    private static final Pattern FILE_OPTION = Pattern.compile("[<;]functions-file=([^;>,]*)");
    private static final Pattern BASENAME = Pattern.compile("[A-Za-z0-9_.$-]+");
    private static final String SELECTION_FILE = "llvm-functions.txt";

    LlvmScope {
        includes = List.copyOf(includes);
        excludes = List.copyOf(excludes);
    }

    boolean enabled() {
        return !includes.isEmpty() || !excludes.isEmpty();
    }

    boolean includesMethod(String method) {
        return (includes.isEmpty() || matches(includes, method)) && !matches(excludes, method);
    }

    String preset(String pipeline) {
        return enabled() ? pipeline.replace(";prefix=method_>", ";prefix=method_;functions-file=" + SELECTION_FILE + ">")
            : pipeline;
    }

    private void writeSelection(Path workspace, Map<String, String> symbols) throws IOException {
        if (!enabled()) return;
        var selection = new StringBuilder();
        symbols.forEach((symbol, method) -> {
            if (includesMethod(method))
                selection.append(symbol).append('\n');
        });
        Files.writeString(workspace.resolve(SELECTION_FILE), selection, StandardCharsets.US_ASCII);
    }

    static Path functionsDirectory(Path workspace, String pipeline) {
        return FILE_OPTION.matcher(pipeline).find() ? workspace.resolve("llvm-selection") : null;
    }

    void stageSelection(Path workspace, Map<String, String> symbols, String pipeline) throws IOException {
        Path directory = functionsDirectory(workspace, pipeline);
        if (directory == null) return;
        Files.createDirectory(directory);
        writeSelection(directory, symbols);
        var staged = new HashSet<String>();
        if (enabled()) staged.add(SELECTION_FILE);
        var matcher = FILE_OPTION.matcher(pipeline);
        while (matcher.find()) {
            String name = matcher.group(1);
            if (!BASENAME.matcher(name).matches() || name.equals(".") || name.equals(".."))
                throw new IOException("Invalid LLVM functions-file basename: " + name);
            if (!staged.add(name)) continue;
            Path source = Path.of(name).toAbsolutePath();
            if (!Files.isRegularFile(source))
                throw new IOException("LLVM function list is missing or is not a regular file: " + source);
            Files.copy(source, directory.resolve(name));
        }
    }

    private static boolean matches(List<Pattern> patterns, String method) {
        return patterns.stream().anyMatch(pattern -> pattern.matcher(method).matches());
    }
}
