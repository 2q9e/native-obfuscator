package dev.nativeobfuscator;

import dev.nativeobfuscator.MethodSelection.Choice;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import static javax.xml.stream.XMLStreamConstants.*;
import static org.objectweb.asm.Opcodes.*;

/** Imports the selection portion of a JNIC file, independent of its compiler settings. */
record JnicSelection(List<Rule> includes, List<Rule> excludes, MethodSelection annotations) {
    private static final int MAX_BYTES = 1024 * 1024;

    record Rule(Pattern className, Pattern methodName, Pattern methodDesc) {
        boolean matches(ClassNode owner, MethodNode method) {
            return (className == null || className.matcher(owner.name).matches())
                && (methodName == null || methodName.matcher(method.name).matches())
                && (methodDesc == null || methodDesc.matcher(method.desc).matches());
        }
    }

    Choice select(ClassNode owner, MethodNode method) {
        if (method.name.equals("<init>") || (owner.access & ACC_INTERFACE) != 0
                || (method.access & (ACC_NATIVE | ACC_ABSTRACT)) != 0
                || ((owner.access & ACC_ENUM) != 0 && method.name.equals("values")))
            return Choice.OUTSIDE;

        // A method annotation takes precedence over a class annotation. Exclusion wins a tie.
        boolean methodInclude = annotations.onMethod(method, annotations.includeAnnotation());
        boolean classInclude = !methodInclude && annotations.onClass(owner, annotations.includeAnnotation());
        if (!methodInclude && !classInclude && !matches(includes, owner, method)) return Choice.OUTSIDE;
        if (annotations.onMethod(method, annotations.excludeAnnotation())) return Choice.XML_ANNOTATION;
        if (methodInclude) return Choice.INCLUDED;
        if (annotations.onClass(owner, annotations.excludeAnnotation())) return Choice.XML_ANNOTATION;
        if (classInclude) return Choice.INCLUDED;
        return matches(excludes, owner, method) ? Choice.XML_PATTERN : Choice.INCLUDED;
    }

    private static boolean matches(List<Rule> rules, ClassNode owner, MethodNode method) {
        for (Rule rule : rules) if (rule.matches(owner, method)) return true;
        return false;
    }

    // Only the effective rules affect the runtime identity, independent of XML formatting or path.
    void updateDigest(MessageDigest digest) {
        digest.update("JNIC selection v1".getBytes(StandardCharsets.US_ASCII));
        update(digest, annotations.includeAnnotation());
        update(digest, annotations.excludeAnnotation());
        for (var rules : List.of(includes, excludes)) {
            digest.update(ByteBuffer.allocate(4).putInt(rules.size()).array());
            for (Rule rule : rules) {
                update(digest, rule.className);
                update(digest, rule.methodName);
                update(digest, rule.methodDesc);
            }
        }
    }

    private static void update(MessageDigest digest, Object field) {
        if (field == null) {
            digest.update((byte) 0);
        } else {
            byte[] bytes = field.toString().getBytes(StandardCharsets.UTF_8);
            digest.update((byte) 1);
            digest.update(ByteBuffer.allocate(4).putInt(bytes.length).array());
            digest.update(bytes);
        }
    }

    static JnicSelection load(Path path) throws IOException {
        try (var input = Files.newInputStream(path)) {
            byte[] data = input.readNBytes(MAX_BYTES + 1);
            if (data.length > MAX_BYTES) throw new IOException("JNIC selection exceeds 1 MiB: " + path);
            var factory = XMLInputFactory.newDefaultFactory();
            factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
            factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
            var reader = factory.createXMLStreamReader(new ByteArrayInputStream(data));
            try {
                return read(reader);
            } finally {
                reader.close();
            }
        } catch (XMLStreamException | IllegalArgumentException failure) {
            throw new IOException("Invalid JNIC selection " + path + ": " + failure.getMessage(), failure);
        }
    }

    private static JnicSelection read(XMLStreamReader reader) throws XMLStreamException {
        while (reader.hasNext()) {
            int event = reader.next();
            if (event == DTD) throw error(reader, "DOCTYPE is not allowed");
            if (event == START_ELEMENT) break;
        }
        if (!reader.isStartElement() || !element(reader).equals("jnic")) throw error(reader, "Expected <jnic>");
        var seen = new HashSet<String>();
        List<Rule> includes = List.of(), excludes = List.of();
        String include = null, exclude = null;
        while (reader.nextTag() == START_ELEMENT) {
            String name = element(reader);
            if (!seen.add(name)) throw error(reader, "Duplicate <" + name + ">");
            switch (name) {
                case "include" -> includes = rules(reader);
                case "exclude" -> excludes = rules(reader);
                case "includeAnnotation" -> include = reader.getElementText().strip();
                case "excludeAnnotation" -> exclude = reader.getElementText().strip();
                case "options", "targets" -> skip(reader);
                default -> throw error(reader, "Unknown JNIC element <" + name + ">");
            }
        }
        // Consume the rest of the document so a second root or trailing data fails.
        while (reader.hasNext()) reader.next();
        if (includes.isEmpty() && include == null)
            throw new IllegalArgumentException("Specify an <include> match or <includeAnnotation>. Use <include><match/></include> for all methods");
        return new JnicSelection(includes, excludes, new MethodSelection(
            MethodSelection.descriptor(include), MethodSelection.descriptor(exclude)));
    }

    private static String element(XMLStreamReader reader) throws XMLStreamException {
        if (!reader.getName().getNamespaceURI().isEmpty() || reader.getAttributeCount() != 0)
            throw error(reader, "Unexpected namespace or attribute on " + reader.getName());
        return reader.getLocalName();
    }

    private static List<Rule> rules(XMLStreamReader reader) throws XMLStreamException {
        var rules = new ArrayList<Rule>();
        while (reader.nextTag() == START_ELEMENT) {
            if (!reader.getName().getNamespaceURI().isEmpty() || !reader.getLocalName().equals("match"))
                throw error(reader, "Expected <match>");
            Pattern owner = null, name = null, descriptor = null;
            for (int i = 0; i < reader.getAttributeCount(); i++) {
                String key = reader.getAttributeName(i).toString();
                try {
                    switch (key) {
                        case "className" -> owner = Pattern.compile(reader.getAttributeValue(i));
                        case "methodName" -> name = Pattern.compile(reader.getAttributeValue(i));
                        case "methodDesc" -> descriptor = Pattern.compile(reader.getAttributeValue(i));
                        default -> throw error(reader, "Unknown match attribute " + key);
                    }
                } catch (PatternSyntaxException invalid) {
                    throw error(reader, "Invalid " + key + " regex: " + invalid.getDescription());
                }
            }
            if (reader.nextTag() != END_ELEMENT) throw error(reader, "Expected an empty <match>");
            rules.add(new Rule(owner, name, descriptor));
        }
        return List.copyOf(rules);
    }

    private static void skip(XMLStreamReader reader) throws XMLStreamException {
        int depth = 1;
        while (depth > 0) {
            switch (reader.next()) {
                case START_ELEMENT -> depth++;
                case END_ELEMENT -> depth--;
            }
        }
    }

    private static XMLStreamException error(XMLStreamReader reader, String message) {
        return new XMLStreamException(message, reader.getLocation());
    }
}
