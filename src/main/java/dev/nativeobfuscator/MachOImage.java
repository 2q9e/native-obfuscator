package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

final class MachOImage {
    private static final int HEADER_BYTES = 32;
    private static final int LC_SEGMENT_64 = 0x19;
    private static final int LC_DYLD_INFO = 0x22;
    private static final int LC_DYLD_EXPORTS_TRIE = 0x80000033;
    private static final int MAX_LOAD_COMMANDS = 4096;
    private static final int MAX_SECTIONS = 4096;
    private static final int MAX_EXPORT_TRIE_BYTES = 4 * 1024 * 1024;
    private static final int MAX_EXPORT_EDGE_BYTES = 65_536;
    private static final int S_ATTR_INSTRUCTIONS = 0x80000400;
    private static final int S_ATTR_RELOCATIONS = 0x00000300;

    private record Segment(String name, long address, long size, long offset, long fileSize,
                           int maxPermissions, int permissions) {
        boolean executable() {
            return permissions == 5 && maxPermissions == 5;
        }

        boolean readOnlyData() {
            return name.equals("__NOBIND") && permissions == 1 && maxPermissions == 1;
        }
    }

    private record Section(String name, Segment segment, long address, long size, long offset, int flags,
                           boolean relocated) {
        boolean instructions() {
            return (flags & S_ATTR_INSTRUCTIONS) != 0;
        }

        boolean regular() {
            return (flags & 0xff) == 0;
        }
    }

    record CodeSection(long address, long bytes) {}

    private record ExportTrie(long offset, long size) {}

    private final ByteBuffer image;
    private final List<Section> sections = new ArrayList<>();
    private final List<Segment> segments = new ArrayList<>();
    private ExportTrie exports;

    private MachOImage(ByteBuffer image) {
        this.image = image;
    }

    static MachOImage read(byte[] binary, NativeTarget target) throws IOException {
        int cpu = switch (target) {
            case MACOS_X64 -> 0x01000007;
            case MACOS_ARM64 -> 0x0100000c;
            default -> throw new IllegalArgumentException("Expected a macOS target");
        };
        var result = new MachOImage(ByteBuffer.wrap(binary).order(ByteOrder.LITTLE_ENDIAN));
        try {
            result.readCommands(cpu);
        } catch (IndexOutOfBoundsException | ArithmeticException failure) {
            throw new IOException("Invalid Mach-O layout", failure);
        }
        return result;
    }

    private void readCommands(int cpu) throws IOException {
        requireRange(0, HEADER_BYTES);
        if (image.getInt(0) != 0xfeedfacf || image.getInt(4) != cpu || image.getInt(12) != 6)
            throw new IOException("Expected a matching 64-bit Mach-O dylib");
        long commands = u32(16);
        long commandBytes = u32(20);
        requireRange(HEADER_BYTES, commandBytes);
        if (commands == 0 || commands > MAX_LOAD_COMMANDS || commands > commandBytes / 8)
            throw new IOException("Invalid Mach-O load command count");
        int end = Math.toIntExact(HEADER_BYTES + commandBytes);
        int entry = HEADER_BYTES;
        var segmentNames = new HashSet<String>();
        for (long i = 0; i < commands; i++) {
            if (entry > end - 8) throw new IOException("Truncated Mach-O load command");
            int kind = image.getInt(entry);
            long length = u32(entry + 4);
            if (length < 8 || length > end - entry || length % 8 != 0)
                throw new IOException("Invalid Mach-O load command size");
            if (kind == LC_SEGMENT_64) {
                readSegment(entry, length, end, segmentNames);
            } else if ((kind & 0x7fffffff) == LC_DYLD_INFO) {
                if (length != 48) throw new IOException("Invalid Mach-O dyld info command");
                readExportTrie(u32(entry + 40), u32(entry + 44));
            } else if (kind == LC_DYLD_EXPORTS_TRIE) {
                if (length != 16) throw new IOException("Invalid Mach-O export trie command");
                readExportTrie(u32(entry + 8), u32(entry + 12));
            }
            entry += (int) length;
        }
        if (entry != end || segments.isEmpty()) throw new IOException("Invalid Mach-O load command table");
        requireDisjointSegments(segments.stream().filter(segment -> segment.size() > 0)
            .sorted(Comparator.comparingLong(Segment::address)).toList(), true);
        requireDisjointSegments(segments.stream().filter(segment -> segment.fileSize() > 0)
            .sorted(Comparator.comparingLong(Segment::offset)).toList(), false);
    }

    private void readSegment(int entry, long length, int commandEnd, Set<String> segmentNames)
            throws IOException {
        if (length < 72) throw new IOException("Truncated Mach-O segment command");
        long count = u32(entry + 64);
        if (count > MAX_SECTIONS - sections.size() || length != 72 + count * 80)
            throw new IOException("Invalid Mach-O segment section table");
        String name = name(entry + 8);
        if (name.isEmpty() || !segmentNames.add(name)) throw new IOException("Invalid Mach-O segment name");
        var segment = new Segment(name, image.getLong(entry + 24), image.getLong(entry + 32),
            image.getLong(entry + 40), image.getLong(entry + 48), image.getInt(entry + 56),
            image.getInt(entry + 60));
        requireRange(segment.offset(), segment.fileSize());
        if (segment.address() < 0 || segment.size() < segment.fileSize()
            || segment.size() > Long.MAX_VALUE - segment.address()
            || (image.getInt(entry + 68) & 0x0b) != 0) // SG_HIGHVM, SG_FVMLIB, SG_PROTECTED_VERSION_1
            throw new IOException("Invalid Mach-O segment mapping");
        segments.add(segment);
        var sectionNames = new HashSet<String>();
        var mappedSections = new ArrayList<Section>();
        for (int index = 0, row = entry + 72; index < count; index++, row += 80) {
            String sectionName = name(row);
            if (sectionName.isEmpty() || !sectionNames.add(sectionName) || !name(row + 16).equals(name))
                throw new IOException("Invalid Mach-O section name or segment");
            int flags = image.getInt(row + 64);
            long address = image.getLong(row + 32);
            long size = image.getLong(row + 40);
            long offset = u32(row + 48);
            long relative = address - segment.address();
            if (address < segment.address() || relative > segment.size() || size < 0 || size > segment.size() - relative)
                throw new IOException("Invalid Mach-O section virtual range");
            boolean zeroFill = switch (flags & 0xff) {
                case 1, 0x0c, 0x12 -> true;
                default -> false;
            };
            if (!zeroFill && size > 0) {
                if (offset < commandEnd || offset - segment.offset() != relative || size > segment.fileSize() - relative)
                    throw new IOException("Invalid Mach-O section file mapping");
                requireRange(offset, size);
            }
            var section = new Section(sectionName, segment, address, size, offset, flags,
                (flags & S_ATTR_RELOCATIONS) != 0 || image.getInt(row + 56) != 0 || image.getInt(row + 60) != 0);
            if (zeroFill && section.instructions()) throw new IOException("Mach-O code section is zero-filled");
            sections.add(section);
            if (size > 0) mappedSections.add(section);
        }
        mappedSections.sort(Comparator.comparingLong(Section::address));
        long end = segment.address();
        for (Section section : mappedSections) {
            if (section.address() < end) throw new IOException("Overlapping Mach-O sections");
            end = section.address() + section.size();
        }
    }

    private static void requireDisjointSegments(List<Segment> sorted, boolean virtual) throws IOException {
        long end = 0;
        for (Segment segment : sorted) {
            long start = virtual ? segment.address() : segment.offset();
            if (start < end) throw new IOException("Overlapping Mach-O segments");
            end = start + (virtual ? segment.size() : segment.fileSize());
        }
    }

    private void readExportTrie(long offset, long size) throws IOException {
        if (size == 0) return;
        if (size > MAX_EXPORT_TRIE_BYTES) throw new IOException("Mach-O export trie exceeds the size limit");
        requireRange(offset, size);
        var candidate = new ExportTrie(offset, size);
        if (exports != null && !exports.equals(candidate))
            throw new IOException("Conflicting Mach-O export tries");
        exports = candidate;
    }

    long executableBytes(MessageDigest digest) throws IOException {
        long bytes = 0;
        for (Section section : sections) {
            if (!section.instructions() || section.size() == 0) continue;
            if (!section.segment().executable()) throw new IOException("Mach-O instructions lack executable mapping");
            bytes = Math.addExact(bytes, section.size());
            NativeImage.digestSection(image, digest, section.offset(), section.size());
        }
        return bytes;
    }

    long requireReadOnlySection(String name, byte[] expected) throws IOException {
        Section section = findSection(name);
        if (section == null) throw new IOException("Missing Mach-O section " + name);
        if (!section.regular() || section.instructions() || section.relocated()
            || !section.segment().readOnlyData() || section.size() != expected.length)
            throw new IOException("Mach-O section has unexpected type, permissions, or size");
        for (int i = 0; i < expected.length; i++)
            if (image.get((int) section.offset() + i) != expected[i])
                throw new IOException("Native analysis binding does not match manifest");
        return section.size();
    }

    CodeSection findCodeSection(String name) throws IOException {
        Section section = findSection(name);
        if (section == null) return null;
        if (!section.regular() || !section.instructions() || section.relocated()
            || !section.segment().name().equals("__TEXT") || !section.segment().executable() || section.size() == 0)
            throw new IOException("Mach-O code section has unexpected type, permissions, or size");
        return new CodeSection(section.address(), section.size());
    }

    private Section findSection(String name) throws IOException {
        Section match = null;
        for (Section section : sections) {
            if (!section.name().equals(name)) continue;
            if (match != null) throw new IOException("Duplicate Mach-O section " + name);
            match = section;
        }
        return match;
    }

    void requireExport(String name) throws IOException {
        if (exports == null) throw new IOException("Missing Mach-O export trie");
        Segment text = segments.stream().filter(segment -> segment.name().equals("__TEXT")).findFirst()
            .orElseThrow(() -> new IOException("Missing Mach-O text segment"));
        Segment linkedit = segments.stream().filter(segment -> segment.name().equals("__LINKEDIT")).findFirst()
            .orElseThrow(() -> new IOException("Missing Mach-O linkedit segment"));
        long relative = exports.offset() - linkedit.offset();
        if (text.offset() != 0 || !text.executable() || relative < 0 || exports.size() > linkedit.fileSize() - relative
            || linkedit.permissions() != 1 || linkedit.maxPermissions() != 1)
            throw new IOException("Invalid Mach-O text or export trie mapping");
        long address = exportAddress("_" + name);
        if (address > Long.MAX_VALUE - text.address()) throw new IOException("Invalid Mach-O export address");
        address += text.address();
        for (Section section : sections) {
            if (section.segment() == text && section.regular() && section.instructions()
                && address >= section.address() && address - section.address() < section.size()) return;
        }
        throw new IOException("Mach-O registration export is outside executable code");
    }

    private long exportAddress(String expected) throws IOException {
        int start = (int) exports.offset();
        int end = Math.toIntExact(exports.offset() + exports.size());
        int node = start;
        int matched = 0;
        while (true) {
            var cursor = new TrieCursor(node, end);
            long terminal = cursor.uleb();
            if (terminal >= end - cursor.position)
                throw new IOException("Invalid Mach-O export terminal size");
            int terminalEnd = cursor.position + (int) terminal;
            if (matched == expected.length() && terminal != 0) {
                var value = new TrieCursor(cursor.position, terminalEnd);
                // Accept regular defined exports and weak definitions, excluding re-exports and resolvers.
                if ((value.uleb() & ~4L) != 0)
                    throw new IOException("Mach-O registration export is not a defined function");
                long address = value.uleb();
                if (value.position != terminalEnd) throw new IOException("Invalid Mach-O export terminal");
                return address;
            }
            cursor.position = terminalEnd;
            int children = cursor.read();
            int nextNode = -1;
            int nextMatched = matched;
            for (int i = 0; i < children; i++) {
                int edgeLength = 0;
                boolean match = true;
                for (int character; (character = cursor.read()) != 0; edgeLength++) {
                    if (edgeLength == MAX_EXPORT_EDGE_BYTES)
                        throw new IOException("Mach-O export trie edge exceeds the size limit");
                    int index = matched + edgeLength;
                    if (index >= expected.length() || character != expected.charAt(index)) match = false;
                }
                long offset = cursor.uleb();
                if (edgeLength == 0 || offset == 0 || offset >= exports.size())
                    throw new IOException("Invalid Mach-O export trie edge");
                if (!match) continue;
                if (nextNode != -1) throw new IOException("Ambiguous Mach-O export trie edge");
                nextNode = start + (int) offset;
                nextMatched = matched + edgeLength;
            }
            if (nextNode == -1) throw new IOException("Missing Mach-O export " + expected);
            node = nextNode;
            matched = nextMatched;
        }
    }

    private final class TrieCursor {
        private int position;
        private final int end;

        TrieCursor(int position, int end) {
            this.position = position;
            this.end = end;
        }

        int read() throws IOException {
            if (position >= end) throw new IOException("Truncated Mach-O export trie");
            return Byte.toUnsignedInt(image.get(position++));
        }

        long uleb() throws IOException {
            long result = 0;
            for (int shift = 0; shift < Long.SIZE - 1; shift += 7) {
                int b = read();
                result |= (long) (b & 0x7f) << shift;
                if (b < 128) return result;
            }
            throw new IOException("Invalid Mach-O export integer");
        }
    }

    private String name(int offset) {
        int length = 0;
        while (length < 16 && image.get(offset + length) != 0) length++;
        return new String(image.array(), offset, length, StandardCharsets.US_ASCII);
    }

    private long u32(int offset) {
        return Integer.toUnsignedLong(image.getInt(offset));
    }

    private void requireRange(long offset, long size) throws IOException {
        if (offset < 0 || size < 0 || offset > image.capacity() || size > image.capacity() - offset)
            throw new IOException("Mach-O range exceeds the library size");
    }
}
