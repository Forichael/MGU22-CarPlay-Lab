// Export selected protocol functions and their evidence from a headless ELF analysis.
// @category MGU22

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.util.DefinedDataIterator;

public class ExportProtocolDecomp extends HeadlessScript {
    private static final int DECOMPILE_SECONDS = 30;
    private static final String TIMEOUT_OPTION = "MGU22 Initial Analysis Timed Out";

    private long loadBias;
    private AddressSpace imageSpace;
    private FunctionManager functions;
    private Listing listing;
    private Memory memory;
    private ReferenceManager references;
    private SymbolTable symbols;
    private final NavigableMap<Address, Literal> literals = new TreeMap<>();

    private record Literal(Address start, Address end, String value, String source) {}
    private record Xref(String from_va, String to_va, String type, String function_entry_va) {}
    private record LiteralHit(String va, String value, String source, Collection<Xref> references) {}
    private record AnchorHit(String va, String expected_entry_va, String entry_va, String instruction) {}
    private record SymbolHit(String entry_va, Set<String> matched_names) {}
    private record Call(String entry_va, String name, List<String> call_sites) {}
    private record ExportedFunction(String name, String entry_va, long size, String body_sha256,
            List<Call> callers, List<Call> callees, List<LiteralHit> strings, String decompile_status,
            String decompile_message, String decompiled_c) {}

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 1 && args[0].equals("configure")) {
            configureAnalysis();
            return;
        }
        if (args.length != 6 || !args[0].equals("export") ||
                !Set.of("import", "process").contains(args[5])) {
            throw new IllegalArgumentException(
                "Use: export <output.json> <targets.json> <version> <elf> <import|process>");
        }
        Path output = Path.of(args[1]);
        String version = args[3];
        String elf = args[4];
        JsonObject profile;
        try (Reader reader = Files.newBufferedReader(Path.of(args[2]), StandardCharsets.UTF_8)) {
            profile = JsonParser.parseReader(reader).getAsJsonObject();
        }
        JsonObject specification = profile.getAsJsonObject("elfs").getAsJsonObject(elf);
        String sha256 = currentProgram.getExecutableSHA256();
        if (!specification.getAsJsonObject("sha256").get(version).getAsString().equalsIgnoreCase(sha256)) {
            throw new IllegalStateException("Project program SHA-256 differs from targets.json: " + sha256);
        }
        Long elfBase = ElfLoader.getElfOriginalImageBase(currentProgram);
        if (elfBase == null) {
            throw new IllegalStateException("Program has no ELF original image base");
        }
        Address imageBase = currentProgram.getImageBase();
        loadBias = imageBase.getOffset() - elfBase;
        imageSpace = imageBase.getAddressSpace();
        functions = currentProgram.getFunctionManager();
        listing = currentProgram.getListing();
        memory = currentProgram.getMemory();
        references = currentProgram.getReferenceManager();
        symbols = currentProgram.getSymbolTable();

        JsonArray targets = specification.getAsJsonArray("targets");
        Options info = currentProgram.getOptions(Program.PROGRAM_INFO);
        if (args[5].equals("import")) {
            info.setBoolean(TIMEOUT_OPTION, analysisTimeoutOccurred());
            recoverUnanalyzedEntries(targets, version);
        }
        indexStrings();
        Set<Address> selected = new TreeSet<>();
        List<Map<String, Object>> matches = new ArrayList<>();
        for (JsonElement target : targets) {
            monitor.checkCancelled();
            matches.add(resolveTarget(target.getAsJsonObject(), version, selected));
        }
        List<ExportedFunction> exports = decompile(selected);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("schema_version", 1);
        result.put("version", version);
        result.put("elf", elf);
        result.put("sha256", sha256.toLowerCase(Locale.ROOT));
        result.put("ghidra_version", getGhidraVersion());
        result.put("ghidra_image_base", hex(imageBase.getOffset()));
        result.put("elf_image_base", hex(elfBase));
        result.put("analysis_timed_out", info.getOptionNames().contains(TIMEOUT_OPTION)
            ? info.getBoolean(TIMEOUT_OPTION, false) : null);
        // getFunctionCount also includes external functions. Count entries in the image.
        int functionCount = 0;
        for (Function ignored : functions.getFunctions(true)) {
            functionCount++;
        }
        result.put("function_count", functionCount);
        result.put("targets", matches);
        result.put("functions", exports);
        try (Writer writer = Files.newBufferedWriter(output, StandardCharsets.UTF_8)) {
            new GsonBuilder().serializeNulls().disableHtmlEscaping().setPrettyPrinting().create()
                .toJson(result, writer);
            writer.write('\n');
        }
        long completed = exports.stream().filter(f -> f.decompile_status().equals("ok")).count();
        println("EXPORT_PROTOCOL_DECOMP_OK " + elf + " " + version + " " + completed + "/" + exports.size());
    }

    private void configureAnalysis() {
        Map<String, String> options = getCurrentAnalysisOptionsAndValues(currentProgram);
        // GeniviBTService has full DWARF. ELF symbols and unwind information suffice here.
        for (String name : List.of("Decompiler Parameter ID", "DWARF")) {
            if (options.containsKey(name)) {
                setAnalysisOption(currentProgram, name, "false");
            }
        }
    }

    private void recoverUnanalyzedEntries(JsonArray targets, String version) throws Exception {
        // Only use ranges pinned in the verified ELF's .eh_frame. Preserve existing function bodies.
        for (JsonElement target : targets) {
            for (var item : object(target.getAsJsonObject(), "anchors").entrySet()) {
                monitor.checkCancelled();
                JsonElement siteSpec = item.getValue().getAsJsonObject().get(version);
                if (!siteSpec.isJsonObject()) {
                    continue;
                }
                JsonObject anchor = siteSpec.getAsJsonObject();
                Address site = fromVa(anchor.get("va").getAsString());
                Address entry = fromVa(anchor.get("entry_va").getAsString());
                Address last = fromVa(anchor.get("end_va").getAsString()).subtract(1);
                AddressSet body = new AddressSet(entry, last);
                MemoryBlock block = memory.getBlock(entry);
                if (functions.getFunctionContaining(site) != null ||
                        functions.getFunctionsOverlapping(body).hasNext() || block == null ||
                        !block.isExecute() || !block.contains(last)) {
                    continue;
                }
                new DisassembleCommand(entry, body, true).applyTo(currentProgram, monitor);
                if (listing.getInstructionAt(entry) != null && listing.getInstructionAt(site) != null &&
                        !functions.getFunctionsOverlapping(body).hasNext()) {
                    Function recovered = functions.createFunction(null, entry, body, SourceType.ANALYSIS);
                    if (recovered != null) {
                        println("ELF_UNWIND_SEEDED " + va(entry) + ".." + va(last));
                    }
                }
            }
        }
    }

    private void indexStrings() throws Exception {
        for (Data data : DefinedDataIterator.byDataInstance(currentProgram, Data::hasStringValue)) {
            monitor.checkCancelled();
            if (va(data.getMinAddress()) != null && data.getValue() instanceof String value) {
                literals.put(data.getMinAddress(), new Literal(data.getMinAddress(),
                    data.getMaxAddress(), value, "defined"));
            }
        }
        // Stripped files can leave referenced C strings untyped, especially after an analysis timeout.
        for (MemoryBlock block : memory.getBlocks()) {
            String name = block.getName();
            if (!block.isInitialized() || !(name.equals(".rodata") || name.startsWith(".rodata."))) {
                continue;
            }
            byte[] bytes = new byte[Math.toIntExact(block.getSize())];
            if (memory.getBytes(block.getStart(), bytes) != bytes.length) {
                throw new IOException("Incomplete read of " + name);
            }
            for (int end = 0, start = 0; end < bytes.length; end++) {
                int b = Byte.toUnsignedInt(bytes[end]);
                if (b >= 32 && b <= 126) {
                    continue;
                }
                if (b == 0 && end - start >= 4) {
                    Address address = block.getStart().add(start);
                    if (literalAt(address) == null) {
                        String value = new String(bytes, start, end - start, StandardCharsets.US_ASCII);
                        literals.put(address, new Literal(address, block.getStart().add(end), value,
                            "ascii_rodata"));
                    }
                }
                start = end + 1;
            }
        }
    }

    private Map<String, Object> resolveTarget(JsonObject target, String version, Set<Address> selected)
            throws Exception {
        Set<Address> entries = new TreeSet<>();
        Map<String, AnchorHit> anchorHits = new LinkedHashMap<>();
        for (var item : object(target, "anchors").entrySet()) {
            JsonElement anchor = item.getValue().getAsJsonObject().get(version);
            String requested = anchor.isJsonObject() ? anchor.getAsJsonObject().get("va").getAsString() :
                anchor.getAsString();
            String expected = anchor.isJsonObject() ? anchor.getAsJsonObject().get("entry_va").getAsString() : null;
            Address site = fromVa(requested);
            Function function = functions.getFunctionContaining(site);
            Instruction instruction = listing.getInstructionAt(site);
            if (function != null) {
                entries.add(function.getEntryPoint());
            }
            anchorHits.put(item.getKey(), new AnchorHit(requested, expected,
                function == null ? null : va(function.getEntryPoint()),
                instruction == null ? null : instruction.toString()));
        }

        Map<String, List<SymbolHit>> symbolHits = new LinkedHashMap<>();
        for (String query : queries(target, "symbols")) {
            symbolHits.put(query, new ArrayList<>());
        }
        if (!symbolHits.isEmpty()) {
            resolveSymbols(symbolHits, entries);
        }

        Map<String, List<LiteralHit>> stringHits = new LinkedHashMap<>();
        for (String query : queries(target, "strings")) {
            List<LiteralHit> hits = new ArrayList<>();
            for (Literal literal : literals.values()) {
                if (contains(literal.value(), query)) {
                    hits.add(literalHit(literal, stringReferences(literal, entries)));
                }
            }
            stringHits.put(query, hits);
        }

        selected.addAll(entries);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("id", target.get("id").getAsString());
        result.put("stack", target.get("stack").getAsString());
        result.put("anchors", anchorHits);
        result.put("symbols", symbolHits);
        result.put("strings", stringHits);
        result.put("function_entries", entries.stream().map(this::va).toList());
        return result;
    }

    private void resolveSymbols(Map<String, List<SymbolHit>> symbolHits, Set<Address> entries)
            throws Exception {
        Map<String, Map<Address, Set<String>>> matches = new LinkedHashMap<>();
        for (String query : symbolHits.keySet()) {
            matches.put(query, new TreeMap<>());
        }
        SymbolIterator iterator = symbols.getAllSymbols(false);
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            Symbol symbol = iterator.next();
            Address address = symbol.getAddress();
            if (va(address) == null) {
                continue;
            }
            String name = symbol.getName(true);
            for (var query : matches.entrySet()) {
                if (contains(name, query.getKey()) && functions.getFunctionAt(address) != null) {
                    query.getValue().computeIfAbsent(address, unused -> new TreeSet<>()).add(name);
                }
            }
        }
        matches.forEach((query, hits) -> hits.forEach((entry, names) -> {
            entries.add(entry);
            symbolHits.get(query).add(new SymbolHit(va(entry), names));
        }));
    }

    private Set<Xref> stringReferences(Literal literal, Set<Address> entries) throws Exception {
        Set<Xref> hits = new LinkedHashSet<>();
        Set<Address> pointers = new HashSet<>();
        Deque<AddressSet> pending = new ArrayDeque<>();
        pending.add(new AddressSet(literal.start(), literal.end()));
        while (!pending.isEmpty()) {
            AddressIterator destinations = references.getReferenceDestinationIterator(pending.remove(), true);
            while (destinations.hasNext()) {
                monitor.checkCancelled();
                ReferenceIterator incoming = references.getReferencesTo(destinations.next());
                while (incoming.hasNext()) {
                    Reference ref = incoming.next();
                    Address from = ref.getFromAddress();
                    if (va(from) == null) {
                        continue;
                    }
                    Function function = functions.getFunctionContaining(from);
                    hits.add(xref(ref, function));
                    if (function != null) {
                        entries.add(function.getEntryPoint());
                    } else {
                        Data data = listing.getDefinedDataAt(from);
                        if (data != null && data.isPointer() && pointers.add(from)) {
                            pending.add(new AddressSet(from, from));
                        }
                    }
                }
            }
        }
        return hits;
    }

    private List<ExportedFunction> decompile(Set<Address> entries) throws Exception {
        List<ExportedFunction> exported = new ArrayList<>();
        if (entries.isEmpty()) {
            return exported;
        }
        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.toggleCCode(true);
            decompiler.toggleSyntaxTree(false);
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Decompiler initialization failed: " + decompiler.getLastMessage());
            }
            for (Address entry : entries) {
                monitor.checkCancelled();
                Function function = functions.getFunctionAt(entry);
                DecompileResults result = decompiler.decompileFunction(function, DECOMPILE_SECONDS, monitor);
                DecompiledFunction decompiled = result.decompileCompleted() ? result.getDecompiledFunction() : null;
                String code = decompiled == null ? null : decompiled.getC();
                String status = result.isTimedOut() ? "timeout" : code != null && !code.isBlank() ? "ok" : "error";
                if (!status.equals("ok")) {
                    println("DECOMPILE_" + status.toUpperCase(Locale.ROOT) + " " + va(entry) + " " +
                        result.getErrorMessage());
                }
                exported.add(describe(function, status, result.getErrorMessage(), status.equals("ok") ? code : null));
            }
        } finally {
            decompiler.dispose();
        }
        return exported;
    }

    private ExportedFunction describe(Function function, String status, String message, String code)
            throws Exception {
        Map<Address, Set<Address>> callers = new TreeMap<>();
        ReferenceIterator incoming = references.getReferencesTo(function.getEntryPoint());
        while (incoming.hasNext()) {
            Reference ref = incoming.next();
            Address from = ref.getFromAddress();
            Function caller = functions.getFunctionContaining(from);
            if (caller != null && isDirectCall(listing.getInstructionAt(from), ref)) {
                callers.computeIfAbsent(caller.getEntryPoint(), unused -> new TreeSet<>()).add(from);
            }
        }
        Map<Address, Set<Address>> callees = new TreeMap<>();
        Map<Address, Set<Xref>> stringRefs = new TreeMap<>();
        for (Instruction instruction : listing.getInstructions(function.getBody(), true)) {
            monitor.checkCancelled();
            for (Reference ref : instruction.getReferencesFrom()) {
                Address destination = ref.getToAddress();
                if (isDirectCall(instruction, ref)) {
                    callees.computeIfAbsent(destination, unused -> new TreeSet<>()).add(ref.getFromAddress());
                } else if (ref.getReferenceType().isData()) {
                    Literal literal = referencedLiteral(destination);
                    if (literal != null) {
                        stringRefs.computeIfAbsent(literal.start(), unused -> new LinkedHashSet<>())
                            .add(xref(ref, function));
                    }
                }
            }
        }
        List<LiteralHit> strings = stringRefs.entrySet().stream()
            .map(e -> literalHit(literals.get(e.getKey()), e.getValue())).toList();
        return new ExportedFunction(function.getName(true), va(function.getEntryPoint()),
            function.getBody().getNumAddresses(), bodyDigest(function), callList(callers), callList(callees),
            strings, status, message, code);
    }

    private Literal referencedLiteral(Address address) {
        Set<Address> seen = new HashSet<>();
        while (va(address) != null && seen.add(address)) {
            Literal literal = literalAt(address);
            if (literal != null) {
                return literal;
            }
            Data pointer = listing.getDefinedDataAt(address);
            if (pointer == null || !pointer.isPointer() || !(pointer.getValue() instanceof Address next)) {
                break;
            }
            address = next;
        }
        return null;
    }

    private Literal literalAt(Address address) {
        var previous = literals.floorEntry(address);
        if (previous == null || !previous.getKey().getAddressSpace().equals(address.getAddressSpace()) ||
                address.compareTo(previous.getValue().end()) > 0) {
            return null;
        }
        return previous.getValue();
    }

    private List<Call> callList(Map<Address, Set<Address>> edges) {
        List<Call> calls = new ArrayList<>();
        for (var edge : edges.entrySet()) {
            Address address = edge.getKey();
            Symbol symbol = symbols.getPrimarySymbol(address);
            Function function = functions.getFunctionAt(address);
            String name = function != null ? function.getName(true) : symbol != null ? symbol.getName(true) : null;
            calls.add(new Call(va(address), name, edge.getValue().stream().map(this::va).toList()));
        }
        return calls;
    }

    private String bodyDigest(Function function) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[8192];
        AddressRangeIterator ranges = function.getBody().getAddressRanges();
        while (ranges.hasNext()) {
            AddressRange range = ranges.next();
            for (long offset = 0; offset < range.getLength();) {
                int length = (int) Math.min(buffer.length, range.getLength() - offset);
                if (memory.getBytes(range.getMinAddress().add(offset), buffer, 0, length) != length) {
                    throw new IOException("Cannot hash function body at " + va(function.getEntryPoint()));
                }
                digest.update(buffer, 0, length);
                offset += length;
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private Xref xref(Reference ref, Function owner) {
        return new Xref(va(ref.getFromAddress()), va(ref.getToAddress()), ref.getReferenceType().toString(),
            owner == null ? null : va(owner.getEntryPoint()));
    }

    private LiteralHit literalHit(Literal literal, Collection<Xref> refs) {
        return new LiteralHit(va(literal.start()), literal.value(), literal.source(), refs);
    }

    private static boolean isDirectCall(Instruction instruction, Reference ref) {
        return instruction != null && instruction.getFlowType().isCall() &&
            !instruction.getFlowType().isComputed() && ref.getReferenceType().isCall() &&
            !ref.getReferenceType().isComputed();
    }

    private static boolean contains(String value, String query) {
        return value.toLowerCase(Locale.ROOT).contains(query.toLowerCase(Locale.ROOT));
    }

    private static List<String> queries(JsonObject target, String key) {
        List<String> result = new ArrayList<>();
        if (target.has(key)) {
            for (JsonElement query : target.getAsJsonArray(key)) {
                result.add(query.getAsString());
            }
        }
        return result;
    }

    private static JsonObject object(JsonObject target, String key) {
        return target.has(key) ? target.getAsJsonObject(key) : new JsonObject();
    }

    private Address fromVa(String value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
            .getAddress(Long.parseUnsignedLong(value.substring(2), 16) + loadBias);
    }

    private String va(Address address) {
        if (!address.getAddressSpace().equals(imageSpace)) {
            return null;
        }
        return hex(address.getOffset() - loadBias);
    }

    private static String hex(long value) {
        return "0x" + Long.toUnsignedString(value, 16);
    }
}
