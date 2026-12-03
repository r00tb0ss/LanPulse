// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The LanPulse authors
//
// LanPulse deep-analysis report. Run by analyzeHeadless as a post-script after Ghidra's auto-analysis:
//   analyzeHeadless <proj> <name> -import <sample> -postScript LanPulseReport.java <out.json>
//
// Static only: reads the program Ghidra built from the file's bytes. Nothing is executed or emulated.
// Every list is capped, because the input was written by an attacker.
//
//@author LanPulse
//@category LanPulse

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class LanPulseReport extends GhidraScript {

    static final int MAX_FUNCTIONS = 400;      // functions listed in the report
    static final int MAX_STRINGS = 600;        // strings listed
    static final int MAX_STRING_LEN = 300;
    static final int MAX_DECOMPILED = 8;       // suspicious functions decompiled to C
    static final int MAX_C_CHARS = 8000;       // per decompiled function
    static final int DECOMPILE_SECONDS = 30;

    // Library calls that matter for bots and droppers. A hint, not proof of use.
    static final Map<String, String> SUSPICIOUS = new LinkedHashMap<>();
    static {
        for (String s : new String[]{"socket", "connect", "bind", "listen", "accept", "send", "sendto", "recv", "recvfrom",
                "inet_addr", "inet_aton", "gethostbyname", "getaddrinfo", "setsockopt"})
            SUSPICIOUS.put(s, "network");
        for (String s : new String[]{"fork", "execve", "execl", "execvp", "system", "popen", "setsid", "daemon", "prctl"})
            SUSPICIOUS.put(s, "process");
        for (String s : new String[]{"kill", "ptrace", "unlink", "remove", "chmod", "chdir", "ioctl", "readlink", "opendir"})
            SUSPICIOUS.put(s, "system");
    }

    static final String[] TELL_TALE = {"/bin/", "/proc/", "/dev/watchdog", "/dev/misc/watchdog", "/tmp/", "/var/",
            "wget", "curl", "tftp", "busybox", "chmod", "http://", "https://", "user-agent", "/etc/", "iptables"};

    static class Fn {
        Function f;
        int score, syscalls, xors;
        List<String> calls = new ArrayList<>();
        List<String> strings = new ArrayList<>();
        List<String> why = new ArrayList<>();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String out = args.length > 0 ? args[0] : "lanpulse-report.json";
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        Map<Function, Fn> info = new HashMap<>();

        // ---- imports (dynamic binaries) and thunks that lead to them
        List<String> imports = new ArrayList<>();
        for (Function ext : fm.getExternalFunctions()) {
            if (imports.size() >= 500) break;
            imports.add(ext.getName());
        }

        // ---- per-function facts: calls, kernel calls, xor instructions
        int total = 0;
        for (Function f : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;
            total++;
            Fn x = new Fn();
            x.f = f;
            info.put(f, x);
            if (f.isThunk()) continue;
            for (Function callee : f.getCalledFunctions(monitor)) {
                Function real = callee.isThunk() ? callee.getThunkedFunction(true) : callee;
                String name = real == null ? callee.getName() : real.getName();
                if (SUSPICIOUS.containsKey(name) && !x.calls.contains(name) && x.calls.size() < 20)
                    x.calls.add(name);
            }
            InstructionIterator it = listing.getInstructions(f.getBody(), true);
            int seen = 0;
            while (it.hasNext() && seen++ < 20000) {
                Instruction ins = it.next();
                String m = ins.getMnemonicString().toLowerCase(Locale.ROOT);
                if (m.equals("svc") || m.equals("swi") || m.equals("syscall") || m.equals("sc") || m.equals("trapa")
                        || (m.equals("int") && ins.toString().toLowerCase(Locale.ROOT).contains("0x80")))
                    x.syscalls++;
                if (m.startsWith("eor") || m.startsWith("xor")) {
                    // "xor eax,eax" style zeroing is not interesting; count xors of two different things
                    if (ins.getNumOperands() < 2 || !ins.getDefaultOperandRepresentation(0)
                            .equals(ins.getDefaultOperandRepresentation(ins.getNumOperands() - 1)))
                        x.xors++;
                }
            }
        }

        // ---- strings and which functions use them
        List<Map<String, Object>> strings = new ArrayList<>();
        DataIterator di = listing.getDefinedData(true);
        int scanned = 0;
        while (di.hasNext() && scanned++ < 50000 && !monitor.isCancelled()) {
            Data d = di.next();
            if (!d.hasStringValue()) continue;
            Object v = d.getValue();
            if (!(v instanceof String)) continue;
            String s = (String) v;
            if (s.trim().length() < 4) continue;
            if (s.length() > MAX_STRING_LEN) s = s.substring(0, MAX_STRING_LEN);
            List<String> users = new ArrayList<>();
            for (Reference r : getReferencesTo(d.getAddress())) {
                Function f = getFunctionContaining(r.getFromAddress());
                if (f == null) continue;
                if (!users.contains(f.getName()) && users.size() < 8) users.add(f.getName());
                Fn x = info.get(f);
                if (x != null && x.strings.size() < 30 && !x.strings.contains(s)) x.strings.add(s);
            }
            if (strings.size() < MAX_STRINGS && (!users.isEmpty() || strings.size() < MAX_STRINGS / 2)) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("address", d.getAddress().toString());
                m.put("value", s);
                m.put("used_by", users);
                strings.add(m);
            }
        }

        // ---- score each function: the reasons are listed so the owner can check them
        for (Fn x : info.values()) {
            if (!x.calls.isEmpty()) {
                x.score += 3 * x.calls.size();
                x.why.add("calls " + String.join(", ", x.calls));
            }
            if (x.syscalls > 0) {
                x.score += 2 * Math.min(x.syscalls, 10);
                x.why.add(x.syscalls + " direct kernel call(s)");
            }
            int tell = 0;
            for (String s : x.strings) {
                String low = s.toLowerCase(Locale.ROOT);
                for (String t : TELL_TALE) if (low.contains(t)) { tell++; break; }
                if (low.matches(".*\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b.*")) tell++;
            }
            if (tell > 0) {
                x.score += 2 * Math.min(tell, 10);
                x.why.add(tell + " telling string(s)");
            }
            if (x.xors >= 4) {
                x.score += Math.min(x.xors, 10);
                x.why.add(x.xors + " XOR instructions (possible decoding)");
            }
        }
        List<Fn> ranked = new ArrayList<>(info.values());
        ranked.sort((a, b) -> b.score != a.score ? Integer.compare(b.score, a.score)
                : Long.compare(b.f.getBody().getNumAddresses(), a.f.getBody().getNumAddresses()));

        List<Map<String, Object>> functions = new ArrayList<>();
        for (Fn x : ranked) {
            if (functions.size() >= MAX_FUNCTIONS) break;
            if (x.f.isThunk() || x.f.isExternal()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", x.f.getName());
            m.put("address", x.f.getEntryPoint().toString());
            m.put("size", x.f.getBody().getNumAddresses());
            m.put("score", x.score);
            m.put("why", x.why);
            m.put("callers", x.f.getCallingFunctions(monitor).size());
            m.put("syscalls", x.syscalls);
            functions.add(m);
        }

        // ---- decompile the most suspicious functions
        List<Map<String, Object>> decompiled = new ArrayList<>();
        DecompInterface ifc = new DecompInterface();
        try {
            if (ifc.openProgram(currentProgram)) {
                for (Fn x : ranked) {
                    if (decompiled.size() >= MAX_DECOMPILED || monitor.isCancelled()) break;
                    if (x.score <= 0 || x.f.isThunk() || x.f.isExternal()) continue;
                    DecompileResults r = ifc.decompileFunction(x.f, DECOMPILE_SECONDS, monitor);
                    if (r == null || !r.decompileCompleted() || r.getDecompiledFunction() == null) continue;
                    String c = r.getDecompiledFunction().getC();
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("name", x.f.getName());
                    m.put("address", x.f.getEntryPoint().toString());
                    m.put("score", x.score);
                    m.put("why", x.why);
                    m.put("truncated", c.length() > MAX_C_CHARS);
                    m.put("c", c.length() > MAX_C_CHARS ? c.substring(0, MAX_C_CHARS) : c);
                    decompiled.add(m);
                }
            }
        } finally {
            ifc.dispose();
        }

        // ---- program facts
        List<String> entries = new ArrayList<>();
        AddressIterator ai = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        while (ai.hasNext() && entries.size() < 20) entries.add(ai.next().toString());
        List<Map<String, Object>> blocks = new ArrayList<>();
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (blocks.size() >= 40) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", b.getName());
            m.put("start", b.getStart().toString());
            m.put("size", b.getSize());
            m.put("perm", (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-"));
            blocks.add(m);
        }
        Map<String, Object> program = new LinkedHashMap<>();
        program.put("format", currentProgram.getExecutableFormat());
        program.put("language", currentProgram.getLanguageID().getIdAsString());
        program.put("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());
        program.put("image_base", currentProgram.getImageBase().toString());
        program.put("entry_points", entries);
        program.put("blocks", blocks);

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("schema", 1);
        report.put("ghidra_version", getGhidraVersion());
        report.put("program", program);
        report.put("function_count", total);
        report.put("imports", imports);
        report.put("functions", functions);
        report.put("strings", strings);
        report.put("decompiled", decompiled);
        Files.write(Paths.get(out), json(report).getBytes(StandardCharsets.UTF_8));
        println("LanPulse report written: " + out);
    }

    // ---- a small JSON writer, so the script needs nothing beyond Ghidra itself
    static String json(Object o) {
        StringBuilder sb = new StringBuilder();
        write(sb, o);
        return sb.toString();
    }

    static void write(StringBuilder sb, Object o) {
        if (o == null) {
            sb.append("null");
        } else if (o instanceof String) {
            String s = (String) o;
            sb.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '"' || c == '\\') sb.append('\\').append(c);
                else if (c < 0x20 || c == 0x7f || (c >= 0xd800 && c <= 0xdfff)) sb.append(String.format("\\u%04x", (int) c));
                else sb.append(c);
            }
            sb.append('"');
        } else if (o instanceof Number || o instanceof Boolean) {
            sb.append(o.toString());
        } else if (o instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
                if (!first) sb.append(',');
                first = false;
                write(sb, String.valueOf(e.getKey()));
                sb.append(':');
                write(sb, e.getValue());
            }
            sb.append('}');
        } else if (o instanceof Collection) {
            sb.append('[');
            boolean first = true;
            for (Object x : (Collection<?>) o) {
                if (!first) sb.append(',');
                first = false;
                write(sb, x);
            }
            sb.append(']');
        } else {
            write(sb, o.toString());
        }
    }
}
