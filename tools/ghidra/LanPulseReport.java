// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The LanPulse authors
//
// LanPulse deep-analysis report. Run by analyzeHeadless as a post-script after Ghidra's auto-analysis:
//   analyzeHeadless <proj> <name> -import <sample> -postScript LanPulseReport.java <out.json>
//
// Static only: reads the program Ghidra built from the file's bytes. Nothing is executed or emulated; a few
// registers are followed through the p-code of single functions to learn constant arguments. Every list is
// capped, because the input was written by an attacker.
//
// Besides functions, strings and decompiled code it reports:
//  - kernel calls: the number in each direct system call (svc, syscall, int 0x80), named from syscalls.txt next to
//    this script. Small functions that only wrap one call are renamed (sys_connect...) so the decompiled code reads.
//  - a Mirai-style string table: a function that calls one helper many times with (id, buffer, length). The encrypted
//    buffers and candidate key material are exported; LanPulse tries the known decryption schemes on them.
//
//@author LanPulse
//@category LanPulse

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class LanPulseReport extends GhidraScript {

    static final int MAX_FUNCTIONS = 400;      // functions listed in the report
    static final int MAX_STRINGS = 600;        // strings listed
    static final int MAX_STRING_LEN = 300;
    static final int MAX_DECOMPILED = 8;       // suspicious functions decompiled to C
    static final int MAX_C_CHARS = 8000;       // per decompiled function
    static final int DECOMPILE_SECONDS = 30;
    static final int INDEX_FUNCTIONS = 5000;   // functions listed in the index the AI investigator browses
    static final int INDEX_DECOMPILED = 60;    // functions decompiled ahead of time for it
    static final long INDEX_DECOMPILE_MS = 240_000;
    static final int WRAPPER_BYTES = 96;       // a function this small with one kernel call is a libc wrapper
    static final int TABLE_MIN_CALLS = 6;      // calls of one helper that make a string table
    static final int MAX_TABLE_ENTRIES = 256;
    static final int MAX_ENTRY_LEN = 2048;
    static final int MAX_SEEDS = 64;

    // Library and kernel calls that matter for bots and droppers. A hint, not proof of use.
    static final Set<String> SUSPICIOUS = new LinkedHashSet<>(Arrays.asList(
            "socket", "connect", "bind", "listen", "accept", "accept4", "send", "sendto", "recv", "recvfrom",
            "setsockopt", "socketcall", "inet_addr", "inet_aton", "gethostbyname", "getaddrinfo",
            "fork", "vfork", "clone", "execve", "execl", "execvp", "system", "popen", "setsid", "daemon", "prctl",
            "kill", "ptrace", "unlink", "unlinkat", "remove", "rename", "chmod", "fchmod", "chdir", "chroot",
            "ioctl", "readlink", "readlinkat", "opendir", "getdents", "getdents64", "reboot",
            // Go standard library entry points a bot uses
            "net.Dial", "net.DialTimeout", "net.(*Dialer).Dial", "net.(*Dialer).DialContext", "net.Listen",
            "net.ListenPacket", "net.DialUDP", "net.DialTCP", "net/http.Get", "net/http.Post", "net/http.(*Client).Do",
            "os/exec.Command", "os/exec.(*Cmd).Run", "os/exec.(*Cmd).Start", "os/exec.(*Cmd).Output",
            "os/exec.(*Cmd).CombinedOutput", "os.StartProcess", "os.Remove", "os.RemoveAll", "os.Chmod",
            "os.WriteFile", "os.Executable", "syscall.Kill", "syscall.Exec", "syscall.ForkExec", "syscall.Socket",
            "syscall.Connect", "syscall.Setsid", "crypto/tls.Dial", "golang.org/x/crypto/ssh.Dial",
            // Windows API calls typical of droppers, injectors and RATs
            "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
            "OpenProcess", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "ResumeThread",
            "CreateProcessA", "CreateProcessW", "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW",
            "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenW", "InternetOpenUrlA",
            "InternetOpenUrlW", "HttpSendRequestA", "HttpSendRequestW", "WinHttpOpen", "WinHttpSendRequest",
            "WSAStartup", "gethostbyname", "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
            "CreateServiceA", "CreateServiceW", "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt",
            "LoadLibraryA", "LoadLibraryW", "GetProcAddress", "AdjustTokenPrivileges", "DeleteFileW",
            "MoveFileExW", "CreateToolhelp32Snapshot", "TerminateProcess"));

    // Library code: compiled-in runtime and standard packages. Scored zero so the program's own code stands out.
    static final Set<String> GO_STD = new HashSet<>(Arrays.asList(
            "archive", "bufio", "bytes", "cmp", "compress", "container", "context", "crypto", "database", "debug",
            "embed", "encoding", "errors", "expvar", "flag", "fmt", "go", "hash", "html", "image", "index", "internal",
            "io", "iter", "log", "maps", "math", "mime", "net", "os", "path", "plugin", "reflect", "regexp", "runtime",
            "slices", "sort", "strconv", "strings", "structs", "sync", "syscall", "testing", "text", "time", "unicode",
            "unique", "unsafe", "weak", "vendor", "type", "gogo", "aeshashbody", "memeqbody", "cmpbody",
            "indexbytebody", "countbody", "setg_gcc", "x_cgo_init"));
    static final String[] NATIVE_LIB = {"core::", "alloc::", "std::", "<core::", "<alloc::", "<std::", "<&", "tokio::",
            "hashbrown::", "__rust", "rust_", "__cxa_", "__gnu_cxx::", "std::__", "__libc_", "_IO_", "__GI_"};

    static final String[] TELL_TALE = {"/bin/", "/proc/", "/dev/watchdog", "/dev/misc/watchdog", "/tmp/", "/var/",
            "wget", "curl", "tftp", "busybox", "chmod", "http://", "https://", "user-agent", "/etc/", "iptables"};

    static class Fn {
        Function f;
        int score, syscallInsns, xors;
        List<Long> sysNums = new ArrayList<>();
        int sysUnknown;
        String wrapperFor;
        List<String> calls = new ArrayList<>();
        List<String> strings = new ArrayList<>();
        List<String> why = new ArrayList<>();
    }

    String arch = "";                           // syscalls.txt table name
    String sysReg = "";                         // register holding the call number
    String[] argRegs = new String[0];           // first three argument registers
    Map<Long, String> sysNames = new HashMap<>();
    Map<String, Object> tableSearch = new LinkedHashMap<>();   // why a string table was or wasn't found
    boolean go;                                 // Go names were recovered from the pclntab
    boolean goLike;                             // a Go program, names or not: strings are packed without terminators
    List<String> goNotes = new ArrayList<>();
    Map<String, List<String>> goStrings = new LinkedHashMap<>();
    int goNamed;
    Fn tableFn;                                 // the function that builds the encrypted string table

    /** The name with its namespace path: Ghidra puts demangled Rust/C++ names (and its own Go names) in namespaces. */
    String fullName(Function f) {
        if (go) {
            // Go names already carry their package ("main.botID"); when Ghidra also files the function under a
            // "main" namespace, adding the namespace would print main.main.botID.
            String n = f.getName();
            return n.contains(".") ? n : f.getName(true).replace("::", ".");
        }
        return f.getName(true);
    }

    /** What kind of library a function belongs to, or "" for the program's own code (or names we can't tell). */
    String library(String name) {
        if (go) {
            if (name.startsWith("main.")) return "";
            if (name.startsWith("type:") || name.startsWith("go:") || name.startsWith("go.")) return "Go runtime";
            String first = name.split("/", 2)[0];
            if (name.contains("/")) {
                if (first.equals("golang.org")) return "Go standard library";
                return GO_STD.contains(first) ? "Go standard library" : "";
            }
            String pkg = first.split("\\.", 2)[0];
            return GO_STD.contains(pkg) ? "Go standard library" : "";
        }
        for (String p : NATIVE_LIB) if (name.startsWith(p)) return "runtime library";
        return "";
    }

    /** Names for Go functions, from gonames.py (the runner reads the pclntab before Ghidra starts). */
    void applyGoNames(String path) {
        Map<Long, String> names = new LinkedHashMap<>();
        try {
            for (String line : Files.readAllLines(new File(path).toPath(), StandardCharsets.UTF_8)) {
                if (line.startsWith("# note: ")) {
                    goLike = true;
                    if (goNotes.size() < 4) goNotes.add(line.substring(8, Math.min(line.length(), 308)));
                    continue;
                }
                String[] p = line.trim().split(" ", 2);
                if (p.length == 2 && names.size() < 200000) names.put(Long.parseLong(p[0], 16), p[1]);
            }
        } catch (Exception e) {
            return;
        }
        if (names.size() < 4) return;
        go = goLike = true;
        FunctionManager fm = currentProgram.getFunctionManager();
        for (Map.Entry<Long, String> e : names.entrySet()) {
            if (monitor.isCancelled()) break;
            try {
                Address a = toAddr(e.getKey());
                Function f = fm.getFunctionAt(a);
                if (f == null) f = createFunction(a, e.getValue());
                else if (f.getSymbol().getSource() == SourceType.DEFAULT) f.setName(e.getValue(), SourceType.ANALYSIS);
                if (f != null) goNamed++;
            } catch (Exception ex) {
                // a name Ghidra refuses, or no code at that address: leave it
            }
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String out = args.length > 0 ? args[0] : "lanpulse-report.json";
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        setupArch();
        if (args.length > 1 && !args[1].isEmpty()) applyGoNames(args[1]);
        String unpacked = args.length > 2 && !args[2].equals("none") ? args[2] : "";
        Map<Function, Fn> info = new LinkedHashMap<>();

        // ---- imports (dynamic binaries)
        List<String> imports = new ArrayList<>();
        for (Function ext : fm.getExternalFunctions()) {
            if (imports.size() >= 500) break;
            imports.add(ext.getName());
        }

        // ---- pass 1: per-function instruction facts
        int total = 0;
        for (Function f : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;
            total++;
            Fn x = new Fn();
            x.f = f;
            info.put(f, x);
            if (f.isThunk()) continue;
            InstructionIterator it = listing.getInstructions(f.getBody(), true);
            int seen = 0;
            while (it.hasNext() && seen++ < 20000) {
                Instruction ins = it.next();
                String m = ins.getMnemonicString().toLowerCase(Locale.ROOT);
                if (isSyscall(ins)) x.syscallInsns++;
                if (goLike && x.strings.size() < 30 && library(fullName(f)).isEmpty()) {
                    // Go strings have no terminating zero, so Ghidra rarely marks them: read what the code points at
                    for (Reference r : ins.getReferencesFrom()) {
                        if (!r.getReferenceType().isData()) continue;
                        int len = goLength(ins);
                        if (len == 0) continue;                 // without its length a Go string runs into the next
                        String s = textAt(r.getToAddress().getOffset(), len);
                        if (s != null && !x.strings.contains(s)) {
                            x.strings.add(s);
                            goStrings.computeIfAbsent(r.getToAddress().toString() + "\u0000" + s, k -> new ArrayList<>());
                            List<String> u = goStrings.get(r.getToAddress().toString() + "\u0000" + s);
                            if (u.size() < 8 && !u.contains(f.getName())) u.add(f.getName());
                        }
                    }
                }
                if (m.startsWith("eor") || m.startsWith("xor")) {
                    // "xor eax,eax" style zeroing is not interesting; count xors of two different things
                    if (ins.getNumOperands() < 2 || !ins.getDefaultOperandRepresentation(0)
                            .equals(ins.getDefaultOperandRepresentation(ins.getNumOperands() - 1)))
                        x.xors++;
                }
            }
        }

        // ---- kernel call numbers, and names for the small wrapper functions around them
        Map<String, Integer> kernelCalls = new TreeMap<>();
        int renamed = 0;
        for (Fn x : info.values()) {
            if (x.syscallInsns == 0 || monitor.isCancelled()) continue;
            Sim sim = new Sim(null);
            sim.run(x.f);
            x.sysNums.addAll(sim.syscalls);
            x.sysUnknown = sim.syscallsUnknown;
            for (Long n : sim.syscalls) kernelCalls.merge(sysName(n), 1, Integer::sum);
            Set<Long> distinct = new LinkedHashSet<>(x.sysNums);
            if (distinct.size() == 1 && x.sysUnknown == 0 && x.f.getBody().getNumAddresses() <= WRAPPER_BYTES) {
                x.wrapperFor = sysName(distinct.iterator().next());
                if (x.f.getSymbol().getSource() == SourceType.DEFAULT && renamed < 500) {
                    String base = "sys_" + x.wrapperFor;
                    for (int n = 0; n < 20; n++) {
                        try {
                            x.f.setName(n == 0 ? base : base + "_" + n, SourceType.ANALYSIS);
                            renamed++;
                            break;
                        } catch (Exception e) {
                            // name taken: try the next suffix
                        }
                    }
                }
            }
        }

        // ---- pass 2: calls (after renaming, so wrapper names count)
        for (Fn x : info.values()) {
            if (x.f.isThunk() || monitor.isCancelled()) continue;
            for (Function callee : x.f.getCalledFunctions(monitor)) {
                Function real = callee.isThunk() ? callee.getThunkedFunction(true) : callee;
                if (real == null) real = callee;
                Fn cx = info.get(real);
                String name = cx != null && cx.wrapperFor != null ? cx.wrapperFor : real.getName();
                if (SUSPICIOUS.contains(name) && !x.calls.contains(name) && x.calls.size() < 20)
                    x.calls.add(name);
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
            if (goLike && s.length() > 64) continue;    // Go packs strings back to back: a long one is many glued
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

        for (Map.Entry<String, List<String>> e : goStrings.entrySet()) {
            if (strings.size() >= MAX_STRINGS) break;
            String[] kv = e.getKey().split("\u0000", 2);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("address", kv[0]);
            m.put("value", kv[1]);
            m.put("used_by", e.getValue());
            strings.add(m);
        }

        // ---- a Mirai-style string table
        Map<String, Object> table = goLike ? null : findStringTable(info.keySet());   // a C (Mirai) technique
        if (table != null) {
            Fn tx = info.get(getFunctionAt(toAddr((Long) table.get("init_offset"))));
            tableFn = tx;
            table.remove("init_offset");
            if (tx != null) {
                tx.score += 10;
                tx.why.add("builds a table of " + ((List<?>) table.get("entries")).size() + " encrypted strings");
            }
        }

        // ---- score each function: the reasons are listed so the owner can check them
        for (Fn x : info.values()) {
            if (!x.calls.isEmpty()) {
                x.score += 3 * x.calls.size();
                x.why.add("calls " + String.join(", ", x.calls));
            }
            if (x.wrapperFor != null) {
                x.why.add("wrapper for the " + x.wrapperFor + " kernel call");
            } else if (x.syscallInsns > 0) {
                x.score += 2 * Math.min(x.syscallInsns, 10);
                List<String> names = new ArrayList<>();
                for (Long n : new LinkedHashSet<>(x.sysNums)) names.add(sysName(n));
                x.why.add(names.isEmpty() ? x.syscallInsns + " direct kernel call(s)"
                        : "direct kernel calls: " + String.join(", ", names));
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
            String lib = library(fullName(x.f));
            if (!lib.isEmpty()) {
                x.score = 0;                                   // compiled-in library code: not the author's
            } else if (go && fullName(x.f).startsWith("main.")) {
                x.score += 5;
                x.why.add(0, "the program's own code (Go main package)");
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
            m.put("syscalls", x.syscallInsns);
            m.put("syscall_numbers", new ArrayList<>(new LinkedHashSet<>(x.sysNums)));
            if (x.wrapperFor != null) m.put("wrapper_for", x.wrapperFor);
            functions.add(m);
        }

        // ---- decompile the most suspicious functions (wrappers are left out: their names say it all)
        List<Map<String, Object>> decompiled = new ArrayList<>();
        DecompInterface ifc = new DecompInterface();
        try {
            if (ifc.openProgram(currentProgram)) {
                for (Fn x : ranked) {
                    if (decompiled.size() >= MAX_DECOMPILED || monitor.isCancelled()) break;
                    if (x.score <= 0 || x.f.isThunk() || x.f.isExternal() || x.wrapperFor != null
                            || !library(fullName(x.f)).isEmpty()) continue;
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
        program.put("big_endian", currentProgram.getLanguage().isBigEndian());
        program.put("entry_points", entries);
        program.put("blocks", blocks);

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("schema", 2);
        report.put("ghidra_version", getGhidraVersion());
        report.put("program", program);
        report.put("function_count", total);
        report.put("syscall_table", arch);
        report.put("kernel_calls", kernelCalls);
        report.put("wrappers_named", renamed);
        report.put("imports", imports);
        report.put("functions", functions);
        report.put("strings", strings);
        report.put("decompiled", decompiled);
        report.put("string_table", table);
        report.put("string_table_search", goLike ? null : tableSearch);
        report.put("go_notes", goNotes);
        List<String> mainFns = new ArrayList<>();
        if (go) for (Fn x : info.values())
            if (fullName(x.f).startsWith("main.") && mainFns.size() < 100) mainFns.add(fullName(x.f));
        Map<String, Object> goInfo = new LinkedHashMap<>();
        goInfo.put("named", goNamed);
        goInfo.put("main_functions", mainFns);
        report.put("go", go ? goInfo : null);
        report.put("unpacked", unpacked);
        boolean rust = false;
        for (Fn x : info.values()) if (fullName(x.f).startsWith("core::") || fullName(x.f).startsWith("alloc::")) { rust = true; break; }
        report.put("language", goLike ? "go" : rust ? "rust" : "");
        Files.write(new File(out).toPath(), json(report).getBytes(StandardCharsets.UTF_8));
        println("LanPulse report written: " + out);
        if (args.length > 3 && !args[3].isEmpty()) writeIndex(args[3], info, ranked, strings, table);
    }

    /**
     * The index the AI investigator browses: every function with its callers, callees and strings, and C for the
     * functions it is most likely to ask about. Ghidra is not running while the AI works, so this is all it can see,
     * besides the file's bytes.
     */
    void writeIndex(String path, Map<Function, Fn> info, List<Fn> ranked, List<Map<String, Object>> strings,
                    Map<String, Object> table) throws Exception {
        List<Fn> order = new ArrayList<>();
        for (Fn x : ranked) if (library(fullName(x.f)).isEmpty()) order.add(x);
        for (Fn x : ranked) if (!library(fullName(x.f)).isEmpty()) order.add(x);
        List<Map<String, Object>> fns = new ArrayList<>();
        for (Fn x : order) {
            if (fns.size() >= INDEX_FUNCTIONS || monitor.isCancelled()) break;
            if (x.f.isExternal()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", fullName(x.f));
            m.put("address", x.f.getEntryPoint().toString());
            m.put("size", x.f.getBody().getNumAddresses());
            m.put("score", x.score);
            String lib = library(fullName(x.f));
            if (!lib.isEmpty()) m.put("library", lib);
            if (!x.why.isEmpty()) m.put("why", x.why);
            List<String> callees = new ArrayList<>(), callers = new ArrayList<>();
            for (Function c : x.f.getCalledFunctions(monitor)) if (callees.size() < 30) callees.add(fullName(c));
            for (Function c : x.f.getCallingFunctions(monitor)) if (callers.size() < 20) callers.add(fullName(c));
            m.put("calls", callees);
            m.put("called_by", callers);
            if (!x.strings.isEmpty()) m.put("strings", x.strings.size() > 25 ? x.strings.subList(0, 25) : x.strings);
            if (!x.sysNums.isEmpty()) {
                List<String> names = new ArrayList<>();
                for (Long n : new LinkedHashSet<>(x.sysNums)) names.add(sysName(n));
                m.put("kernel_calls", names);
            }
            fns.add(m);
        }
        // C for the program's own code first: the highest scores, Go main package, and the string-table builder
        List<Fn> want = new ArrayList<>();
        if (tableFn != null) want.add(tableFn);
        for (Fn x : ranked) if (go && fullName(x.f).startsWith("main.") && !want.contains(x)) want.add(x);
        for (Fn x : ranked)
            if (x.score > 0 && x.wrapperFor == null && library(fullName(x.f)).isEmpty() && !want.contains(x)) want.add(x);
        Map<String, Object> c = new LinkedHashMap<>();
        long until = System.currentTimeMillis() + INDEX_DECOMPILE_MS;
        DecompInterface ifc = new DecompInterface();
        try {
            if (ifc.openProgram(currentProgram)) {
                for (Fn x : want) {
                    if (c.size() >= INDEX_DECOMPILED || System.currentTimeMillis() > until || monitor.isCancelled()) break;
                    if (x.f.isThunk() || x.f.isExternal()) continue;
                    DecompileResults r = ifc.decompileFunction(x.f, DECOMPILE_SECONDS, monitor);
                    if (r == null || !r.decompileCompleted() || r.getDecompiledFunction() == null) continue;
                    String code = r.getDecompiledFunction().getC();
                    c.put(x.f.getEntryPoint().toString(), code.length() > MAX_C_CHARS ? code.substring(0, MAX_C_CHARS) : code);
                }
            }
        } finally {
            ifc.dispose();
        }
        Map<String, Object> index = new LinkedHashMap<>();
        index.put("schema", 1);
        index.put("functions", fns);
        index.put("decompiled", c);
        index.put("strings", strings);
        Files.write(new File(path).toPath(), json(index).getBytes(StandardCharsets.UTF_8));
        println("LanPulse index written: " + path);
    }

    // ---------------------------------------------------------------- architecture details
    void setupArch() {
        String lang = currentProgram.getLanguageID().getIdAsString();
        String proc = lang.split(":")[0].toUpperCase(Locale.ROOT);
        boolean b64 = lang.contains(":64:");
        if (proc.equals("ARM")) { arch = "arm"; sysReg = "r7"; argRegs = new String[]{"r0", "r1", "r2"}; }
        else if (proc.equals("AARCH64")) { arch = "aarch64"; sysReg = "x8"; argRegs = new String[]{"x0", "x1", "x2"}; }
        else if (proc.equals("MIPS") && !b64) { arch = "mips"; sysReg = "v0"; argRegs = new String[]{"a0", "a1", "a2"}; }
        else if (proc.equals("X86") && b64) { arch = "x86_64"; sysReg = "RAX"; argRegs = new String[]{"RDI", "RSI", "RDX"}; }
        else if (proc.equals("X86")) { arch = "i386"; sysReg = "EAX"; }
        else if (proc.startsWith("POWERPC")) { arch = b64 ? "powerpc64" : "powerpc"; sysReg = "r0"; argRegs = new String[]{"r3", "r4", "r5"}; }
        else if (proc.startsWith("SUPERH")) argRegs = new String[]{"r4", "r5", "r6"};
        else if (proc.equals("SPARC")) { arch = b64 ? "sparc64" : "sparc"; sysReg = "g1"; argRegs = new String[]{"o0", "o1", "o2"}; }
        else if (proc.equals("RISCV") && b64) { arch = "riscv64"; sysReg = "a7"; argRegs = new String[]{"a0", "a1", "a2"}; }
        if (arch.isEmpty()) return;
        try {
            File table = new File(getSourceFile().getParentFile().getAbsolutePath(), "syscalls.txt");
            for (String line : Files.readAllLines(table.toPath(), StandardCharsets.UTF_8)) {
                String[] p = line.trim().split("\\s+");
                if (p.length == 3 && p[0].equals(arch)) sysNames.put(Long.parseLong(p[1]), p[2]);
            }
        } catch (Exception e) {
            println("syscalls.txt not read: " + e);
        }
    }

    /** Numbers outside the architecture's range mean the walker picked up a value from another path. */
    boolean validSyscall(long n) {
        if (arch.equals("mips")) return n >= 4000 && n < 5000;          // o32 numbers start at 4000
        if (arch.equals("arm")) return (n >= 0 && n < 1000) || (n >= 0xf0000 && n < 0xf0100);
        return n >= 0 && n < 1000;
    }

    String sysName(long n) {
        String s = sysNames.get(n);
        return s != null ? s : "syscall_" + n;
    }

    boolean isSyscall(Instruction ins) {
        String m = ins.getMnemonicString().toLowerCase(Locale.ROOT);
        if (arch.startsWith("sparc") && (m.equals("ta") || m.equals("t")))           // ta 0x10 / ta 0x6d
            return ins.toString().contains("0x10") || ins.toString().contains("0x6d");
        return m.equals("svc") || m.equals("swi") || m.equals("syscall") || m.equals("sc") || m.equals("trapa")
                || m.equals("ecall") || (m.equals("int") && ins.toString().toLowerCase(Locale.ROOT).contains("0x80"));
    }

    // ---------------------------------------------------------------- following constants through p-code
    /** Walks one function's p-code in address order, keeping the registers whose values are constants.
     *  Branches are ignored, so a value is a best guess; every use of it is checked or marked as such. */
    class Sim {
        final Map<String, Long> state = new HashMap<>();
        final List<Long> syscalls = new ArrayList<>();
        int syscallsUnknown;
        final List<long[]> calls = new ArrayList<>();     // {target, arg0, arg1, arg2} (Long.MIN_VALUE = unknown)
        final Set<Long> pointers;                        // constants seen that point into initialized data
        final boolean big = currentProgram.getLanguage().isBigEndian();

        Sim(Set<Long> pointers) { this.pointers = pointers; }

        String key(int space, long offset) { return space + ":" + offset; }

        String regKey(String name) {
            Register r = currentProgram.getRegister(name);
            if (r == null) return null;
            return key(r.getAddress().getAddressSpace().getSpaceID(), r.getAddress().getOffset());
        }

        long mask(long v, int size) { return size >= 8 ? v : v & ((1L << (8 * size)) - 1); }

        Long mem(long offset, int size) {
            if (size < 1 || size > 8) return null;
            try {
                Address a = toAddr(offset);
                MemoryBlock b = currentProgram.getMemory().getBlock(a);
                if (b == null || !b.isInitialized()) return null;
                byte[] buf = new byte[size];
                if (currentProgram.getMemory().getBytes(a, buf) != size) return null;
                long v = 0;
                for (int i = 0; i < size; i++) {
                    int byteVal = buf[big ? i : size - 1 - i] & 0xff;
                    v = (v << 8) | byteVal;
                }
                return v;
            } catch (Exception e) {
                return null;
            }
        }

        Long get(Varnode v) {
            if (v.isConstant()) return mask(v.getOffset(), v.getSize());
            if (v.isAddress()) return mem(v.getOffset(), v.getSize());
            Long x = state.get(key(v.getSpace(), v.getOffset()));
            return x == null ? null : mask(x, v.getSize());
        }

        Long reg(String name) {
            String k = name == null ? null : regKey(name);
            return k == null ? null : state.get(k);
        }

        Long curCallRef;

        void run(Function f) {
            // MIPS position-independent code reaches data through gp; Ghidra knows its value at each function.
            Register gp = arch.equals("mips") ? currentProgram.getRegister("gp") : null;
            if (gp != null) {
                try {
                    java.math.BigInteger v = currentProgram.getProgramContext().getValue(gp, f.getEntryPoint(), false);
                    if (v != null) state.put(regKey("gp"), v.longValue());
                } catch (Exception e) {
                    // no known gp: PIC data addresses stay unresolved
                }
            }
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            int steps = 0;
            while (it.hasNext() && steps++ < 20000) {
                Instruction ins = it.next();
                if (isSyscall(ins)) {
                    Long n = null;
                    if (arch.equals("arm")) {                       // OABI: svc 0x900000 + number
                        Object[] ops = ins.getOpObjects(0);
                        if (ops.length > 0 && ops[0] instanceof Scalar) {
                            long imm = ((Scalar) ops[0]).getUnsignedValue();
                            if (imm >= 0x900000 && imm < 0x9fffff) n = imm - 0x900000;
                        }
                    }
                    if (n == null && !sysReg.isEmpty()) n = reg(sysReg);
                    if (n != null && validSyscall(n)) syscalls.add(n); else syscallsUnknown++;
                }
                curCallRef = callRef(ins);
                for (PcodeOp op : ins.getPcode()) step(op);
            }
        }

        void step(PcodeOp op) {
            int oc = op.getOpcode();
            if (oc == PcodeOp.CALL || oc == PcodeOp.CALLIND) {
                Long target = oc == PcodeOp.CALL ? Long.valueOf(op.getInput(0).getOffset()) : get(op.getInput(0));
                if (target == null) target = curCallRef;
                if (target != null && argRegs.length == 3) {
                    long[] c = {target, Long.MIN_VALUE, Long.MIN_VALUE, Long.MIN_VALUE};
                    for (int i = 0; i < 3; i++) {
                        Long a = reg(argRegs[i]);
                        if (a != null) c[i + 1] = a;
                    }
                    calls.add(c);
                }
                Map<String, Long> keep = new HashMap<>();
                for (Map.Entry<String, Long> e : state.entrySet())       // temporaries survive, registers do not
                    if (!e.getKey().startsWith(regSpace() + ":")) keep.put(e.getKey(), e.getValue());
                state.clear();
                state.putAll(keep);
                return;
            }
            Varnode out = op.getOutput();
            if (out == null) return;
            Varnode[] in = op.getInputs();
            Long a = in.length > 0 ? get(in[0]) : null;
            Long b = in.length > 1 ? get(in[1]) : null;
            Long val = null;
            switch (oc) {
                case PcodeOp.COPY: val = a; break;
                case PcodeOp.LOAD: val = b == null ? null : mem(b, out.getSize()); break;
                case PcodeOp.INT_ZEXT: val = a; break;
                case PcodeOp.INT_SEXT:
                    if (a != null) {
                        int bits = in[0].getSize() * 8;
                        val = bits < 64 && ((a >> (bits - 1)) & 1) == 1 ? a - (1L << bits) : a;
                    }
                    break;
                case PcodeOp.INT_NEGATE: val = a == null ? null : ~a; break;
                case PcodeOp.INT_2COMP: val = a == null ? null : -a; break;
                default:
                    if (a == null || b == null) break;
                    switch (oc) {
                        case PcodeOp.INT_ADD: val = a + b; break;
                        case PcodeOp.INT_SUB: val = a - b; break;
                        case PcodeOp.INT_AND: val = a & b; break;
                        case PcodeOp.INT_OR: val = a | b; break;
                        case PcodeOp.INT_XOR: val = a ^ b; break;
                        case PcodeOp.INT_MULT: val = a * b; break;
                        case PcodeOp.INT_LEFT: val = b < 64 ? a << b : 0L; break;
                        case PcodeOp.INT_RIGHT: val = b < 64 ? a >>> b : 0L; break;
                        case PcodeOp.SUBPIECE: val = b < 8 ? a >>> (8 * b) : 0L; break;
                        case PcodeOp.PIECE: val = (a << (8 * in[1].getSize())) | b; break;
                        default: break;
                    }
            }
            String k = key(out.getSpace(), out.getOffset());
            if (val == null) {
                state.remove(k);
                return;
            }
            val = mask(val, out.getSize());
            state.put(k, val);
            if (pointers != null && pointers.size() < 4096 && val > 0x100 && isData(val)) pointers.add(val);
        }

        int regSpaceId = Integer.MIN_VALUE;

        int regSpace() {
            if (regSpaceId == Integer.MIN_VALUE) {
                Register sp = currentProgram.getCompilerSpec().getStackPointer();
                regSpaceId = sp == null ? -1 : sp.getAddress().getAddressSpace().getSpaceID();
            }
            return regSpaceId;
        }
    }

    boolean isData(long offset) {
        try {
            Address a = toAddr(offset);
            MemoryBlock b = currentProgram.getMemory().getBlock(a);
            // Without section headers, read-only data shares the executable segment: accept it when no code is there.
            return b != null && b.isInitialized() && (!b.isExecute() || currentProgram.getListing().getInstructionAt(a) == null);
        } catch (Exception e) {
            return false;
        }
    }

    byte[] bytes(long offset, int n) {
        try {
            Address a = toAddr(offset);
            MemoryBlock b = currentProgram.getMemory().getBlock(a);
            if (b == null || !b.isInitialized()) return null;
            byte[] buf = new byte[n];
            return currentProgram.getMemory().getBytes(a, buf) == n ? buf : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** The target Ghidra worked out for a call made through a register (from the GOT, for example). */
    static Long callRef(Instruction ins) {
        for (Reference r : ins.getReferencesFrom())
            if (r.getReferenceType().isCall()) return r.getToAddress().getOffset();
        return null;
    }

    /**
     * Printable text at a data address, or null. Go strings sit back to back with no terminator, so the length is
     * the constant the code loads beside the pointer when there is one (want), else the printable run up to 64.
     */
    String textAt(long offset, int want) {
        if (!isData(offset)) return null;
        byte[] b = bytes(offset, want > 0 ? want : 64);
        if (b == null) return null;
        int n = 0;
        while (n < b.length && (b[n] >= 0x20 && b[n] < 0x7f)) n++;
        if (want > 0 && n != want) return null;
        return n >= 4 ? new String(b, 0, n, StandardCharsets.US_ASCII) : null;
    }

    /** A small constant (a likely string length) in one of the few instructions after a string pointer load, or 0. */
    static int goLength(Instruction ins) {
        Instruction i = ins.getNext();
        for (int k = 0; k < 3 && i != null; k++, i = i.getNext()) {
            for (int op = 0; op < i.getNumOperands(); op++) {
                int t = i.getOperandType(op);
                if (!OperandType.isScalar(t) || OperandType.isDynamic(t) || OperandType.isAddress(t)) continue;
                for (Object o : i.getOpObjects(op))
                    if (o instanceof Scalar) {
                        long v = ((Scalar) o).getUnsignedValue();
                        if (v >= 4 && v <= 200) return (int) v;
                    }
            }
        }
        return 0;
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }

    // ---------------------------------------------------------------- the string table
    /** Mirai keeps its strings encrypted and registers each with a helper: add_entry(id, buffer, length), called
     *  once per string from table_init. Find the function that calls one helper most often with a small id, a
     *  buffer in the file's data and a sane length, and export those buffers and nearby key material. */
    Map<String, Object> findStringTable(Collection<Function> functions) {
        tableSearch.put("supported", argRegs.length == 3);
        if (argRegs.length != 3) return null;
        List<Object[]> candidates = new ArrayList<>();   // {function, target, count}
        for (Function f : functions) {
            if (f.isThunk() || f.isExternal() || monitor.isCancelled()) continue;
            Map<Long, Integer> counts = new HashMap<>();
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            int steps = 0;
            while (it.hasNext() && steps++ < 20000) {
                Instruction ins = it.next();
                boolean direct = false;
                for (PcodeOp op : ins.getPcode())
                    if (op.getOpcode() == PcodeOp.CALL) { counts.merge(op.getInput(0).getOffset(), 1, Integer::sum); direct = true; }
                if (!direct) {                                   // jalr t9 and other calls through a register
                    Long t = callRef(ins);
                    if (t != null) counts.merge(t, 1, Integer::sum);
                }
            }
            for (Map.Entry<Long, Integer> e : counts.entrySet())
                if (e.getValue() >= TABLE_MIN_CALLS) candidates.add(new Object[]{f, e.getKey(), e.getValue()});
        }
        candidates.sort((x, y) -> Integer.compare((Integer) y[2], (Integer) x[2]));
        tableSearch.put("candidates", candidates.size());
        List<String> tried = new ArrayList<>();
        tableSearch.put("tried", tried);
        Map<String, Object> best = null;
        int bestCount = 0;
        for (int i = 0; i < Math.min(candidates.size(), 6); i++) {
            Function f = (Function) candidates.get(i)[0];
            long target = (Long) candidates.get(i)[1];
            Set<Long> pointers = new LinkedHashSet<>();
            Sim sim = new Sim(pointers);
            sim.run(f);
            List<Map<String, Object>> entries = new ArrayList<>();
            Set<Long> buffers = new HashSet<>();
            for (long[] c : sim.calls) {
                if (c[0] != target || entries.size() >= MAX_TABLE_ENTRIES) continue;
                long id = c[1], buf = c[2], len = c[3];
                if (id == Long.MIN_VALUE || buf == Long.MIN_VALUE || len == Long.MIN_VALUE) continue;
                if (id < 0 || id > 0xffff || len < 1 || len > MAX_ENTRY_LEN || !isData(buf)) continue;
                byte[] enc = bytes(buf, (int) len);
                if (enc == null) continue;
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("id", id);
                m.put("address", toAddr(buf).toString());
                m.put("len", len);
                m.put("hex", hex(enc));
                entries.add(m);
                buffers.add(buf);
            }
            if (tried.size() < 6)
                tried.add(f.getName() + " calls " + toAddr(target) + " " + candidates.get(i)[2] + "x, " + entries.size() + " with readable arguments");
            if (entries.size() < TABLE_MIN_CALLS || entries.size() <= bestCount) continue;
            // Key material: every other constant address the function touched, 16 bytes each (a seed, a key
            // array, or the 4-byte key of classic Mirai at its start).
            List<Map<String, Object>> seeds = new ArrayList<>();
            for (Long p : pointers) {
                if (seeds.size() >= MAX_SEEDS) break;
                if (buffers.contains(p)) continue;
                byte[] s = bytes(p, 16);
                if (s == null) continue;
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("address", toAddr(p).toString());
                m.put("hex", hex(s));
                seeds.add(m);
            }
            best = new LinkedHashMap<>();
            best.put("init_offset", f.getEntryPoint().getOffset());
            best.put("init", f.getEntryPoint().toString());
            best.put("init_name", f.getName());
            best.put("adder", toAddr(target).toString());
            best.put("entries", entries);
            best.put("key_candidates", seeds);
            bestCount = entries.size();
        }
        return best;
    }

    // ---------------------------------------------------------------- a small JSON writer, so the script needs nothing beyond Ghidra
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
