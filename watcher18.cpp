// Chronicle v1.0 - a record and replay debugger for Linux (x86-64)
//
// RECORD: run a program under ptrace and save the answers the kernel gives it
//         (file reads, random numbers, time, process id) into a recording.
// REPLAY: run the program again, cancel those real syscalls, and feed it the
//         saved answers instead. Stop at the first point where it behaves
//         differently from the recording (a "divergence").

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <set>
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>

// ============================================================
// 1. Data types and constants
// ============================================================

const size_t MAX_BYTES = 1 << 20;   // save at most 1 MB per read/write

// One line of the recording (one syscall the program made)
struct Event {
    std::string type;    // OPEN, CLOSE, READ, WRITE, GETRANDOM, CLOCK or GETPID
    long fd = 0;         // file number
    long result = 0;     // what the kernel returned
    std::string path;    // only used by OPEN
    std::string data;    // the real bytes
};

struct Options {
    bool replay = false;
    std::string program;
    std::string recFile = "chronicle.rec";
};

// Which syscalls do we track? Returns its name, or "" to ignore it.
std::string typeOf(long n) {
    switch (n) {
        case 0:   return "READ";
        case 1:   return "WRITE";
        case 3:   return "CLOSE";
        case 39:  return "GETPID";
        case 228: return "CLOCK";
        case 257: return "OPEN";
        case 318: return "GETRANDOM";
    }
    return "";
}

// ============================================================
// 2. Helpers: hex encoding and readable text
// ============================================================

// Bytes -> hex text, so binary data is safe inside a text file
std::string toHex(const std::string& s) {
    std::string r;
    char buf[4];
    for (unsigned char c : s) {
        snprintf(buf, sizeof(buf), "%02x", c);
        r += buf;
    }
    return r;
}

// Hex text -> the original bytes
std::string fromHex(const std::string& hex) {
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out += (char)std::stoi(hex.substr(i, 2), nullptr, 16);
    return out;
}

// Make invisible characters visible and shorten long text
std::string escape(const std::string& s) {
    std::string r;
    size_t n = std::min<size_t>(s.size(), 40);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = s[i];
        if (c == '\n') r += "\\n";
        else if (c >= 32 && c < 127) r += (char)c;
        else {
            char buf[8];
            snprintf(buf, sizeof(buf), "\\x%02x", c);
            r += buf;
        }
    }
    if (s.size() > n) r += "...";
    return r;
}

// One readable sentence about an event (used in the divergence report)
std::string describeEvent(const Event& e) {
    if (e.type == "OPEN")  return "OPEN \"" + e.path + "\"";
    if (e.type == "WRITE") return "WRITE fd " + std::to_string(e.fd) + " \"" + escape(e.data) + "\"";
    if (e.type == "READ")  return "READ fd " + std::to_string(e.fd);
    if (e.type == "CLOSE") return "CLOSE fd " + std::to_string(e.fd);
    return e.type;
}

// Is what the program did the same as what the recording says?
bool sameEvent(const Event& rec, const Event& act) {
    if (rec.type != act.type) return false;
    if (rec.type == "OPEN")  return rec.path == act.path;
    if (rec.type == "WRITE") return rec.data == act.data;
    return true;
}

// ============================================================
// 3. Reaching into the traced program's memory (ptrace)
// ============================================================

// PEEK: read 'len' bytes from the program's memory (8 bytes per call)
std::string readMemory(pid_t pid, unsigned long addr, size_t len) {
    std::string out;
    while (out.size() < len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + out.size(), nullptr);
        if (errno != 0) break;   // -1 can be real data, so check errno
        size_t chunk = std::min(sizeof(long), len - out.size());
        out.append(reinterpret_cast<char*>(&word), chunk);
    }
    return out;
}

// Read a text string (like a file name) that ends with '\0'
std::string readString(pid_t pid, unsigned long addr) {
    std::string out;
    while (out.size() < 256) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + out.size(), nullptr);
        if (errno != 0) break;
        char* p = reinterpret_cast<char*>(&word);
        for (int i = 0; i < 8; i++) {
            if (p[i] == '\0') return out;
            out += p[i];
        }
    }
    return out;
}

// POKE: write bytes INTO the program's memory (8 bytes per call)
void writeMemory(pid_t pid, unsigned long addr, const std::string& data) {
    size_t done = 0;
    while (done < data.size()) {
        size_t chunk = std::min(sizeof(long), data.size() - done);
        long word = 0;
        if (chunk < sizeof(long)) {
            // last piece is smaller than 8 bytes: keep the old bytes next to it
            errno = 0;
            word = ptrace(PTRACE_PEEKDATA, pid, addr + done, nullptr);
            if (errno != 0) return;
        }
        memcpy(&word, data.data() + done, chunk);
        if (ptrace(PTRACE_POKEDATA, pid, addr + done, reinterpret_cast<void*>(word)) == -1) return;
        done += chunk;
    }
}

// ============================================================
// 4. Command line, loading the recording, printing reports
// ============================================================

void printHelp() {
    std::cout <<
        "Chronicle - a record and replay debugger for Linux\n"
        "\n"
        "Usage:\n"
        "  ./chronicle record <program> [-f file]   Record a run of the program\n"
        "  ./chronicle replay <program> [-f file]   Replay a recorded run\n"
        "  ./chronicle --help                       Show this message\n"
        "\n"
        "Options:\n"
        "  -f, --file <name>   Recording file to use (default: chronicle.rec)\n"
        "\n"
        "Examples:\n"
        "  ./chronicle record ./dice -f dice.rec\n"
        "  ./chronicle replay ./dice -f dice.rec\n"
        "\n"
        "Exit codes:\n"
        "  0 = success, 1 = usage or file error, 2 = divergence found\n";
}

// Returns -1 if the arguments are fine, otherwise the exit code to quit with
int parseArgs(int argc, char* argv[], Options& opt) {
    if (argc >= 2) {
        std::string first = argv[1];
        if (first == "--help" || first == "-h" || first == "help") {
            printHelp();
            return 0;
        }
    }
    if (argc < 3) {
        std::cerr << "Error: missing arguments.\n\n";
        printHelp();
        return 1;
    }

    std::string mode = argv[1];
    if (mode != "record" && mode != "replay") {
        std::cerr << "Error: unknown mode '" << mode << "'. Use 'record' or 'replay'.\n\n";
        printHelp();
        return 1;
    }
    opt.replay = (mode == "replay");
    opt.program = argv[2];

    for (int i = 3; i < argc; i++) {
        std::string a = argv[i];
        if ((a == "-f" || a == "--file") && i + 1 < argc) {
            opt.recFile = argv[++i];
        } else {
            std::cerr << "Error: unknown or incomplete option '" << a << "'.\n\n";
            printHelp();
            return 1;
        }
    }

    if (access(opt.program.c_str(), X_OK) != 0) {
        std::cerr << "Error: cannot run '" << opt.program << "': " << strerror(errno) << "\n";
        std::cerr << "Hint: did you compile it, and did you write ./ before the name?\n";
        return 1;
    }
    return -1;
}

// Read the recording file into a list of events
bool loadRecording(const std::string& file, std::vector<Event>& events) {
    std::ifstream in(file);
    if (!in) {
        std::cerr << "Error: recording '" << file << "' not found. Record first.\n";
        return false;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::istringstream ls(line);
        Event e;
        ls >> e.type;
        if (e.type == "OPEN") {
            ls >> e.fd >> std::ws;
            std::getline(ls, e.path);
            e.result = e.fd;
        } else {
            std::string hex;
            ls >> e.fd >> e.result >> hex;
            e.data = fromHex(hex);
        }
        events.push_back(e);
    }
    if (events.empty()) {
        std::cerr << "Error: recording '" << file << "' is empty. Record again.\n";
        return false;
    }
    return true;
}

// The report shown at the first point where replay differs from the recording
void printDivergence(const std::string& report, const std::vector<std::string>& history,
                     size_t eventNo, int matches, size_t total) {
    std::cout << "\n==================================================" << std::endl;
    std::cout << "DIVERGENCE at event #" << eventNo << std::endl;
    std::cout << report;
    if (!history.empty()) {
        std::cout << "\n  Last events that matched:" << std::endl;
        for (const auto& h : history) std::cout << "    " << h << std::endl;
    }
    std::cout << "==================================================" << std::endl;
    std::cout << matches << " of " << total
              << " events matched before the replay stopped." << std::endl;
}

// ============================================================
// 5. Main: start the program, then watch every syscall
// ============================================================

int main(int argc, char* argv[]) {
    Options opt;
    int code = parseArgs(argc, argv, opt);
    if (code >= 0) return code;
    bool replay = opt.replay;

    // Open the recording (replay) or create it (record)
    std::vector<Event> events;
    std::ofstream rec;
    if (replay) {
        if (!loadRecording(opt.recFile, events)) return 1;
        std::cout << "Loaded " << events.size() << " events from " << opt.recFile
                  << ". Starting replay...\n" << std::endl;
    } else {
        rec.open(opt.recFile);
        if (!rec) {
            std::cerr << "Error: cannot write to '" << opt.recFile << "'.\n";
            return 1;
        }
        std::cout << "Recording " << opt.program << " into " << opt.recFile << "...\n" << std::endl;
    }

    // Start the program and let ptrace watch it
    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        execl(opt.program.c_str(), opt.program.c_str(), nullptr);
        perror("exec failed");
        _exit(127);
    }

    int status;
    waitpid(pid, &status, 0);

    bool entering = true;          // each syscall stops twice: entry and exit
    bool cancelled = false;        // did we cancel the real syscall?
    long current = 0;              // syscall number
    long args[3] = {};             // its first three arguments
    std::string path, captured;
    std::set<long> userFds;        // file numbers of the program's OWN files
    size_t next = 0;               // our position in the recording
    int matches = 0, recorded = 0;
    bool diverged = false;
    bool exited = false, signaled = false;
    int exitCode = 0, sig = 0;
    std::string report;
    std::vector<std::string> history;   // last few matching events

    while (true) {
        ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr);
        waitpid(pid, &status, 0);
        if (WIFEXITED(status))   { exited = true;   exitCode = WEXITSTATUS(status); break; }
        if (WIFSIGNALED(status)) { signaled = true; sig = WTERMSIG(status);         break; }

        user_regs_struct regs;
        ptrace(PTRACE_GETREGS, pid, nullptr, &regs);

        if (entering) {
            // ---------- ENTRY: the program is asking ----------
            current = regs.orig_rax;
            args[0] = regs.rdi;
            args[1] = regs.rsi;
            args[2] = regs.rdx;
            cancelled = false;
            std::string type = typeOf(current);

            if (current == 257) path = readString(pid, args[1]);
            if (current == 1) captured = readMemory(pid, args[1], std::min<size_t>(args[2], MAX_BYTES));

            // REPLAY: decide whether to cancel the real syscall
            bool cancel = false;
            if (replay && next < events.size()) {
                const Event& e = events[next];
                bool userPath = (!path.empty() && path[0] != '/');
                if (current == 0 || current == 318 || current == 228 || current == 39)
                    cancel = (e.type == type);
                else if (current == 257 && userPath)
                    cancel = (e.type == "OPEN" && e.path == path);
                else if (current == 3 && userFds.count(args[0]))
                    cancel = (e.type == "CLOSE");
            }
            if (cancel) {
                regs.orig_rax = -1;   // -1 is not a real syscall, so the kernel does nothing
                ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                cancelled = true;
            }
        } else {
            // ---------- EXIT: the kernel has answered ----------
            std::string type = typeOf(current);
            long result = (long)regs.rax;
            bool tracked = !type.empty();
            if (current == 3 && !userFds.count(args[0])) tracked = false;  // ignore library closes
            bool userPath = (!path.empty() && path[0] != '/');

            if (!replay && tracked) {
                // ----- RECORD: write the answer into the recording -----
                if (current == 257) {
                    rec << "OPEN " << result << " " << path << "\n";
                    if (result >= 0 && userPath) userFds.insert(result);
                } else if (current == 1) {
                    rec << "WRITE " << args[0] << " " << result << " " << toHex(captured) << "\n";
                } else if (current == 3) {
                    rec << "CLOSE " << args[0] << " " << result << " \n";
                    userFds.erase(args[0]);
                } else {
                    std::string data;
                    if (current == 0 && result > 0)
                        data = readMemory(pid, args[1], std::min<size_t>(result, MAX_BYTES));
                    if (current == 318 && result > 0)
                        data = readMemory(pid, args[0], std::min<size_t>(result, MAX_BYTES));
                    if (current == 228 && result == 0)
                        data = readMemory(pid, args[1], 16);
                    long fdField = (current == 0) ? args[0] : 0;
                    rec << type << " " << fdField << " " << result << " " << toHex(data) << "\n";
                }
                recorded++;
                std::cout << "[recorded] " << type << " result=" << result << std::endl;
            }
            else if (replay && tracked) {
                // ----- REPLAY: compare with the recording, inject the saved answer -----
                Event actual;
                actual.type = type;
                actual.fd = (current == 0 || current == 1 || current == 3) ? args[0] : 0;
                actual.result = result;
                actual.path = path;
                actual.data = (current == 1) ? captured : "";

                if (next >= events.size()) {
                    diverged = true;
                    report = "  Recording expected: (nothing, the recording has no more events)\n"
                             "  Program did:        " + describeEvent(actual) + "\n";
                }
                else if (!sameEvent(events[next], actual)) {
                    diverged = true;
                    report = "  Recording expected: " + describeEvent(events[next]) + "\n"
                             "  Program did:        " + describeEvent(actual) + "\n";
                }
                else {
                    Event& e = events[next];
                    std::string tag = "#" + std::to_string(next) + " ";

                    if (current == 257) {
                        if (cancelled) {
                            regs.rax = e.result;
                            ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                            userFds.insert(e.result);
                            std::cout << tag << "OPEN  " << path << " -> real open SKIPPED" << std::endl;
                        } else {
                            std::cout << tag << "OPEN  " << path << " -> MATCH" << std::endl;
                        }
                    }
                    else if (current == 1) {
                        std::cout << tag << "WRITE fd " << args[0] << " -> MATCH" << std::endl;
                    }
                    else if (current == 3) {
                        regs.rax = e.result;
                        ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                        userFds.erase(args[0]);
                        std::cout << tag << "CLOSE fd " << args[0] << " -> real close SKIPPED" << std::endl;
                    }
                    else {
                        // READ, GETRANDOM, CLOCK, GETPID: give the program the saved answer
                        if (!e.data.empty())
                            writeMemory(pid, (current == 318) ? args[0] : args[1], e.data);
                        regs.rax = e.result;
                        ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                        std::cout << tag << type << " -> real call SKIPPED, injected saved answer" << std::endl;
                    }

                    history.push_back(tag + describeEvent(e));
                    if (history.size() > 3) history.erase(history.begin());
                    next++;
                    matches++;
                }
            }
        }

        if (diverged) break;   // everything after the first divergence is unreliable
        entering = !entering;
    }

    if (diverged) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }

    // ============================================================
    // 6. Final summary
    // ============================================================
    std::string how;
    if (exited)        how = "program exited with code " + std::to_string(exitCode);
    else if (signaled) how = "program was killed by signal " + std::to_string(sig);

    if (!replay) {
        std::cout << "\nRecorded " << recorded << " events to " << opt.recFile;
        if (!how.empty()) std::cout << " (" << how << ")";
        std::cout << std::endl;
        return 0;
    }

    // The program ended, but the recording still had more events
    if (!diverged && next < events.size()) {
        diverged = true;
        report = "  Recording expected: " + describeEvent(events[next]) + "\n"
                 "  Program did:        (finished without doing it)\n";
    }

    if (diverged) {
        printDivergence(report, history, next, matches, events.size());
        return 2;
    }

    std::cout << "\nReplay finished: all " << matches << " events matched, no divergence";
    if (!how.empty()) std::cout << " (" << how << ")";
    std::cout << "." << std::endl;
    return 0;
}
