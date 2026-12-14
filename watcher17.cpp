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

const size_t MAX_BYTES = 1 << 20;

struct Event {
    std::string type;    // OPEN, CLOSE, READ, WRITE, GETRANDOM, CLOCK or GETPID
    long fd = 0;
    long result = 0;
    std::string path;
    std::string data;
};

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

std::string toHex(const std::string& s) {
    std::string r;
    char buf[4];
    for (unsigned char c : s) {
        snprintf(buf, sizeof(buf), "%02x", c);
        r += buf;
    }
    return r;
}

std::string fromHex(const std::string& hex) {
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out += (char)std::stoi(hex.substr(i, 2), nullptr, 16);
    return out;
}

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

std::string describeEvent(const Event& e) {
    if (e.type == "OPEN")  return "OPEN \"" + e.path + "\"";
    if (e.type == "WRITE") return "WRITE fd " + std::to_string(e.fd) + " \"" + escape(e.data) + "\"";
    if (e.type == "READ")  return "READ fd " + std::to_string(e.fd);
    if (e.type == "CLOSE") return "CLOSE fd " + std::to_string(e.fd);
    return e.type;
}

bool sameEvent(const Event& rec, const Event& act) {
    if (rec.type != act.type) return false;
    if (rec.type == "OPEN") return rec.path == act.path;
    if (rec.type == "WRITE") return rec.data == act.data;
    return true;
}

std::string readMemory(pid_t pid, unsigned long addr, size_t len) {
    std::string out;
    while (out.size() < len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + out.size(), nullptr);
        if (errno != 0) break;
        size_t chunk = std::min(sizeof(long), len - out.size());
        out.append(reinterpret_cast<char*>(&word), chunk);
    }
    return out;
}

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

void writeMemory(pid_t pid, unsigned long addr, const std::string& data) {
    size_t done = 0;
    while (done < data.size()) {
        size_t chunk = std::min(sizeof(long), data.size() - done);
        long word = 0;
        if (chunk < sizeof(long)) {
            errno = 0;
            word = ptrace(PTRACE_PEEKDATA, pid, addr + done, nullptr);
            if (errno != 0) return;
        }
        memcpy(&word, data.data() + done, chunk);
        if (ptrace(PTRACE_POKEDATA, pid, addr + done, reinterpret_cast<void*>(word)) == -1) return;
        done += chunk;
    }
}

void printHelp() {
    std::cout <<
        "Chronicle - a record and replay debugger for Linux\n"
        "\n"
        "Usage:\n"
        "  ./watcher17 record <program> [-f file]   Record a run of the program\n"
        "  ./watcher17 replay <program> [-f file]   Replay a recorded run\n"
        "  ./watcher17 --help                       Show this message\n"
        "\n"
        "Options:\n"
        "  -f, --file <name>   Recording file to use (default: chronicle17.rec)\n"
        "\n"
        "Examples:\n"
        "  ./watcher17 record ./dice -f dice.rec\n"
        "  ./watcher17 replay ./dice -f dice.rec\n"
        "\n"
        "Exit codes:\n"
        "  0 = success, 1 = usage or file error, 2 = divergence found\n";
}

int main(int argc, char* argv[]) {
    // ---------- 1. Read the command line ----------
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
    bool replay = (mode == "replay");
    const char* program = argv[2];
    std::string recFile = "chronicle17.rec";

    for (int i = 3; i < argc; i++) {
        std::string a = argv[i];
        if ((a == "-f" || a == "--file") && i + 1 < argc) {
            recFile = argv[++i];
        } else {
            std::cerr << "Error: unknown or incomplete option '" << a << "'.\n\n";
            printHelp();
            return 1;
        }
    }

    // ---------- 2. Check the program can run ----------
    if (access(program, X_OK) != 0) {
        std::cerr << "Error: cannot run '" << program << "': " << strerror(errno) << "\n";
        std::cerr << "Hint: did you compile it, and did you write ./ before the name?\n";
        return 1;
    }

    // ---------- 3. Open the notebook ----------
    std::vector<Event> events;
    std::ofstream rec;

    if (replay) {
        std::ifstream in(recFile);
        if (!in) {
            std::cerr << "Error: recording '" << recFile << "' not found. Record first.\n";
            return 1;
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
            std::cerr << "Error: recording '" << recFile << "' is empty. Record again.\n";
            return 1;
        }
        std::cout << "Loaded " << events.size() << " events from " << recFile
                  << ". Starting replay...\n" << std::endl;
    } else {
        rec.open(recFile);
        if (!rec) {
            std::cerr << "Error: cannot write to '" << recFile << "'.\n";
            return 1;
        }
        std::cout << "Recording " << program << " into " << recFile << "...\n" << std::endl;
    }

    // ---------- 4. Start the cook ----------
    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        execl(program, program, nullptr);
        perror("exec failed");
        _exit(127);
    }

    int status;
    waitpid(pid, &status, 0);
    bool entering = true;
    bool cancelled = false;
    long current = 0;
    long args[3] = {};
    std::string path, captured;
    std::set<long> userFds;
    size_t next = 0;
    int matches = 0;
    int recorded = 0;
    bool diverged = false;
    bool exited = false, signaled = false;
    int exitCode = 0, sig = 0;
    std::string report;
    std::vector<std::string> history;

    while (true) {
        ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr);
        waitpid(pid, &status, 0);
        if (WIFEXITED(status))   { exited = true;   exitCode = WEXITSTATUS(status); break; }
        if (WIFSIGNALED(status)) { signaled = true; sig = WTERMSIG(status);         break; }

        user_regs_struct regs;
        ptrace(PTRACE_GETREGS, pid, nullptr, &regs);

        if (entering) {
            current = regs.orig_rax;
            args[0] = regs.rdi;
            args[1] = regs.rsi;
            args[2] = regs.rdx;
            cancelled = false;
            std::string type = typeOf(current);

            if (current == 257) path = readString(pid, args[1]);
            if (current == 1) captured = readMemory(pid, args[1], std::min<size_t>(args[2], MAX_BYTES));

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
                regs.orig_rax = -1;
                ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                cancelled = true;
            }
        } else {
            std::string type = typeOf(current);
            long result = (long)regs.rax;
            bool tracked = !type.empty();
            if (current == 3 && !userFds.count(args[0])) tracked = false;
            bool userPath = (!path.empty() && path[0] != '/');

            if (!replay && tracked) {
                // RECORD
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
                Event actual;
                actual.type = type;
                actual.fd = (current == 0 || current == 1 || current == 3) ? args[0] : 0;
                actual.result = result;
                actual.path = path;
                actual.data = (current == 1) ? captured : "";

                if (next >= events.size()) {
                    diverged = true;
                    report = "  Recording expected: (nothing, the notebook has no more events)\n"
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

        if (diverged) break;
        entering = !entering;
    }

    if (diverged) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }

    // ---------- 5. Final report ----------
    std::string how;
    if (exited)        how = "program exited with code " + std::to_string(exitCode);
    else if (signaled) how = "program was killed by signal " + std::to_string(sig);

    if (!replay) {
        std::cout << "\nRecorded " << recorded << " events to " << recFile;
        if (!how.empty()) std::cout << " (" << how << ")";
        std::cout << std::endl;
        return 0;
    }

    if (!diverged && next < events.size()) {
        diverged = true;
        report = "  Recording expected: " + describeEvent(events[next]) + "\n"
                 "  Program did:        (finished without doing it)\n";
    }

    if (diverged) {
        std::cout << "\n==================================================" << std::endl;
        std::cout << "DIVERGENCE at event #" << next << std::endl;
        std::cout << report;
        if (!history.empty()) {
            std::cout << "\n  Last events that matched:" << std::endl;
            for (auto& h : history) std::cout << "    " << h << std::endl;
        }
        std::cout << "==================================================" << std::endl;
        std::cout << matches << " of " << events.size() << " events matched before the replay stopped." << std::endl;
        return 2;
    }

    std::cout << "\nReplay finished: all " << matches << " events matched, no divergence";
    if (!how.empty()) std::cout << " (" << how << ")";
    std::cout << "." << std::endl;
    return 0;
}
