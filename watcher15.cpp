#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <set>
#include <algorithm>
#include <cerrno>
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

// Which syscalls do we track? Returns its notebook name, or "" to ignore it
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

int main(int argc, char* argv[]) {
    if (argc < 3 || (std::string(argv[1]) != "record" && std::string(argv[1]) != "replay")) {
        std::cout << "Usage: ./watcher15 record ./program" << std::endl;
        std::cout << "       ./watcher15 replay ./program" << std::endl;
        return 1;
    }
    bool replay = (std::string(argv[1]) == "replay");
    const char* program = argv[2];

    std::vector<Event> events;
    std::ofstream rec;

    if (replay) {
        std::ifstream in("chronicle15.rec");
        if (!in) {
            std::cout << "No chronicle15.rec found. Record first." << std::endl;
            return 1;
        }
        std::string line;
        while (std::getline(in, line)) {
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
        std::cout << "Loaded " << events.size() << " events. Starting replay...\n" << std::endl;
    } else {
        rec.open("chronicle15.rec");
        std::cout << "Recording...\n" << std::endl;
    }

    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        execl(program, program, nullptr);
        return 1;
    }

    int status;
    waitpid(pid, &status, 0);
    bool entering = true;
    bool cancelled = false;        // did we cancel the real syscall?
    long current = 0;
    long args[3] = {};
    std::string path, captured;
    std::set<long> userFds;        // file numbers of the program's OWN files
    size_t next = 0;
    int matches = 0, diffs = 0;

    while (true) {
        ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr);
        waitpid(pid, &status, 0);
        if (WIFEXITED(status)) break;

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
                regs.orig_rax = -1;
                ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                cancelled = true;
            }
        } else {
            std::string type = typeOf(current);
            long result = (long)regs.rax;
            bool tracked = !type.empty();
            if (current == 3 && !userFds.count(args[0])) tracked = false;  // ignore library closes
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
                std::cout << "[recorded] " << type << " result=" << result << std::endl;
            }
            else if (replay && tracked) {
                if (next >= events.size()) {
                    std::cout << "DIFFERENT: extra " << type << " not in the notebook" << std::endl;
                    diffs++;
                } else {
                    Event& e = events[next++];
                    if (e.type != type) {
                        std::cout << "DIFFERENT: notebook says " << e.type << " but cook did " << type << std::endl;
                        diffs++;
                    }
                    else if (current == 257) {
                        bool ok = (path == e.path);
                        if (cancelled) {
                            regs.rax = e.result;
                            ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                            userFds.insert(e.result);
                            std::cout << "OPEN  " << path << " -> real open SKIPPED, gave saved ticket "
                                      << e.result << std::endl;
                        } else {
                            std::cout << "OPEN  " << path << " -> " << (ok ? "MATCH" : "DIFFERENT") << std::endl;
                        }
                        ok ? matches++ : diffs++;
                    }
                    else if (current == 1) {
                        bool ok = (captured == e.data);
                        std::cout << "WRITE fd " << args[0] << " " << result << " bytes -> "
                                  << (ok ? "MATCH" : "DIFFERENT") << std::endl;
                        ok ? matches++ : diffs++;
                    }
                    else if (current == 3) {
                        regs.rax = e.result;
                        ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                        userFds.erase(args[0]);
                        std::cout << "CLOSE fd " << args[0] << " -> real close SKIPPED, gave saved result "
                                  << e.result << std::endl;
                        matches++;
                    }
                    else {
                        // READ, GETRANDOM, CLOCK, GETPID: hand the cook the saved answer
                        if (!e.data.empty())
                            writeMemory(pid, (current == 318) ? args[0] : args[1], e.data);
                        regs.rax = e.result;
                        ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                        std::cout << type << " -> real call SKIPPED, injected saved result "
                                  << e.result << " (" << e.data.size() << " saved bytes)" << std::endl;
                        matches++;
                    }
                }
            }
        }
        entering = !entering;
    }

    if (replay) {
        std::cout << "\nReplay finished: " << matches << " matched, " << diffs
                  << " different, " << next << "/" << events.size()
                  << " notebook entries used" << std::endl;
    } else {
        std::cout << "\nRecording saved to chronicle15.rec" << std::endl;
    }
}
