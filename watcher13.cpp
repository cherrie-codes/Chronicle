#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>

struct Event {
    std::string type;    // OPEN, READ or WRITE
    long fd = 0;
    long result = 0;
    std::string path;
    std::string data;
};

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

int main() {
    // 1. Load the notebook
    std::ifstream rec("chronicle.rec");
    if (!rec) {
        std::cout << "Could not open chronicle.rec. Run ./watcher10 first." << std::endl;
        return 1;
    }
    std::vector<Event> events;
    std::string line;
    while (std::getline(rec, line)) {
        std::istringstream in(line);
        Event e;
        in >> e.type;
        if (e.type == "OPEN") {
            in >> e.fd >> std::ws;
            std::getline(in, e.path);
            e.result = e.fd;
        } else {
            std::string hex;
            in >> e.fd >> e.result >> hex;
            e.data = fromHex(hex);
        }
        events.push_back(e);
    }
    std::cout << "Loaded " << events.size() << " events. Starting replay...\n" << std::endl;

    // 2. Run the cook again
    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        execl("./hello", "./hello", nullptr);
        return 1;
    }

    int status;
    waitpid(pid, &status, 0);
    bool entering = true;
    bool skipped = false;     // did we cancel the real syscall?
    long current = 0;
    long args[3] = {};
    std::string path, captured;
    size_t next = 0;
    int matches = 0, diffs = 0, skippedCount = 0;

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
            skipped = false;

            if (current == 257) path = readString(pid, args[1]);
            if (current == 1) captured = readMemory(pid, args[1], std::min<size_t>(args[2], 1 << 20));

            // NEW: cancel the real read before the kernel does it
            if (current == 0 && next < events.size() && events[next].type == "READ") {
                regs.orig_rax = -1;   // -1 is not a real syscall number
                ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
                skipped = true;
            }
        } else if (current == 257 || current == 0 || current == 1) {
            std::string expected = (current == 257) ? "OPEN" : (current == 0) ? "READ" : "WRITE";

            if (next >= events.size()) {
                std::cout << "DIFFERENT: cook made an extra " << expected << " not in the notebook" << std::endl;
                diffs++;
            } else {
                Event& e = events[next++];
                long result = (long)regs.rax;

                if (e.type != expected) {
                    std::cout << "DIFFERENT: notebook says " << e.type << " but cook did " << expected << std::endl;
                    diffs++;
                }
                else if (current == 257) {
                    bool ok = (path == e.path);
                    std::cout << "OPEN  " << path << " -> " << (ok ? "MATCH" : "DIFFERENT") << std::endl;
                    ok ? matches++ : diffs++;
                }
                else if (current == 0) {
                    // Give the cook the saved bytes and the saved answer
                    if (e.result > 0) writeMemory(pid, args[1], e.data);
                    regs.rax = e.result;
                    ptrace(PTRACE_SETREGS, pid, nullptr, &regs);

                    if (skipped) {
                        skippedCount++;
                        std::cout << "READ  fd " << args[0] << " -> real read SKIPPED (kernel said "
                                  << result << "), injected " << e.result << " saved bytes" << std::endl;
                    } else {
                        std::cout << "READ  fd " << args[0] << " -> real read ran, replaced with "
                                  << e.result << " saved bytes" << std::endl;
                    }
                    matches++;
                }
                else if (current == 1) {
                    bool ok = (captured == e.data);
                    std::cout << "WRITE fd " << args[0] << " " << result << " bytes -> "
                              << (ok ? "MATCH" : "DIFFERENT") << std::endl;
                    ok ? matches++ : diffs++;
                }
            }
        }
        entering = !entering;
    }

    std::cout << "\nReplay finished: " << matches << " matched, " << diffs
              << " different, " << next << "/" << events.size()
              << " notebook entries used, " << skippedCount
              << " real reads skipped" << std::endl;
}
