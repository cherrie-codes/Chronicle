#include <iostream>
#include <fstream>
#include <string>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>

// Read 'len' bytes from the child's memory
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

// Read a text string (like a file name) until its end marker '\0'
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

// Make invisible characters visible
std::string escape(const std::string& s) {
    std::string r;
    for (unsigned char c : s) {
        if (c == '\n') r += "\\n";
        else if (c == '\t') r += "\\t";
        else if (c >= 32 && c < 127) r += (char)c;
        else {
            char buf[8];
            snprintf(buf, sizeof(buf), "\\x%02x", c);
            r += buf;
        }
    }
    return r;
}

int main() {
    std::ofstream logFile("chronicle.log");  // our notebook on disk

    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        execl("./hello", "./hello", nullptr);
    } else {
        int status;
        waitpid(pid, &status, 0);
        bool entering = true;
        long current = 0;
        long args[3] = {};
        std::string captured;
        std::string path;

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

                if (current == 257)          // openat: read the file name
                    path = readString(pid, args[1]);
                if (current == 1)            // write: read the text
                    captured = readMemory(pid, args[1], std::min<size_t>(args[2], 256));
            } else {
                long result = (long)regs.rax;
                std::string line;

                if (current == 257) {
                    line = "openat(\"" + path + "\") = " + std::to_string(result);
                    if (result < 0) line += "  (failed)";
                }
                else if (current == 0) {
                    line = "read(fd " + std::to_string(args[0]) + ", "
                         + std::to_string(result) + " bytes)";
                    if (result > 0) {
                        captured = readMemory(pid, args[1], std::min<size_t>(result, 16));
                        line += " = \"" + escape(captured) + "\"";
                    }
                }
                else if (current == 1) {
                    line = "write(fd " + std::to_string(args[0]) + ", "
                         + std::to_string(result) + " bytes) = \""
                         + escape(captured) + "\"";
                }

                if (!line.empty()) {         // only print the interesting ones
                    std::cout << line << std::endl;
                    logFile << line << "\n";
                }
            }
            entering = !entering;
        }
    }
}
