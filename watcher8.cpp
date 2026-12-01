#include <iostream>
#include <map>
#include <string>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>

// Read 'len' bytes from the child's memory, starting at 'addr'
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

// Make invisible characters visible: \n, \t, and \xNN for unprintable bytes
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
    std::map<long, std::string> names = {
        {0, "read"}, {1, "write"}, {3, "close"}, {5, "fstat"},
        {9, "mmap"}, {10, "mprotect"}, {11, "munmap"}, {12, "brk"},
        {17, "pread64"}, {21, "access"}, {59, "execve"},
        {158, "arch_prctl"}, {202, "futex"}, {218, "set_tid_address"},
        {231, "exit_group"}, {257, "openat"}, {273, "set_robust_list"},
        {302, "prlimit64"}, {318, "getrandom"}, {334, "rseq"}
    };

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
        bool hasData = false;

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
                hasData = false;

                // write: the text already exists, so grab it now
                if (current == 1) {
                    size_t len = std::min<size_t>(args[2], 256);
                    captured = readMemory(pid, args[1], len);
                    hasData = true;
                }
            } else {
                // read: the data only appears AFTER the call finishes
                long result = (long)regs.rax;
                if (current == 0 && result > 0) {
                    size_t len = std::min<size_t>(result, 16);
                    captured = readMemory(pid, args[1], len);
                    hasData = true;
                }

                if (names.count(current)) std::cout << names[current];
                else std::cout << "unknown(" << current << ")";

                std::cout << std::hex << "(0x" << args[0]
                          << ", 0x" << args[1]
                          << ", 0x" << args[2] << ")"
                          << std::dec << " = " << result;

                if (hasData)
                    std::cout << "   <- data: \"" << escape(captured) << "\"";

                std::cout << std::endl;
            }
            entering = !entering;
        }
    }
}
