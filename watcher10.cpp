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

const size_t MAX_BYTES = 1 << 20;  // save up to 1 MB per read/write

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

// Turn bytes into hex text, e.g. "Hi" -> "4869"
std::string toHex(const std::string& s) {
    std::string r;
    char buf[4];
    for (unsigned char c : s) {
        snprintf(buf, sizeof(buf), "%02x", c);
        r += buf;
    }
    return r;
}

int main() {
    std::ofstream rec("chronicle.rec");  // the replay-ready notebook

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
        std::string captured, path;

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

                if (current == 257) path = readString(pid, args[1]);
                if (current == 1)
                    captured = readMemory(pid, args[1], std::min<size_t>(args[2], MAX_BYTES));
            } else {
                long result = (long)regs.rax;

                if (current == 257) {
                    std::cout << "openat(\"" << path << "\") = " << result << std::endl;
                    rec << "OPEN " << result << " " << path << "\n";
                }
                else if (current == 0) {
                    std::string data;
                    if (result > 0)
                        data = readMemory(pid, args[1], std::min<size_t>(result, MAX_BYTES));
                    std::cout << "read(fd " << args[0] << ") = " << result << " bytes" << std::endl;
                    rec << "READ " << args[0] << " " << result << " " << toHex(data) << "\n";
                }
                else if (current == 1) {
                    std::cout << "write(fd " << args[0] << ") = " << result << " bytes" << std::endl;
                    rec << "WRITE " << args[0] << " " << result << " " << toHex(captured) << "\n";
                }
            }
            entering = !entering;
        }
    }
}
