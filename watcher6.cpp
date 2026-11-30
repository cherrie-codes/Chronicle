#include <iostream>
#include <map>
#include <string>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>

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
            } else {
                if (names.count(current)) std::cout << names[current];
                else std::cout << "unknown(" << current << ")";

                std::cout << std::hex << "(0x" << args[0]
                          << ", 0x" << args[1]
                          << ", 0x" << args[2] << ")"
                          << std::dec << " = " << (long)regs.rax
                          << std::endl;
            }
            entering = !entering;
        }
    }
}
