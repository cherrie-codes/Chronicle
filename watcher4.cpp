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
        while (true) {
            ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr);
            waitpid(pid, &status, 0);
            if (WIFEXITED(status)) break;
            if (entering) {
                user_regs_struct regs;
                ptrace(PTRACE_GETREGS, pid, nullptr, &regs);
                long num = regs.orig_rax;
                if (names.count(num)) {
                    std::cout << names[num] << std::endl;
                } else {
                    std::cout << "unknown(" << num << ")" << std::endl;
                }
            }
            entering = !entering;
        }
    }
}
