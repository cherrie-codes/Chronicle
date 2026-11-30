#include <iostream>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>

int main() {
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
                std::cout << "syscall number: " << regs.orig_rax << std::endl;
            }
            entering = !entering;
        }
    }
}
