#include <iostream>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/ptrace.h>

int main() {
    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        execl("./hello", "./hello", nullptr);
    } else {
        int status;
        waitpid(pid, &status, 0);
        int count = 0;
        while (true) {
            ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr);
            waitpid(pid, &status, 0);
            if (WIFEXITED(status)) break;
            count++;
        }
        std::cout << "Stops: " << count << std::endl;
    }
}
