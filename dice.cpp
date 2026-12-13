#include <iostream>
#include <ctime>
#include <unistd.h>
#include <sys/syscall.h>

int main() {
    // 1. Roll a dice using real randomness from the OS
    unsigned char dice;
    syscall(SYS_getrandom, &dice, 1, 0);
    int roll = dice % 6 + 1;

    // 2. Ask the OS for the current time
    struct timespec ts;
    syscall(SYS_clock_gettime, CLOCK_REALTIME, &ts);

    // 3. Ask the OS for our process ID
    long pid = syscall(SYS_getpid);

    std::cout << "Dice roll: " << roll << "\n";
    std::cout << "Time (seconds): " << ts.tv_sec << "\n";
    std::cout << "Process ID: " << pid << "\n";
    std::cout << std::flush;
}
