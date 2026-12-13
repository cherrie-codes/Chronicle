#include <iostream>
#include <fcntl.h>
#include <unistd.h>

int main() {
    // 1. Open our own recipe card
    int fd = open("data.txt", O_RDONLY);
    if (fd < 0) {
        std::cout << "Could not open data.txt" << std::endl;
        return 1;
    }

    // 2. Read what's written on it
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n < 0) n = 0;
    buf[n] = '\0';

    // 3. Put the card back
    close(fd);

    // 4. Announce what it said
    std::cout << "File says: " << buf << std::flush;
}
