cat > README.md << 'EOF'
# Chronicle

A record and replay debugger for Linux (x86-64) , built in C++ with ptrace.

## What it does
- **Record**: runs a program and saves the kernel's answers (file reads, random numbers, time, process ID)
- **Replay**: reruns the program, cancels those real syscalls, and feeds it the saved answers. The program behaves the same even if files change or disappear
- **Divergence report**: stops at the first point where the replay differs from the recording, hence shows divergence.

## Build
    g++ -Wall -o chronicle chronicle.cpp

## Use
    ./chronicle record ./program -f run.rec
    ./chronicle replay ./program -f run.rec
    ./chronicle --help

Exit codes: 0 = success, 1 = usage error, 2 = divergence found.

## Limitations
- x86-64 Linux only.
- Single process, no threads
- Tracks open, close, read, write, getrandom, clock_gettime, getpid
- Programs run without command line arguments
- Only files with relative paths are virtualized
- Not a replacement for rr
