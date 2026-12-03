#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdio>

// One line of the notebook, loaded into memory
struct Event {
    std::string type;    // OPEN, READ or WRITE
    long fd = 0;         // for OPEN this is the ticket number we got back
    long result = 0;     // how many bytes
    std::string path;    // only used by OPEN
    std::string data;    // the real bytes
};

// Turn hex text back into real bytes: "4869" -> "Hi"
std::string fromHex(const std::string& hex) {
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out += (char)std::stoi(hex.substr(i, 2), nullptr, 16);
    return out;
}

// Make invisible characters visible
std::string escape(const std::string& s) {
    std::string r;
    for (unsigned char c : s) {
        if (c == '\n') r += "\\n";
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
    std::ifstream rec("chronicle.rec");
    if (!rec) {
        std::cout << "Could not open chronicle.rec. Run ./watcher10 first." << std::endl;
        return 1;
    }

    std::vector<Event> events;
    std::string line;
    while (std::getline(rec, line)) {
        std::istringstream in(line);
        Event e;
        in >> e.type;
        if (e.type == "OPEN") {
            in >> e.fd >> std::ws;
            std::getline(in, e.path);
        } else {
            std::string hex;
            in >> e.fd >> e.result >> hex;
            e.data = fromHex(hex);
        }
        events.push_back(e);
    }

    std::cout << "Loaded " << events.size() << " events\n" << std::endl;

    for (size_t i = 0; i < events.size(); i++) {
        const Event& e = events[i];
        std::cout << "#" << i << " " << e.type;
        if (e.type == "OPEN") {
            std::cout << " ticket=" << e.fd << " file=" << e.path;
        } else {
            std::cout << " fd=" << e.fd << " bytes=" << e.result;
            bool ok = ((long)e.data.size() == e.result);
            std::cout << " check=" << (ok ? "OK" : "MISMATCH");
            std::cout << " preview=\"" << escape(e.data.substr(0, 16)) << "\"";
        }
        std::cout << std::endl;
    }
}
