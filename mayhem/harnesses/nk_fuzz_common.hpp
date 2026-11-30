// Shared helpers for the NetworKit fuzz harnesses (mayhem/ layer, not upstream code).
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

#include <networkit/auxiliary/Log.hpp>
#include <networkit/auxiliary/Parallelism.hpp>

namespace nkfuzz {

// Process-global library settings, set once and never changed by an input:
// quiet logging (readers print INFO/WARN on every file) and one OpenMP thread (determinism).
inline void init() {
    Aux::Log::setLogLevel("QUIET");
    Aux::setNumberOfThreads(1);
}

// Writes the input to a fresh temp file under $TMPDIR (most NetworKit readers only take a path,
// several of them mmap it) and removes it when destroyed, so no state outlives one input.
class TempFile {
public:
    TempFile(const uint8_t *data, size_t size) {
        const char *dir = getenv("TMPDIR");
        path_ = std::string(dir && *dir ? dir : "/tmp") + "/nkfuzz-XXXXXX";
        int fd = mkstemp(path_.data());
        if (fd < 0) {
            perror("mkstemp");
            abort();
        }
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0) {
                perror("write");
                abort();
            }
            off += static_cast<size_t>(w);
        }
        close(fd);
    }
    ~TempFile() { unlink(path_.c_str()); }
    const std::string &path() const { return path_; }

private:
    std::string path_;
};

} // namespace nkfuzz

// Not shipped as Mayhem targets (no Mayhemfile): fuzz_metis, fuzz_konect, fuzz_nkbinary. Each one
// aborts on libFuzzer's first inputs on an upstream bug, so it cannot fuzz past it:
//   fuzz_metis    "\n"   METISParser::getHeader indexes tokens[0] of an empty header line
//   fuzz_konect   "\n"   KONECTGraphReader::read dereferences the mmap of an empty file
//   fuzz_nkbinary ""     NetworkitBinaryReader::readData memcpys the header from an empty buffer
// They are still built (with -standalone reproducers) so the crashes can be replayed; ship them
// as targets once upstream fixes these.
