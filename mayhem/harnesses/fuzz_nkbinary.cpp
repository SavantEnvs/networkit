// libFuzzer harness: NetworkitBinaryReader::readFromBuffer (NetworKit binary graph format, .nkbg)
#include <exception>
#include "nk_fuzz_common.hpp"
#include <vector>
#include <networkit/io/NetworkitBinaryReader.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    std::vector<uint8_t> buf(data, data + size);
    try {
        NetworKit::Graph G = NetworKit::NetworkitBinaryReader().readFromBuffer(buf);
        (void)G.numberOfEdges();
    } catch (const std::exception &) {
    }
    return 0;
}
