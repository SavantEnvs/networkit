// libFuzzer harness: EdgeListReader::read (edge lists); byte 0 picks separator/firstNode/continuous/directed
#include <exception>
#include "nk_fuzz_common.hpp"
#include <networkit/io/EdgeListReader.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;
    const uint8_t sel = data[0];
    static const char seps[4] = {' ', '\t', ',', ';'};
    const char sep = seps[sel & 3];
    const NetworKit::node first = (sel >> 2) & 1;
    const bool continuous = (sel >> 3) & 1;
    const bool directed = (sel >> 4) & 1;
    nkfuzz::TempFile f(data + 1, size - 1);
    try {
        NetworKit::Graph G =
            NetworKit::EdgeListReader(sep, first, "#", continuous, directed).read(f.path());
        (void)G.numberOfEdges();
    } catch (const std::exception &) {
    }
    return 0;
}
