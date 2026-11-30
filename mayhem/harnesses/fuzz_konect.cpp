// libFuzzer harness: KONECTGraphReader::read (KONECT out.* format); byte 0 picks remapNodes/multi-edge handling
#include <exception>
#include "nk_fuzz_common.hpp"
#include <networkit/io/KONECTGraphReader.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;
    const uint8_t sel = data[0];
    const bool remap = sel & 1;
    const auto handling = static_cast<NetworKit::GraphReaderOptions::MultipleEdgesHandling>((sel >> 1) % 3);
    nkfuzz::TempFile f(data + 1, size - 1);
    try {
        NetworKit::Graph G = NetworKit::KONECTGraphReader(remap, handling).read(f.path());
        (void)G.numberOfEdges();
    } catch (const std::exception &) {
    }
    return 0;
}
