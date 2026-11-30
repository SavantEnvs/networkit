// libFuzzer harness: the cover file readers (CoverReader, EdgeListCoverReader,
// SNAPEdgeListPartitionReader) against a fixed 64-node graph. Byte 0 selects the reader.
#include <exception>
#include <unordered_map>

#include "nk_fuzz_common.hpp"
#include <networkit/graph/Graph.hpp>
#include <networkit/io/CoverReader.hpp>
#include <networkit/io/EdgeListCoverReader.hpp>
#include <networkit/io/SNAPEdgeListPartitionReader.hpp>
#include <networkit/structures/Cover.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;
    const uint8_t sel = data[0];
    nkfuzz::TempFile f(data + 1, size - 1);
    try {
        NetworKit::Graph G(64); // fresh per input: the readers size the cover by G
        NetworKit::Cover C;
        switch (sel % 3) {
        case 0:
            C = NetworKit::CoverReader().read(f.path(), G);
            break;
        case 1:
            C = NetworKit::EdgeListCoverReader((sel >> 2) & 1).read(f.path(), G);
            break;
        default: {
            std::unordered_map<NetworKit::node, NetworKit::node> ids;
            C = NetworKit::SNAPEdgeListPartitionReader().read(f.path(), ids, G);
            break;
        }
        }
        (void)C.numberOfSubsets();
    } catch (const std::exception &) {
    }
    return 0;
}
