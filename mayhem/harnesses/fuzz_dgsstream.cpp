// libFuzzer harness: DGSStreamParser::getStream (DGS dynamic graph stream); byte 0 picks mapped
#include <exception>
#include "nk_fuzz_common.hpp"
#include <vector>
#include <networkit/dynamics/DGSStreamParser.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;
    const bool mapped = data[0] & 1;
    nkfuzz::TempFile f(data + 1, size - 1);
    try {
        NetworKit::DGSStreamParser parser(f.path(), mapped, 0);
        std::vector<NetworKit::GraphEvent> stream = parser.getStream();
        (void)stream.size();
    } catch (const std::exception &) {
    }
    return 0;
}
