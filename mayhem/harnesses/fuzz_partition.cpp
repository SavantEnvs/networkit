// libFuzzer harness: the partition file readers PartitionReader (text, one cluster id per line) and
// BinaryPartitionReader (fixed-width little-endian ids). Byte 0 selects the reader and the binary
// width; the rest is the file.
//
// Not reached here (and not shipped as their own targets): EdgeListPartitionReader and
// BinaryEdgeListPartitionReader. Upstream bugs make them die on nearly every input, so Mayhem's
// "fuzz 5 iterations" sanity check fails (run savantenvs/networkit/fuzz-partition/1):
//   EdgeListPartitionReader::read indexes split[1] of any line without the separator ("\n\n"
//     -> UBSan reference binding to null in std::vector::operator[]).
//   both readers call Partition::extend() once per id up to the file's node id (atoi() of "-1" or
//     a random 4/8-byte value), so a random input hangs/OOMs.
#include <exception>

#include "nk_fuzz_common.hpp"
#include <networkit/io/BinaryPartitionReader.hpp>
#include <networkit/io/PartitionReader.hpp>
#include <networkit/structures/Partition.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;
    const uint8_t sel = data[0];
    const uint8_t width = (sel & 4) ? 8 : 4; // the binary reader supports widths 4 and 8
    nkfuzz::TempFile f(data + 1, size - 1);
    try {
        NetworKit::Partition P;
        if (sel & 1)
            P = NetworKit::BinaryPartitionReader(width).read(f.path());
        else
            P = NetworKit::PartitionReader().read(f.path());
        (void)P.numberOfSubsets();
    } catch (const std::exception &) {
    }
    return 0;
}
