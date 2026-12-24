#include "test_harness.hpp"

#include "packetscribe/version.h"

#include <string>

PS_TEST(version_macro_non_empty) {
    PS_ASSERT_EQ(PACKETSCRIBE_VERSION_MAJOR, 1);
    PS_ASSERT_TRUE(std::string(PACKETSCRIBE_VERSION_STRING).size() >= 5u);
}

int main() {
    return ps_test::run_all();
}
