#include "agentguard/foundation.hpp"

#include <gtest/gtest.h>
#include <span>
#include <type_traits>

TEST(FoundationBuild, LinkedLibraryReportsVersion) {
    EXPECT_EQ(agentguard::foundation_version(), "0.1.0");
}

TEST(FoundationBuild, LibraryAndTestsUseCpp20) {
    static_assert(std::is_same_v<decltype(std::span<int>{}.size()), std::size_t>);
    EXPECT_GE(agentguard::compiled_cpp_standard(), 202002L);
}
