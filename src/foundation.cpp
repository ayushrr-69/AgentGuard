#include "agentguard/foundation.hpp"

namespace agentguard {

std::string_view foundation_version() noexcept {
    return "0.1.0";
}

long compiled_cpp_standard() noexcept {
#if defined(_MSVC_LANG)
    return _MSVC_LANG;
#else
    return __cplusplus;
#endif
}

}  // namespace agentguard
