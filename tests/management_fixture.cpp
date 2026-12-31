// Synthetic test fixture only. Never linked into the management service.
#include "agentguard/storage.hpp"
#include "security.hpp"
#include <iostream>
#include <array>
int main(int argc, char** argv) {
    if (argc != 2 || sodium_init() < 0) return 1;
    try {
        agentguard::storage::Store store(argv[1]);
        auto tx = store.begin();
        tx.put_state("synthetic.secret","synthetic-private-payload");
        for (int i=0; i<130; ++i)
            tx.append_audit({"00112233445566778899aabbccddeeff",
                agentguard::storage::AuditKind::decision,agentguard::storage::AuditOutcome::allowed,123+i});
        tx.commit();
        std::array<char,crypto_pwhash_STRBYTES> hash{};
        constexpr char password[] = "synthetic-test-password";
        if (crypto_pwhash_str_alg(hash.data(),password,sizeof(password)-1,2,65536ULL*1024,
            crypto_pwhash_ALG_ARGON2ID13) != 0) return 2;
        std::cout << hash.data();
        sodium_memzero(hash.data(),hash.size());
        return 0;
    } catch (...) { return 3; }
}
