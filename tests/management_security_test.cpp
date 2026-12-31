#include "security.hpp"
#include <gtest/gtest.h>
#include <array>
using namespace agentguard::management::web;
TEST(ManagementSecurity, StrictJsonAndVerifierBounds) {
    EXPECT_THROW(parse_bounded(R"({"a":{"b":1,"b":2}})",100),std::exception);
    EXPECT_THROW(parse_bounded(R"({"a":1,"a":2})",100),std::exception);
    EXPECT_THROW(parse_bounded(std::string(101,' '),100),std::exception);
    EXPECT_THROW(parse_bounded(std::string(20,'[')+"0"+std::string(20,']'),100),std::exception);
    EXPECT_TRUE(parse_bounded(R"({"a":{"b":1},"c":{"b":2}})",100).is_object());
    EXPECT_FALSE(Authority::verifier_valid("$argon2id$v=19$m=999999999,t=2,p=1$x"));
}
TEST(ManagementSecurity, ExpiryRotationAndCursorBinding) {
    ASSERT_GE(sodium_init(),0);
    std::array<char,crypto_pwhash_STRBYTES> hash{};
    ASSERT_EQ(crypto_pwhash_str_alg(hash.data(),"synthetic",9,2,65536ULL*1024,
                                  crypto_pwhash_ALG_ARGON2ID13),0);
    std::int64_t t = 1000;
    Authority authority({Operator{"operator",hash.data(),{true,false,false,false}}},[&]{return t;});
    auto pre = authority.prelogin();
    auto login = authority.login(pre.token,pre.csrf,"operator","synthetic","local",{});
    ASSERT_TRUE(login);
    EXPECT_FALSE(authority.login(pre.token,pre.csrf,"operator","synthetic","local",{}));
    ASSERT_TRUE(authority.authenticate(login->token));
    auto sealed = authority.seal(login->token,"cursor");
    EXPECT_EQ(authority.unseal(login->token,sealed),std::optional<std::string>("cursor"));
    EXPECT_FALSE(authority.unseal(random_token(),sealed));
    EXPECT_FALSE(authority.logout(login->token,random_token()));
    t += 14*60*1000;
    auto rotated = authority.rotate(login->token,login->csrf);
    ASSERT_TRUE(rotated);
    EXPECT_FALSE(authority.authenticate(login->token));
    for (int i=0; i<46; ++i) {
        t += 10*60*1000;
        ASSERT_TRUE(authority.authenticate(rotated->token));
    }
    t += 6*60*1000;
    EXPECT_FALSE(authority.authenticate(rotated->token)); // absolute eight hours
    auto next_pre = authority.prelogin();
    auto next = authority.login(next_pre.token,next_pre.csrf,"operator","synthetic","local",{});
    ASSERT_TRUE(next);
    t += 15*60*1000;
    EXPECT_FALSE(authority.authenticate(next->token));
}
TEST(ManagementSecurity, PreloginCapacityAndExpiry) {
    ASSERT_GE(sodium_init(),0);
    std::int64_t t=100;
    Authority a({},[&]{return t;});
    for (int i=0;i<128;++i) EXPECT_FALSE(a.prelogin().token.empty());
    EXPECT_TRUE(a.prelogin().token.empty());
    t += 120000;
    EXPECT_FALSE(a.prelogin().token.empty());
}
TEST(ManagementSecurity, SessionCapacityAndRevocation) {
    ASSERT_GE(sodium_init(),0);
    std::array<char,crypto_pwhash_STRBYTES> hash{};
    ASSERT_EQ(crypto_pwhash_str_alg(hash.data(),"synthetic",9,2,65536ULL*1024,
                                  crypto_pwhash_ALG_ARGON2ID13),0);
    Authority a({Operator{"operator",hash.data(),{}}},{},2);
    auto login = [&] {
        auto p = a.prelogin();
        return a.login(p.token,p.csrf,"operator","synthetic","local",{});
    };
    auto first = login(), second = login();
    ASSERT_TRUE(first && second);
    EXPECT_FALSE(login());
    EXPECT_TRUE(a.logout(first->token,first->csrf));
    EXPECT_TRUE(login());
    EXPECT_FALSE(a.authenticate(first->token));
}
TEST(ManagementSecurity, RotationPreservesQuotaAndRevocationBypassesIt) {
    ASSERT_GE(sodium_init(),0);
    std::array<char,crypto_pwhash_STRBYTES> hash{};
    ASSERT_EQ(crypto_pwhash_str_alg(hash.data(),"synthetic",9,2,65536ULL*1024,
                                  crypto_pwhash_ALG_ARGON2ID13),0);
    std::int64_t t=100;
    Authority a({Operator{"operator",hash.data(),{}}},[&]{return t;});
    auto pre=a.prelogin();
    auto session=a.login(pre.token,pre.csrf,"operator","synthetic","local",{});
    ASSERT_TRUE(session);
    for (int i=0;i<59;++i) ASSERT_TRUE(a.authenticate(session->token));
    auto rotated=a.rotate(session->token,session->csrf);
    ASSERT_TRUE(rotated);
    EXPECT_EQ(a.restore_csrf(rotated->token),std::optional<std::string>(rotated->csrf));
    EXPECT_FALSE(a.restore_csrf(session->token));
    ASSERT_TRUE(a.authenticate(rotated->token));
    bool limited=false, expired=false;
    EXPECT_FALSE(a.authenticate(rotated->token,&limited,&expired));
    EXPECT_TRUE(limited);
    EXPECT_FALSE(expired);
    EXPECT_TRUE(a.authenticate(rotated->token,nullptr,nullptr,true));
    EXPECT_FALSE(a.logout(rotated->token,"bad"));
    EXPECT_TRUE(a.logout(rotated->token,rotated->csrf));
    EXPECT_FALSE(a.restore_csrf(rotated->token));
}
TEST(ManagementSecurity, CooldownAndExpiryAreBounded) {
    ASSERT_GE(sodium_init(),0);
    std::int64_t t=100;
    Authority a({},[&]{return t;});
    for (int i=0;i<5;++i) {
        auto p=a.prelogin();
        bool limited=false;
        EXPECT_FALSE(a.login(p.token,p.csrf,"unknown","wrong","local",{},&limited));
        EXPECT_FALSE(limited);
    }
    t+=60001;
    auto p=a.prelogin();
    bool limited=false;
    EXPECT_FALSE(a.login(p.token,p.csrf,"unknown","wrong","local",{},&limited));
    EXPECT_TRUE(limited);
    t+=900000;
    p=a.prelogin(); limited=false;
    EXPECT_FALSE(a.login(p.token,p.csrf,"unknown","wrong","local",{},&limited));
    EXPECT_FALSE(limited);
}
