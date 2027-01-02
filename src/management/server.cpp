#define CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_HEADER_MAX_LENGTH 2048
#define CPPHTTPLIB_HEADER_MAX_COUNT 32
#define CPPHTTPLIB_REQUEST_URI_MAX_LENGTH 2048
#define CPPHTTPLIB_FORM_URL_ENCODED_PAYLOAD_MAX_LENGTH 16384
#include <httplib.h>
#include <openssl/ssl.h>
#include "security.hpp"
#ifdef AGENTGUARD_LAB
#include "lab.hpp"
#endif
#ifdef AGENTGUARD_SYNTHETIC_MANAGEMENT
#include "mutations.hpp"
#include <sys/stat.h>
#endif
#ifdef AGENTGUARD_DASHBOARD
#include "dashboard_assets.hpp"
#endif
#include <algorithm>
#include <charconv>
#include <iostream>
#include <limits>
#include <csignal>
#include <pthread.h>
#include <stdexcept>
#include <thread>

namespace {
using namespace agentguard::management;
using namespace agentguard::management::web;
using Request = httplib::Request;
using Response = httplib::Response;
#ifdef AGENTGUARD_SYNTHETIC_MANAGEMENT
constexpr std::size_t body_max = 400000;
#else
constexpr std::size_t body_max = 16384;
#endif
constexpr std::size_t response_max = 2*1024*1024;
constexpr const char* session_cookie = "__Host-agentguard";
constexpr const char* pre_cookie = "__Host-agentguard-pre";
void send(Response& res, int status, const Json& body) {
    auto text = body.dump();
    if (text.size() > response_max) {
        status = 503; text = R"({"error":"response_unavailable"})";
    }
    res.status = status;
    res.set_content(text, "application/json");
}
void error(Response& res, int status, const char* code) { send(res,status,Json{{"error",code}}); }
void set_cookie(Response& res, const char* name, const std::string& token, bool clear = false) {
    res.set_header("Set-Cookie",std::string(name)+"="+token+
        "; Path=/; Secure; HttpOnly; SameSite=Strict"+(clear ? "; Max-Age=0" : ""));
}
const char* availability(Availability a) {
    switch (a) {
    case Availability::available: return "available";
    case Availability::forbidden: return "forbidden";
    case Availability::invalid_query: return "invalid";
    case Availability::incompatible_schema: return "incompatible_schema";
    default: return "unavailable";
    }
}
template<class T> Json observation(const Observation<T>& o) {
    return {{"availability",availability(o.availability)},{"observed_ms",o.observed_ms}};
}
template<class T> void unavailable(Response& r, const Observation<T>& o) {
    if (o.availability == Availability::forbidden) error(r,403,"forbidden");
    else if (o.availability == Availability::invalid_query) error(r,400,"invalid_query");
    else send(r,503,Json{{"error","source_unavailable"},
                         {"availability",availability(o.availability)},{"observed_ms",o.observed_ms}});
}
Json permissions(Permissions p) {
    Json out = {{"audit.global.read",p.global_audit},{"approvals.global.read",p.global_approvals},
            {"budgets.global.read",p.global_budgets},{"policy.read",p.policy_read}};
#ifdef AGENTGUARD_SYNTHETIC_MANAGEMENT
    out["policy.publish"] = p.policy_publish;
    out["approval.decide"] = p.approval_decide;
#else
    out["policy.publish"] = false;
    out["approval.decide"] = false;
#endif
#ifdef AGENTGUARD_LAB
    out["approval.decide"] = p.approval_decide;
    out["lab.run"] = p.lab_run;
    out["lab.review"] = p.approval_decide && p.global_approvals;
#else
    out["lab.run"] = false;
    out["lab.review"] = false;
#endif
    return out;
}
// Keep the management executable independent of the writable Store library.
// Reader validates the enum pairs before returning an audit record.
struct Service {
    Authority authority;
#ifdef AGENTGUARD_LAB
    Lab lab;
#endif
    Reader reader;
#ifdef AGENTGUARD_SYNTHETIC_MANAGEMENT
    SyntheticMutations mutations;
#endif
    const std::string host, origin;
    Service(std::vector<Operator> ops, std::string db, int port)
      : authority(std::move(ops)),
#ifdef AGENTGUARD_LAB
        lab(authority,db),
#endif
        reader(db),
#ifdef AGENTGUARD_SYNTHETIC_MANAGEMENT
        mutations(authority,db),
#endif
        host("127.0.0.1:"+std::to_string(port)), origin("https://"+host) {}
    bool boundary(const Request& q) const {
        std::size_t header_bytes = 0;
        for (const auto& [name,value] : q.headers) {
            header_bytes += name.size()+value.size()+4;
            if (header_bytes > 8192) return false;
        }
        for (const auto* name : {"Host","Origin","Sec-Fetch-Site","Cookie","X-CSRF-Token",
                                  "Content-Length","Content-Type","Content-Encoding","Transfer-Encoding","Authorization",
                                  "X-AgentGuard-Request"}) {
            if (q.get_header_value_count(name) > 1) return false;
        }
        if (q.get_header_value("Host") != host || q.has_header("Transfer-Encoding") || q.has_header("Content-Encoding") ||
            q.has_header("Authorization") || q.has_header("Proxy-Authorization") ||
            q.target.empty() || q.target.front() != '/' || q.target.find_first_of("%#\\") != q.target.npos ||
            q.target.find("//") != q.target.npos) return false;
        if (q.has_header("Origin") && q.get_header_value("Origin") != origin) return false;
        if (q.method != "GET" && (q.method != "POST" || q.get_header_value("Origin") != origin)) return false;
        if (q.has_header("Sec-Fetch-Site")) {
            auto site = q.get_header_value("Sec-Fetch-Site");
            if (site != "same-origin" && site != "none") return false;
        }
        if (q.has_header("Content-Length")) {
            auto v = q.get_header_value("Content-Length");
            std::size_t n = 0;
            auto [end,ec] = std::from_chars(v.data(),v.data()+v.size(),n);
            if (ec != std::errc{} || end != v.data()+v.size() || n > body_max ||
                (q.method == "GET" && n != 0)) return false;
        }
        return true;
    }
    std::string token(const Request& q, const char* name) const {
        return cookie_value(q.get_header_value("Cookie"),name);
    }
    std::optional<Session> session_for(Response& r, const std::string& token, bool revoke_only = false) {
        bool limited = false, expired = false;
        auto s = authority.authenticate(token,&limited,&expired,revoke_only);
        if (!s) {
            if (limited) error(r,429,"rate_limited");
            else error(r,401,expired ? "session_expired" : "unauthenticated");
        }
        return s;
    }
    void issued(Response& r, const Issued& i) {
        set_cookie(r,session_cookie,i.token);
        set_cookie(r,pre_cookie,"",true);
        send(r,200,Json{{"csrf",i.csrf}});
    }
    void handle(const Request& q, Response& r) {
        if (!boundary(q)) { error(r,400,"invalid_request"); return; }
        auto path = q.target.substr(0,q.target.find('?'));
#ifdef AGENTGUARD_DASHBOARD
        if (q.method == "GET" && q.target == path) {
            for (const auto& asset : dashboard_assets::all) {
                if (path == asset.path) {
                    r.status = 200;
                    r.set_content(reinterpret_cast<const char*>(asset.data),asset.size,std::string(asset.mime));
                    return;
                }
            }
        }
#endif
        if (!path.starts_with("/api/")) { error(r,404,"not_found"); return; }
        if (q.method == "POST") {
            if (q.target != path) { error(r,400,"invalid_request"); return; }
            if (path == "/api/v1/auth/init" && q.body.empty()) {
                auto i = authority.prelogin();
                if (i.token.empty()) { error(r,429,"capacity"); return; }
                set_cookie(r,pre_cookie,i.token);
                send(r,200,Json{{"csrf",i.csrf}}); return;
            }
            auto session = token(q,session_cookie);
            auto csrf = q.get_header_value("X-CSRF-Token");
#ifdef AGENTGUARD_LAB
            if (path.starts_with("/api/v1/lab/")) {
                auto current = session_for(r,session);
                if (!current) return;
                if (!authority.csrf(session,csrf)) { error(r,403,"csrf_failed"); return; }
                if (q.get_header_value("Content-Type") != "application/json") { error(r,400,"invalid_request"); return; }
                auto result = lab.post(path,parse_bounded(q.body,body_max),session,*current);
                send(r,result.status,result.body); return;
            }
#endif
            if (path == "/api/v1/auth/login") {
                if (q.get_header_value("Content-Type") != "application/json" || q.body.size() > body_max) {
                    error(r,400,"invalid_request"); return;
                }
                Json j = parse_bounded(q.body,body_max);
                if (!j.is_object() || j.size()!=2 || !j.contains("id") || !j.contains("password") ||
                    !j["id"].is_string() || !j["password"].is_string()) {
                    error(r,400,"invalid_request"); return;
                }
                auto password = j["password"].get<std::string>();
                bool limited = false;
                auto result = authority.login(token(q,pre_cookie),csrf,j["id"].get<std::string>(),
                                               password,q.remote_addr,session,&limited);
                sodium_memzero(password.data(),password.size());
                if (limited) { error(r,429,"rate_limited"); return; }
                if (!result) { error(r,401,"login_failed"); return; }
                issued(r,*result); return;
            }
#ifdef AGENTGUARD_SYNTHETIC_MANAGEMENT
            if (path.starts_with("/api/v1/manage/")) {
                auto current = session_for(r,session);
                if (!current) return;
                if (q.get_header_value("Content-Type") != "application/json") {
                    error(r,400,"invalid_request"); return;
                }
                auto result = mutations.post(path,parse_bounded(q.body,body_max),session,csrf,*current);
                send(r,result.status,result.body); return;
            }
#endif
            if (!q.body.empty()) { error(r,400,"invalid_request"); return; }
            if (path == "/api/v1/auth/restore") {
                if (q.get_header_value("X-AgentGuard-Request") != "1") {
                    error(r,403,"csrf_failed"); return;
                }
                if (!session_for(r,session)) return;
                auto value = authority.restore_csrf(session);
                if (!value) { error(r,401,"unauthenticated"); return; }
                send(r,200,Json{{"csrf",*value}}); return;
            }
            if (path == "/api/v1/auth/logout") {
                if (!session_for(r,session,true)) return;
                if (!authority.logout(session,csrf)) { error(r,403,"csrf_failed"); return; }
                set_cookie(r,session_cookie,"",true); send(r,200,Json{{"logged_out",true}}); return;
            }
            if (path == "/api/v1/auth/rotate") {
                if (!session_for(r,session)) return;
                auto result = authority.rotate(session,csrf);
                if (!result) { error(r,403,"csrf_failed"); return; }
                issued(r,*result); return;
            }
            error(r,404,"not_found"); return;
        }
        if (q.method != "GET" || !q.body.empty()) { error(r,400,"invalid_request"); return; }
        auto session = token(q,session_cookie);
        auto s = session_for(r,session);
        if (!s) return;
        auto p = s->permissions;
#ifdef AGENTGUARD_LAB
        if (path.starts_with("/api/v1/lab/") && q.target == path) {
            auto result = lab.get(path,session,*s);
            send(r,result.status,result.body); return;
        }
#endif
#ifdef AGENTGUARD_SYNTHETIC_MANAGEMENT
        if (path.starts_with("/api/v1/manage/") && q.target == path) {
            auto result = mutations.get(path,session,*s);
            send(r,result.status,result.body); return;
        }
#endif
        if (path != "/api/v1/audit" && q.target != path) { error(r,400,"invalid_query"); return; }
        if (path == "/api/v1/auth/session") {
            send(r,200,Json{{"operator",s->operator_id},{"permissions",permissions(p)}}); return;
        }
        if (path == "/api/v1/overview") {
            Json out = {{"gateway","unavailable"},{"model","unavailable"}};
            if (p.global_approvals) {
                auto o = reader.pending(p);
                out["approvals"] = observation(o);
                if (o.data) { out["approvals"]["count_at_least"] = o.data->items.size();
                              out["approvals"]["truncated"] = o.data->truncated; }
            }
            if (p.global_budgets) {
                auto o = reader.reservations(p);
                out["budgets"] = observation(o);
                if (o.data) out["budgets"]["pending_reservations"] = o.data->pending;
            }
            if (p.policy_read) out["policy"] = observation(Reader::policy_summary(p,{}));
            send(r,200,out); return;
        }
        if (path == "/api/v1/audit") {
            if (!p.global_audit) { error(r,403,"forbidden"); return; }
            std::optional<std::string> correlation, cursor;
            auto query = q.target.find('?');
            if (query != q.target.npos) {
                auto rest = q.target.substr(query+1);
                while (!rest.empty()) {
                    auto amp = rest.find('&'); auto part = rest.substr(0,amp);
                    auto eq = part.find('=');
                    if (eq == part.npos) { error(r,400,"invalid_query"); return; }
                    auto k = part.substr(0,eq), v = part.substr(eq+1);
                    if (k == "correlation" && !correlation && !v.empty()) correlation = v;
                    else if (k == "cursor" && !cursor && !v.empty()) cursor = v;
                    else { error(r,400,"invalid_query"); return; }
                    if (amp == rest.npos) break;
                    rest = rest.substr(amp+1);
                    if (rest.empty()) { error(r,400,"invalid_query"); return; }
                }
            }
            std::optional<AuditCursor> next;
            if (cursor) {
                auto raw = authority.unseal(session,*cursor);
                if (!raw) { error(r,400,"invalid_cursor"); return; }
                auto j = parse_bounded(*raw,256);
                if (!j.is_array() || j.size()!=3 || !j[0].is_number_integer() ||
                    !j[1].is_number_integer() || !j[2].is_string() ||
                    j[2].get<std::string>() != correlation.value_or("")) {
                    error(r,400,"invalid_cursor"); return;
                }
                next = AuditCursor{j[0].get<std::int64_t>(),j[1].get<std::int64_t>(),correlation};
            }
            auto o = reader.audit(p,max_page,next,correlation);
            if (!o.data) { unavailable(r,o); return; }
            auto out = observation(o); out["records"] = Json::array();
            for (const auto& item : o.data->records) {
                if (!agentguard::storage::valid_audit_pair(static_cast<int>(item.event.kind), static_cast<int>(item.event.outcome)))
                    throw std::invalid_argument("invalid audit pair");
                out["records"].push_back({{"sequence",item.sequence},{"correlation",item.event.correlation},
                    {"kind",agentguard::storage::audit_name(item.event.kind)},{"outcome",agentguard::storage::audit_name(item.event.outcome)},
                    {"timestamp_ms",item.event.timestamp_ms}});
            }
            if (o.data->next) {
                const auto& n = *o.data->next;
                out["next"] = authority.seal(session,Json::array({n.after,n.upper,n.correlation.value_or("")}).dump());
            } else out["next"] = nullptr;
            send(r,200,out); return;
        }
        if (path == "/api/v1/approvals") {
            auto o = reader.pending(p);
            if (!o.data) { unavailable(r,o); return; }
            auto out = observation(o); out["items"] = Json::array(); out["truncated"] = o.data->truncated;
            for (const auto& x : o.data->items) out["items"].push_back({
                {"issuer",x.principal.issuer},{"subject",x.principal.subject},
                {"request_id",x.request_id},{"expires_ms",x.expires_ms},{"state","persisted_pending"}});
            send(r,200,out); return;
        }
        if (path == "/api/v1/budgets") {
            auto a = reader.accounts(p); auto c = reader.reservations(p);
            if (!a.data) { unavailable(r,a); return; }
            if (!c.data) { unavailable(r,c); return; }
            auto out = observation(a); out["accounts"] = Json::array(); out["truncated"] = a.data->truncated;
            for (const auto& x : a.data->items) out["accounts"].push_back({
                {"scope",x.scope},{"issuer",x.principal.issuer},{"subject",x.principal.subject},
                {"document",x.document},{"limit",x.limit},{"spent",x.spent},{"reserved",x.reserved}});
            out["reservations"] = {{"pending",c.data->pending},{"succeeded",c.data->succeeded},
                                   {"no_effect",c.data->no_effect},{"uncertain",c.data->uncertain}};
            out["reservation_observed_ms"] = c.observed_ms;
            send(r,200,out); return;
        }
        if (path == "/api/v1/policy") {
            auto o = Reader::policy_summary(p,{});
            if (!o.data) { unavailable(r,o); return; }
            auto out = observation(o);
            out["version"] = o.data->version; out["rules"] = o.data->rules;
            out["allow"] = o.data->allow; out["deny"] = o.data->deny;
            out["require_approval"] = o.data->require_approval; out["activated_ms"] = o.data->activated_ms;
            send(r,200,out); return;
        }
        error(r,404,"not_found");
    }
};
}
int main(int argc, char** argv) {
#ifdef AGENTGUARD_TEST_PORT
    if (argc != 6) return 2;
    int port = 0;
    auto port_text = std::string(argv[5]);
    auto [end,ec] = std::from_chars(port_text.data(),port_text.data()+port_text.size(),port);
    if (ec != std::errc{} || end != port_text.data()+port_text.size() || port < 1024 || port > 65535) return 2;
#else
    if (argc != 5) { std::cerr << "usage: management DB OPERATORS CERT KEY\n"; return 2; }
    constexpr int port = 18443;
#endif
    try {
#ifdef AGENTGUARD_SYNTHETIC_MANAGEMENT
        ::umask(0077);
#endif
        if (sodium_init() < 0) return 1;
        Service service(Authority::load_operators(argv[2]),argv[1],port);
        httplib::SSLServer server(argv[3],argv[4]);
        if (!server.is_valid() || SSL_CTX_set_min_proto_version(static_cast<SSL_CTX*>(server.tls_context()),TLS1_2_VERSION) != 1) return 1;
        server.new_task_queue = [] { return new httplib::ThreadPool(4,4,16); };
        server.set_read_timeout(5,0); server.set_write_timeout(5,0);
        server.set_keep_alive_max_count(1); server.set_payload_max_length(body_max);
        server.set_compress(false);
        server.set_default_headers({{"Cache-Control","no-store"},{"X-Content-Type-Options","nosniff"},
            {"Referrer-Policy","no-referrer"},{"Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"},
            {"Permissions-Policy","camera=(), microphone=(), geolocation=()"},{"Connection","close"}});
        using HR = httplib::Server::HandlerResponse;
        server.set_pre_routing_handler([&](const Request& q, Response& r) {
            if (q.has_header("Range")) { error(r,400,"range_unsupported"); return HR::Handled; }
            if (!service.boundary(q)) { error(r,400,"invalid_request"); return HR::Handled; }
            return HR::Unhandled;
        });
        auto route = [&](const Request& q, Response& r) {
            try { service.handle(q,r); }
            catch (const std::invalid_argument&) { error(r,400,"invalid_request"); }
            catch (const Json::exception&) { error(r,400,"invalid_request"); }
            catch (...) { error(r,500,"internal_error"); }
        };
        server.Get("/.*",route); server.Post("/.*",route);
        server.set_error_handler([](const Request&,Response& r) {
            if (!r.body.empty()) return HR::Unhandled;
            auto status = r.status >= 400 && r.status < 600 ? r.status : 400;
            error(r,status,"request_rejected");
            return HR::Handled;
        });
        sigset_t signals;
        sigemptyset(&signals);
        sigaddset(&signals,SIGTERM); sigaddset(&signals,SIGINT);
        if (pthread_sigmask(SIG_BLOCK,&signals,nullptr) != 0) return 1;
        std::signal(SIGPIPE,SIG_IGN);
        std::thread shutdown([&] {
            server.wait_until_ready();
            int signal = 0;
            if (sigwait(&signals,&signal) == 0) server.stop();
        });
        bool ok = server.listen("127.0.0.1",port);
        pthread_kill(shutdown.native_handle(),SIGTERM);
        shutdown.join();
        return ok ? 0 : 1;
    } catch (...) { std::cerr << "management_start_failed\n"; return 1; }
}
