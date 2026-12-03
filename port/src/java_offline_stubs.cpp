#include "java_offline_stubs.h"
#include "dist_tools.h"

#include <windows.h>
#include <bcrypt.h>
#include <shellapi.h>
#include <winhttp.h>
#include <wincrypt.h>  // PRR: certificate checks (prr_tls_pins.h, issue #1223)

#include "prr_tls_pins.h"  // PRR: our CA for servers.devel60.net

#pragma comment(lib, "crypt32.lib")  // PRR: Cert* functions; linked here so CMakeLists.txt is unchanged

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <cwctype>  // PRR: std::towlower (PrrCrack)
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

std::wstring Utf8ToWideStr(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring w(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), len);
    return w;
}

std::string WideToUtf8Str(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string s(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), s.data(), len, nullptr, nullptr);
    return s;
}

std::string ToLowerStr(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

// PRR: offline, the game opens no web page (issue #1223, S1;
// pc_port/docs/pc-online-safety.md). Upstream checked `online` at each caller
// until v1.3.0, which dropped those checks and added callers; the check is
// here now so it covers every one. Set by RegisterOfflineStubs.
bool g_prr_online = false;

void OpenBrowserUrlIfHttp(const std::string& url) {
    std::string low = ToLowerStr(url);
    const bool web = low.rfind("https://", 0) == 0 || low.rfind("http://", 0) == 0;  // PRR
    if (web && !g_prr_online) {  // PRR
        std::fprintf(stdout, "[OFFLINE] Browser URL suppressed: %s\n", url.c_str());
    } else if (web) {  // PRR: was the https/http test
        std::fprintf(stdout, "[RR3] Opening URL in browser: %s\n", url.c_str());
        ShellExecuteW(nullptr, L"open", Utf8ToWideStr(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}

void OpenIntentUrlIfHttp(FakeJvm& j, uint64_t intent_handle) {
    if (!intent_handle) return;
    auto uri_v = j.GetInstanceField(intent_handle, "data_uri");
    if (uri_v.AsObj()) {
        auto ustr_v = j.GetInstanceField(uri_v.AsObj(), "uri");
        if (ustr_v.AsObj()) {
            OpenBrowserUrlIfHttp(j.GetStringUtf(ustr_v.AsObj()));
        }
    }
}

} // namespace

std::string GetOrCreateDeviceUid(const PcConfig& cfg) {
    if (!cfg.online_mode) return "rr3pc-offline-0001";
    std::filesystem::path uid_file = std::filesystem::path(cfg.userdata_dir) / "device_uid.txt";
    std::error_code ec;
    if (std::filesystem::is_regular_file(uid_file, ec)) {
        std::ifstream in(uid_file);
        std::string line;
        if (std::getline(in, line) && line.size() >= 8) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
                line.pop_back();
            }
            if (line.size() >= 8) return line;
        }
    }
    uint8_t rnd[16]{};
    BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    static const char* kHex = "0123456789abcdef";
    std::string uid = "rr3pc-";
    for (uint8_t b : rnd) {
        uid.push_back(kHex[(b >> 4) & 0xF]);
        uid.push_back(kHex[b & 0xF]);
    }
    if (uid_file.has_parent_path()) std::filesystem::create_directories(uid_file.parent_path(), ec);
    std::ofstream out(uid_file, std::ios::trunc);
    out << uid << "\n";
    return uid;
}

namespace {

std::string LoadOrCreateOnlineDeviceUid(const PcConfig& cfg) {
    return GetOrCreateDeviceUid(cfg);
}

// Java collection backing state for HttpRequest_headerCallback (Map<String, List<String>>)
struct JavaIterState {
    std::vector<uint64_t> items;
    size_t pos = 0;
};

struct JavaHeaderMapState {
    std::vector<std::pair<std::string, std::vector<std::string>>> entries;
};

struct CloudcellHttpReqState {
    std::string default_app_version = "14.0.1";
    std::string user_agent;
    std::string method = "GET";
    std::string url;
    std::vector<uint8_t> body;
    int read_capacity = 65536;
    int64_t native_ptr = 0;
    bool fail_on_error_status = false;
    double server_time = 0.0;
    bool ssl_check = false;
    bool add_default_headers = false;
    int timeout_ms = 30000;
    std::vector<std::pair<std::string, std::string>> headers;
    std::atomic<bool> closed{false};
    std::atomic<bool> posted{false};
};

struct CloudcellHttpResult {
    bool network_ok = false;
    int http_status = -1;
    int content_length = 0;
    std::vector<std::pair<std::string, std::vector<std::string>>> resp_headers;
    std::vector<uint8_t> resp_body;
};

void ParseRawHttpHeaders(const std::string& raw,
                         std::vector<std::pair<std::string, std::vector<std::string>>>& out_headers,
                         int& out_content_len) {
    out_headers.clear();
    out_content_len = 0;
    std::istringstream iss(raw);
    std::string line;
    bool first = true;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (first) { first = false; continue; } // skip HTTP/1.1 200 OK status line
        if (line.empty()) continue;
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string k = line.substr(0, colon);
        std::string v = line.substr(colon + 1);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
        if (ToLowerStr(k) == "content-length") {
            try { out_content_len = std::stoi(v); } catch (...) {}
        }
        bool merged = false;
        std::string lk = ToLowerStr(k);
        for (auto& kv : out_headers) {
            if (ToLowerStr(kv.first) == lk) {
                kv.second.push_back(v);
                merged = true;
                break;
            }
        }
        if (!merged) {
            out_headers.push_back({k, {v}});
        }
    }
}

// PRR: certificate checks (issue #1223, pc_port/docs/pc-tls-our-ca.md).
// The upstream code turned every certificate check off, for every host. Now:
//  - prr_tls::kPrrTlsHost (our CC): only a chain that ends at one of our CAs
//    (prr_tls_pins.h) is accepted, checked before any request data is sent;
//  - every other host: normal Windows validation;
//  - a failed check fails the request and is always logged ("[PRR TLS]").
// WinHTTP can't be given a trust root of its own, so for our host it is told
// to accept an unknown CA, and the status callback below checks the chain
// itself at WINHTTP_CALLBACK_STATUS_SENDING_REQUEST: after the TLS handshake,
// before the request's headers and body go out. A bad chain closes the
// request handle there, so nothing is sent.
struct PrrTlsState {
    bool pinned = false;              // host is our CC: our CA only
    std::wstring host;
    bool checked = false;             // our check ran at least once
    bool ok = true;                   // every check passed
    bool handle_closed = false;       // the callback closed the request handle
    std::string reason;               // why the check failed
    DWORD secure_failure_flags = 0;   // WINHTTP_CALLBACK_STATUS_FLAG_* from Windows' own check
};

bool PrrIsOurHost(const wchar_t* host) {
    return _wcsicmp(host, prr_tls::kPrrTlsHost) == 0;
}

bool PrrIsOurCa(PCCERT_CONTEXT c) {
    BYTE h[32]{};
    DWORD n = sizeof(h);
    if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, c->pbCertEncoded, c->cbCertEncoded, h, &n) ||
        n != sizeof(h)) {
        return false;
    }
    for (const auto& pin : prr_tls::kPrrCaSha256) {
        if (std::memcmp(pin, h, sizeof(h)) == 0) return true;
    }
    return false;
}

std::string PrrHex(DWORD v) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08lx", static_cast<unsigned long>(v));
    return buf;
}

// The server's chain for our host: empty if good, else why not.
std::string PrrCheckServerChain(HINTERNET h_req, const wchar_t* host) {
    PCCERT_CONTEXT leaf = nullptr;
    DWORD sz = sizeof(leaf);
    if (!WinHttpQueryOption(h_req, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &leaf, &sz) || !leaf) {
        return "no server certificate (error " + std::to_string(GetLastError()) + ")";
    }
    std::string bad;
    PCCERT_CONTEXT ca = nullptr;
    HCERTSTORE roots = nullptr;
    HCERTCHAINENGINE engine = nullptr;
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    do {
        // 1. One of our CAs among the certificates the server sent (CC sends
        //    server-chain.pem: server certificate, then our CA).
        if (!leaf->hCertStore) { bad = "the server sent no chain"; break; }
        PCCERT_CONTEXT c = nullptr;
        while ((c = CertEnumCertificatesInStore(leaf->hCertStore, c)) != nullptr) {
            if (PrrIsOurCa(c)) { ca = c; break; }  // keeps c's reference; freed below
        }
        if (!ca) { bad = "none of our CAs in the server's chain"; break; }

        // 2. That CA is the only root this chain may end at.
        roots = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
        if (!roots || !CertAddCertificateContextToStore(roots, ca, CERT_STORE_ADD_ALWAYS, nullptr)) {
            bad = "can't make the root store (error " + std::to_string(GetLastError()) + ")";
            break;
        }
        CERT_CHAIN_ENGINE_CONFIG ecfg{};
        ecfg.cbSize = sizeof(ecfg);
        ecfg.hExclusiveRoot = roots;  // Windows 8 or later
        if (!CertCreateCertificateChainEngine(&ecfg, &engine)) {
            bad = "can't make a chain engine with our CA as only root (error " +
                  std::to_string(GetLastError()) + ")";
            break;
        }

        // 3. Chain: signatures, dates, server use. No revocation check (our CA
        //    publishes none; Android doesn't check either).
        LPSTR usage[] = {const_cast<LPSTR>(szOID_PKIX_KP_SERVER_AUTH)};
        CERT_CHAIN_PARA para{};
        para.cbSize = sizeof(para);
        para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
        para.RequestedUsage.Usage.cUsageIdentifier = 1;
        para.RequestedUsage.Usage.rgpszUsageIdentifier = usage;
        if (!CertGetCertificateChain(engine, leaf, nullptr, leaf->hCertStore, &para, 0, nullptr, &chain) ||
            !chain) {
            bad = "can't build the chain (error " + std::to_string(GetLastError()) + ")";
            break;
        }
        if (chain->TrustStatus.dwErrorStatus != CERT_TRUST_NO_ERROR) {
            bad = "chain not valid (CERT_TRUST " + PrrHex(chain->TrustStatus.dwErrorStatus) + ")";
            break;
        }
        const CERT_SIMPLE_CHAIN* simple = chain->cChain ? chain->rgpChain[0] : nullptr;
        if (!simple || simple->cElement < 2 ||
            !PrrIsOurCa(simple->rgpElement[simple->cElement - 1]->pCertContext)) {
            bad = "the chain doesn't end at our CA";
            break;
        }

        // 4. Host name (and the rest of Windows' TLS server policy).
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
        ssl.cbSize = sizeof(ssl);
        ssl.dwAuthType = AUTHTYPE_SERVER;
        ssl.pwszServerName = const_cast<wchar_t*>(host);
        CERT_CHAIN_POLICY_PARA pp{};
        pp.cbSize = sizeof(pp);
        pp.pvExtraPolicyPara = &ssl;
        CERT_CHAIN_POLICY_STATUS ps{};
        ps.cbSize = sizeof(ps);
        if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &pp, &ps)) {
            bad = "can't check the TLS policy (error " + std::to_string(GetLastError()) + ")";
        } else if (ps.dwError != 0) {
            bad = "TLS policy: " + PrrHex(ps.dwError) + " (e.g. wrong host name)";
        }
    } while (false);
    if (chain) CertFreeCertificateChain(chain);
    if (engine) CertFreeCertificateChainEngine(engine);
    if (roots) CertCloseStore(roots, 0);
    if (ca) CertFreeCertificateContext(ca);
    CertFreeCertificateContext(leaf);
    return bad;
}

void CALLBACK PrrTlsCallback(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD info_len) {
    auto* st = reinterpret_cast<PrrTlsState*>(ctx);
    if (!st) return;
    if (status == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE) {
        if (info && info_len >= sizeof(DWORD)) st->secure_failure_flags = *static_cast<DWORD*>(info);
        return;
    }
    if (status != WINHTTP_CALLBACK_STATUS_SENDING_REQUEST || !st->pinned || st->handle_closed) return;
    // Runs before every send on this handle (retries included): each is checked.
    st->checked = true;
    std::string bad = PrrCheckServerChain(h, st->host.c_str());
    if (!bad.empty()) {
        st->ok = false;
        st->reason = bad;
        st->handle_closed = true;
        WinHttpCloseHandle(h);  // aborts the send: no headers or body go out
    }
}

void PrrLogTlsFailure(const PrrTlsState& st, DWORD err) {
    std::string host = WideToUtf8Str(st.host);
    if (st.pinned && !st.ok) {
        std::fprintf(stderr, "[PRR TLS] %s: refused, not our server: %s. Request not sent.\n",
                     host.c_str(), st.reason.c_str());
    } else if (st.pinned && !st.checked) {
        std::fprintf(stderr, "[PRR TLS] %s: failed before the certificate check (no connection or TLS error %lu). Nothing sent.\n",
                     host.c_str(), static_cast<unsigned long>(err));
    } else if (err == ERROR_WINHTTP_SECURE_FAILURE) {
        std::fprintf(stderr, "[PRR TLS] %s: Windows rejected the certificate (flags %s). Request failed.\n",
                     host.c_str(), PrrHex(st.secure_failure_flags).c_str());
    }
}

// PRR: online safety (issue #1223, S3; pc_port/docs/pc-online-safety.md).
// Redirects are followed by hand (ExecuteWinHttpRequest below), one request
// per hop, and the proxy no longer comes from auto-detection (WPAD).

// One hop of a request: what changes from the game's own request.
struct PrrHop {
    std::string url;
    std::string method;
    bool send_body = true;    // false once a 301/302/303 turned the request into a GET
    bool cross_host = false;  // another host than the game's: only harmless headers
};

constexpr int kPrrMaxRedirects = 5;

bool PrrIsRedirect(int s) {
    return s == 301 || s == 302 || s == 303 || s == 307 || s == 308;
}

// Headers that may go to another host than the one the game asked for. The
// game's other headers (session, PRR tokens, cookies) stay with its own host.
bool PrrHeaderOkCrossHost(const std::string& name) {
    static const char* const kOk[] = {"range", "if-range", "accept", "accept-encoding",
                                      "accept-language", "if-none-match", "if-modified-since"};
    std::string low = ToLowerStr(name);
    for (const char* k : kOk) {
        if (low == k) return true;
    }
    return false;
}

std::string PrrHeaderValue(const CloudcellHttpResult& r, const char* lower_name) {
    for (const auto& kv : r.resp_headers) {
        if (ToLowerStr(kv.first) == lower_name && !kv.second.empty()) return kv.second.front();
    }
    return {};
}

struct PrrUrlParts {
    bool ok = false;
    bool https = false;
    std::wstring host;  // lower case
    INTERNET_PORT port = 0;
    std::wstring path;  // path only, no query
};

PrrUrlParts PrrCrack(const std::string& url) {
    PrrUrlParts p;
    std::wstring w = Utf8ToWideStr(url);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[4096]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    if (w.empty() || !WinHttpCrackUrl(w.c_str(), static_cast<DWORD>(w.size()), 0, &uc)) return p;
    if (uc.nScheme != INTERNET_SCHEME_HTTPS && uc.nScheme != INTERNET_SCHEME_HTTP) return p;
    if (host[0] == L'\0') return p;
    p.ok = true;
    p.https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    p.host = host;
    std::transform(p.host.begin(), p.host.end(), p.host.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    p.port = uc.nPort;
    p.path = (path[0] != L'\0') ? std::wstring(path) : L"/";
    return p;
}

bool PrrSameOrigin(const PrrUrlParts& a, const PrrUrlParts& b) {
    return a.https == b.https && a.host == b.host && a.port == b.port;
}

// The next hop after a redirect from `cur`, or why it isn't followed.
std::string PrrNextHop(const PrrHop& cur, const PrrUrlParts& origin, int status, const std::string& location,
                       bool has_body, PrrHop& next) {
    PrrUrlParts from = PrrCrack(cur.url);
    if (!from.ok) return "can't read the current URL";
    // Location may be absolute, scheme-relative (//host/x), absolute-path (/x) or relative (x).
    std::string scheme = from.https ? "https" : "http";
    std::string target;
    std::string low = ToLowerStr(location);
    if (low.rfind("https://", 0) == 0 || low.rfind("http://", 0) == 0) {
        target = location;
    } else if (location.find("://") != std::string::npos) {
        return "not an http or https address";
    } else if (location.rfind("//", 0) == 0) {
        target = scheme + ":" + location;
    } else {
        std::string base = scheme + "://" + WideToUtf8Str(from.host) + ":" + std::to_string(from.port);
        if (location.rfind("/", 0) == 0) {
            target = base + location;
        } else {
            std::string dir = WideToUtf8Str(from.path);
            dir.erase(dir.rfind('/') + 1);  // the path always starts with '/'
            target = base + dir + location;
        }
    }
    PrrUrlParts to = PrrCrack(target);
    if (!to.ok) return "not an http or https address";
    if (from.https && !to.https) return "https to plain http";
    if (!to.https && (to.host != from.host || to.port != from.port)) return "plain http to another host";

    next.url = target;
    next.method = cur.method;
    next.send_body = cur.send_body;
    if (status == 303 && cur.method != "HEAD") {
        next.method = "GET";
        next.send_body = false;
    } else if ((status == 301 || status == 302) && cur.method == "POST") {
        next.method = "GET";  // as WinHTTP, browsers and Android do
        next.send_body = false;
    }
    next.cross_host = !PrrSameOrigin(to, origin);
    if (next.cross_host && next.send_body && has_body) return "it would send the request body to another host";
    return {};
}

// A proxy the player set by hand in Windows (Settings > Network > Proxy,
// "Use a proxy server") is used. Otherwise WinHTTP's own setting (netsh
// winhttp; direct unless an admin set one). Never auto-detection (WPAD) or
// a setup script (PAC).
HINTERNET PrrOpenSession(const std::wstring& ua) {
    HINTERNET h = nullptr;
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie{};
    if (WinHttpGetIEProxyConfigForCurrentUser(&ie)) {
        if (ie.lpszProxy && *ie.lpszProxy) {
            h = WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_NAMED_PROXY, ie.lpszProxy,
                            (ie.lpszProxyBypass && *ie.lpszProxyBypass) ? ie.lpszProxyBypass
                                                                         : WINHTTP_NO_PROXY_BYPASS,
                            0);
        } else if (ie.lpszAutoConfigUrl && *ie.lpszAutoConfigUrl) {
            static std::atomic<bool> logged{false};
            if (!logged.exchange(true)) {
                std::fprintf(stderr, "[PRR NET] Windows has a proxy setup script (PAC); the game doesn't use it "
                                     "(set the proxy by hand to use one).\n");
            }
        }
        if (ie.lpszProxy) GlobalFree(ie.lpszProxy);
        if (ie.lpszProxyBypass) GlobalFree(ie.lpszProxyBypass);
        if (ie.lpszAutoConfigUrl) GlobalFree(ie.lpszAutoConfigUrl);
    }
    if (!h) {
        h = WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                        WINHTTP_NO_PROXY_BYPASS, 0);
    }
    return h;
}

// PRR: was ExecuteWinHttpRequest; now one hop (the URL, method and body of `hop`).
CloudcellHttpResult PrrExecuteHop(const std::shared_ptr<CloudcellHttpReqState>& req, const PrrHop& hop) {
    CloudcellHttpResult res;
    std::wstring wurl = Utf8ToWideStr(hop.url);  // PRR: was req->url
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host_buf[256]{};
    wchar_t path_buf[4096]{};
    wchar_t extra_buf[4096]{};
    uc.lpszHostName = host_buf;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host_buf));
    uc.lpszUrlPath = path_buf;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path_buf));
    uc.lpszExtraInfo = extra_buf;
    uc.dwExtraInfoLength = static_cast<DWORD>(std::size(extra_buf));
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) {
        return res;
    }
    const bool is_https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    if (!is_https && uc.nScheme != INTERNET_SCHEME_HTTP) {
        return res;
    }
    std::wstring full_path = (path_buf[0] != L'\0') ? std::wstring(path_buf) : L"/";
    if (extra_buf[0] != L'\0') full_path += extra_buf;

    std::string ua = req->user_agent.empty()
                         ? ("RealRacing3/" + req->default_app_version + " (Linux; Android 12; SM-S918B)")
                         : req->user_agent;
    std::wstring wua = Utf8ToWideStr(ua);
    // PRR: no WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY (it runs WPAD); see PrrOpenSession.
    HINTERNET h_sess = PrrOpenSession(wua);
    if (!h_sess) return res;

    int t_ms = std::clamp(req->timeout_ms, 5000, 60000);
    WinHttpSetTimeouts(h_sess, 10000, 10000, t_ms, t_ms);
    if (is_https) {
        DWORD protos = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        if (!WinHttpSetOption(h_sess, WINHTTP_OPTION_SECURE_PROTOCOLS, &protos, sizeof(protos))) {
            protos = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
            WinHttpSetOption(h_sess, WINHTTP_OPTION_SECURE_PROTOCOLS, &protos, sizeof(protos));
        }
    }

    HINTERNET h_conn = WinHttpConnect(h_sess, host_buf, uc.nPort, 0);
    if (!h_conn) {
        WinHttpCloseHandle(h_sess);
        return res;
    }

    std::wstring wmethod = Utf8ToWideStr(hop.method);  // PRR: was req->method (or GET)
    HINTERNET h_req = WinHttpOpenRequest(h_conn, wmethod.c_str(), full_path.c_str(), nullptr,
                                         WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         is_https ? WINHTTP_FLAG_SECURE : 0);
    if (!h_req) {
        WinHttpCloseHandle(h_conn);
        WinHttpCloseHandle(h_sess);
        return res;
    }

    // PRR: certificates are checked again (issue #1223). Upstream ignored every
    // certificate error for every host. Our CC (servers.devel60.net) has a
    // certificate from our own CA, which Windows doesn't know: for it only,
    // Windows is told to accept an unknown CA and PrrTlsCallback checks the
    // chain against our CA before anything is sent. Every other host: normal
    // Windows validation, no flags.
    PrrTlsState tls;
    tls.host = host_buf;
    tls.pinned = is_https && PrrIsOurHost(host_buf);
    if (is_https) {
        DWORD_PTR ctx = reinterpret_cast<DWORD_PTR>(&tls);
        bool hooked =
            WinHttpSetOption(h_req, WINHTTP_OPTION_CONTEXT_VALUE, &ctx, sizeof(ctx)) &&
            WinHttpSetStatusCallback(h_req, PrrTlsCallback,
                                     WINHTTP_CALLBACK_FLAG_SEND_REQUEST | WINHTTP_CALLBACK_FLAG_SECURE_FAILURE,
                                     0) != WINHTTP_INVALID_STATUS_CALLBACK;
        bool flags_ok = true;
        if (tls.pinned) {
            DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
            flags_ok = WinHttpSetOption(h_req, WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
        }
        if (tls.pinned && (!hooked || !flags_ok)) {
            // Without the callback our CA can't be checked: never send unchecked.
            std::fprintf(stderr, "[PRR TLS] %s: can't set up the certificate check (error %lu). Request dropped.\n",
                         WideToUtf8Str(tls.host).c_str(), static_cast<unsigned long>(GetLastError()));
            WinHttpCloseHandle(h_req);
            WinHttpCloseHandle(h_conn);
            WinHttpCloseHandle(h_sess);
            return res;
        }
    }
    // PRR: WinHTTP follows no redirect, for any host. ExecuteWinHttpRequest
    // follows the safe ones itself, each as a new hop with the checks above
    // (issue #1223, S3; the TLS fix had this for our host only).
    DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!WinHttpSetOption(h_req, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir))) {
        // PRR: never send with WinHTTP's default policy (it follows redirects).
        std::fprintf(stderr, "[PRR NET] %s: can't turn off WinHTTP's redirects (error %lu). Request dropped.\n",
                     WideToUtf8Str(tls.host).c_str(), static_cast<unsigned long>(GetLastError()));
        WinHttpCloseHandle(h_req);
        WinHttpCloseHandle(h_conn);
        WinHttpCloseHandle(h_sess);
        return res;
    }

    const bool send_body = hop.send_body && !req->body.empty();  // PRR: no body after POST -> GET
    bool has_ct = false;
    std::wstring hdr_block;
    for (const auto& [k, v] : req->headers) {
        if (hop.cross_host && !PrrHeaderOkCrossHost(k)) continue;  // PRR: game's headers stay with its host
        if (ToLowerStr(k) == "content-type") has_ct = true;
        if (ToLowerStr(k) == "user-agent") continue;
        hdr_block += Utf8ToWideStr(k + ": " + v + "\r\n");
    }
    if (send_body && req->add_default_headers && !has_ct) {  // PRR: was !req->body.empty()
        hdr_block += L"Content-Type: application/x-www-form-urlencoded\r\n";
    }

    const void* body_ptr = send_body ? req->body.data() : WINHTTP_NO_REQUEST_DATA;  // PRR: send_body
    const DWORD body_len = send_body ? static_cast<DWORD>(req->body.size()) : 0;    // PRR: send_body
    BOOL ok = WinHttpSendRequest(h_req,
                                 hdr_block.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdr_block.c_str(),
                                 hdr_block.empty() ? 0 : static_cast<DWORD>(-1L),
                                 const_cast<void*>(body_ptr), body_len, body_len, 0);
    if (ok) ok = WinHttpReceiveResponse(h_req, nullptr);
    // PRR: for our host, a response counts only if our check ran and passed.
    const bool tls_refused = tls.pinned && (!tls.checked || !tls.ok);
    if (!ok || tls_refused) PrrLogTlsFailure(tls, ok ? 0 : GetLastError());
    if (!ok || tls_refused || req->closed.load(std::memory_order_acquire)) {
        if (!tls.handle_closed) WinHttpCloseHandle(h_req);  // PRR: the callback may have closed it
        WinHttpCloseHandle(h_conn);
        WinHttpCloseHandle(h_sess);
        return res;
    }

    DWORD status = 0;
    DWORD status_sz = sizeof(status);
    WinHttpQueryHeaders(h_req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX);
    res.http_status = static_cast<int>(status);
    res.network_ok = true;

    DWORD raw_hdr_sz = 0;
    WinHttpQueryHeaders(h_req, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX,
                        nullptr, &raw_hdr_sz, WINHTTP_NO_HEADER_INDEX);
    if (raw_hdr_sz > 0) {
        std::wstring whdrs(raw_hdr_sz / sizeof(wchar_t), L'\0');
        if (WinHttpQueryHeaders(h_req, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX,
                                whdrs.data(), &raw_hdr_sz, WINHTTP_NO_HEADER_INDEX)) {
            ParseRawHttpHeaders(WideToUtf8Str(whdrs), res.resp_headers, res.content_length);
        }
    }

    // PRR: a redirect's body is not read (nothing uses it, and one that never
    // ends would hold the request until its timeout).
    const bool skip_body = PrrIsRedirect(res.http_status) && !PrrHeaderValue(res, "location").empty();
    std::vector<uint8_t> chunk(65536);
    while (!skip_body && !req->closed.load(std::memory_order_acquire)) {  // PRR: skip_body
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(h_req, &avail) || avail == 0) break;
        DWORD to_read = std::min<DWORD>(avail, static_cast<DWORD>(chunk.size()));
        DWORD got = 0;
        if (!WinHttpReadData(h_req, chunk.data(), to_read, &got) || got == 0) break;
        res.resp_body.insert(res.resp_body.end(), chunk.begin(), chunk.begin() + got);
        if (res.resp_body.size() > 64 * 1024 * 1024) break; // safety cap
    }
    if (res.content_length == 0 && !res.resp_body.empty()) {
        res.content_length = static_cast<int>(res.resp_body.size());
    }
    if (skip_body) res.content_length = 0;  // PRR: the body wasn't read

    WinHttpCloseHandle(h_req);
    WinHttpCloseHandle(h_conn);
    WinHttpCloseHandle(h_sess);
    return res;
}

// PRR: redirects (issue #1223, S3; pc_port/docs/pc-online-safety.md).
// Upstream let WinHTTP follow every redirect (REDIRECT_POLICY_ALWAYS): to any
// host, from https down to plain http, with the game's headers and body.
// Now WinHTTP follows none, and this loop follows a redirect only if:
//  - it is not https -> http, and plain http stays on the same host and port;
//  - to another host than the game's: no body (a 301/302/303 turns POST into
//    GET; a 307/308 that would resend a body is not followed), and only the
//    headers in PrrHeaderOkCrossHost (Range and the like);
//  - at most kPrrMaxRedirects hops.
// Every hop is a new request through PrrExecuteHop, so it gets the same
// certificate checks as the first: our CA for servers.devel60.net, Windows'
// store for every other host. A redirect not followed goes to the game as
// the response (as the TLS fix already did for our host), and is logged.
// Needed: asset downloads go rr3bigboobies.devel60.net -> 302 ->
// rr3-assets.devel60.net (https to https, another host, GET).
CloudcellHttpResult ExecuteWinHttpRequest(const std::shared_ptr<CloudcellHttpReqState>& req) {
    PrrHop hop;
    hop.url = req->url;
    hop.method = req->method.empty() ? "GET" : req->method;
    const PrrUrlParts origin = PrrCrack(req->url);
    for (int n = 0;; ++n) {
        CloudcellHttpResult res = PrrExecuteHop(req, hop);
        if (!res.network_ok || !PrrIsRedirect(res.http_status) || req->closed.load(std::memory_order_acquire)) {
            return res;
        }
        const std::string location = PrrHeaderValue(res, "location");
        if (location.empty()) return res;
        PrrHop next;
        std::string why = (n >= kPrrMaxRedirects)
                              ? "more than " + std::to_string(kPrrMaxRedirects) + " redirects"
                              : PrrNextHop(hop, origin, res.http_status, location, !req->body.empty(), next);
        if (!why.empty()) {
            // Only the host is logged: a redirect address can carry a token.
            PrrUrlParts from = PrrCrack(hop.url);
            PrrUrlParts to = PrrCrack(next.url.empty() ? location : next.url);
            std::fprintf(stderr, "[PRR NET] %s: redirect %d to %s not followed: %s.\n",
                         WideToUtf8Str(from.host).c_str(), res.http_status,
                         to.ok ? WideToUtf8Str(to.host).c_str() : "(unreadable address)", why.c_str());
            return res;
        }
        if (IsVerboseLogging()) {
            std::fprintf(stdout, "[ONLINE] redirect %d -> %s (%s%s)\n", res.http_status,
                         WideToUtf8Str(PrrCrack(next.url).host).c_str(), next.method.c_str(),
                         next.cross_host ? ", other host" : "");
        }
        hop = std::move(next);
    }
}

} // namespace

void RegisterOfflineStubs(ElfLoader& loader, FakeJvm& jvm, FiremintRuntime& firemint, const PcConfig& cfg) {
    const bool online = cfg.online_mode;
    g_prr_online = online;  // PRR: gates OpenBrowserUrlIfHttp
    const std::string device_uid = LoadOrCreateOnlineDeviceUid(cfg);

    // Native C++ Nimble bridge exports imported by libRealRacing3.so
    loader.RegisterHostFunction("_ZN2EA6Nimble6getEnvEv", [&jvm](CpuContext& ctx) {
        ctx.SetX(0, jvm.GetJniEnvGuestPtr());
    });
    loader.RegisterHostFunction("_ZN2EA6Nimble9findClassEPKc", [&jvm](CpuContext& ctx) {
        const char* raw = reinterpret_cast<const char*>(static_cast<uintptr_t>(ctx.GetX(0)));
        if (!raw || !*raw) { ctx.SetX(0, 0); return; }
        uint64_t h = jvm.FindClassHandle(raw);
        if (!h) {
            if (IsVerboseLogging()) {
                std::fprintf(stderr, "[OFFLINE] Auto-stubbing Nimble class: %s\n", raw);
            }
            h = jvm.RegisterJniClass(JniClassDef{raw});
        }
        ctx.SetX(0, h);
    });

    // Android and Java collection utility classes
    {
        JniClassDef d;
        d.name = "java/io/File";
        d.methods["<init>:(Ljava/lang/String;)V"] = [](FakeJvm& j, uint64_t self, const auto& a) {
            if (!a.empty()) j.SetInstanceField(self, "path", a[0]);
            return JniVal::Void();
        };
        d.methods["getAbsolutePath"] = [](FakeJvm& j, uint64_t self, const auto&) {
            auto v = j.GetInstanceField(self, "path");
            return v.AsObj() ? v : JniVal::Obj(j.NewStringUtf("/storage/rr3"));
        };
        d.methods["getPath"] = d.methods["getAbsolutePath"];
        d.methods["exists"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(true); };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "java/lang/ClassLoader";
        d.methods["loadClass"] = [](FakeJvm& j, uint64_t, const auto& a) {
            if (a.empty()) return JniVal::Obj(0);
            std::string nm = j.GetStringUtf(a[0].AsObj());
            uint64_t h = j.FindClassHandle(nm);
            if (!h && !nm.empty()) h = j.RegisterJniClass(JniClassDef{nm});
            return JniVal::Obj(h);
        };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "java/util/Iterator";
        d.methods["hasNext"] = [](FakeJvm& j, uint64_t self, const auto&) {
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value()) {
                auto it = std::any_cast<std::shared_ptr<JavaIterState>>(o->native_state);
                return JniVal::Bool(it && it->pos < it->items.size());
            }
            return JniVal::Bool(false);
        };
        d.methods["next"] = [](FakeJvm& j, uint64_t self, const auto&) {
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value()) {
                auto it = std::any_cast<std::shared_ptr<JavaIterState>>(o->native_state);
                if (it && it->pos < it->items.size()) {
                    return JniVal::Obj(it->items[it->pos++]);
                }
            }
            return JniVal::Obj(0);
        };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "java/util/Set";
        d.methods["iterator"] = [](FakeJvm& j, uint64_t self, const auto&) {
            auto st = std::make_shared<JavaIterState>();
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value()) {
                st->items = std::any_cast<std::vector<uint64_t>>(o->native_state);
            }
            return JniVal::Obj(j.NewObjectInstance("java/util/Iterator", st));
        };
        d.methods["size"] = [](FakeJvm& j, uint64_t self, const auto&) {
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value()) {
                const auto& items = std::any_cast<const std::vector<uint64_t>&>(o->native_state);
                return JniVal::Int(static_cast<int32_t>(items.size()));
            }
            return JniVal::Int(0);
        };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "java/util/List";
        d.methods["size"] = [](FakeJvm& j, uint64_t self, const auto&) {
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value()) {
                const auto& items = std::any_cast<const std::vector<uint64_t>&>(o->native_state);
                return JniVal::Int(static_cast<int32_t>(items.size()));
            }
            return JniVal::Int(0);
        };
        d.methods["get"] = [](FakeJvm& j, uint64_t self, const auto& a) {
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value() && !a.empty()) {
                const auto& items = std::any_cast<const std::vector<uint64_t>&>(o->native_state);
                int idx = a[0].AsInt();
                if (idx >= 0 && static_cast<size_t>(idx) < items.size()) {
                    return JniVal::Obj(items[static_cast<size_t>(idx)]);
                }
            }
            return JniVal::Obj(0);
        };
        d.methods["iterator"] = [](FakeJvm& j, uint64_t self, const auto&) {
            auto st = std::make_shared<JavaIterState>();
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value()) {
                st->items = std::any_cast<std::vector<uint64_t>>(o->native_state);
            }
            return JniVal::Obj(j.NewObjectInstance("java/util/Iterator", st));
        };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "java/util/Map";
        d.methods["keySet"] = [](FakeJvm& j, uint64_t self, const auto&) {
            std::vector<uint64_t> keys;
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value()) {
                auto mp = std::any_cast<std::shared_ptr<JavaHeaderMapState>>(o->native_state);
                if (mp) {
                    for (const auto& kv : mp->entries) {
                        keys.push_back(j.NewStringUtf(kv.first));
                    }
                }
            }
            return JniVal::Obj(j.NewObjectInstance("java/util/Set", std::move(keys)));
        };
        d.methods["get"] = [](FakeJvm& j, uint64_t self, const auto& a) {
            if (a.empty()) return JniVal::Obj(0);
            std::string req_key = ToLowerStr(j.GetStringUtf(a[0].AsObj()));
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value()) {
                auto mp = std::any_cast<std::shared_ptr<JavaHeaderMapState>>(o->native_state);
                if (mp) {
                    for (const auto& kv : mp->entries) {
                        if (ToLowerStr(kv.first) == req_key) {
                            std::vector<uint64_t> vals;
                            for (const auto& s : kv.second) vals.push_back(j.NewStringUtf(s));
                            return JniVal::Obj(j.NewObjectInstance("java/util/List", std::move(vals)));
                        }
                    }
                }
            }
            return JniVal::Obj(0);
        };
        d.methods["size"] = [](FakeJvm& j, uint64_t self, const auto&) {
            auto o = j.GetJniObject(self);
            if (o && o->native_state.has_value()) {
                auto mp = std::any_cast<std::shared_ptr<JavaHeaderMapState>>(o->native_state);
                if (mp) return JniVal::Int(static_cast<int32_t>(mp->entries.size()));
            }
            return JniVal::Int(0);
        };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "android/net/Uri";
        d.static_methods["parse"] = [](FakeJvm& j, uint64_t, const auto& a) {
            uint64_t h = j.NewObjectInstance("android/net/Uri");
            if (!a.empty()) j.SetInstanceField(h, "uri", a[0]);
            return JniVal::Obj(h);
        };
        d.methods["toString"] = [](FakeJvm& j, uint64_t self, const auto&) {
            auto v = j.GetInstanceField(self, "uri");
            return v.AsObj() ? v : JniVal::Obj(j.NewStringUtf(""));
        };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "android/content/Intent";
        d.methods["<init>"] = [](FakeJvm& j, uint64_t self, const auto& a) {
            if (a.size() >= 2 && a[1].AsObj()) {
                j.SetInstanceField(self, "data_uri", a[1]);
            }
            return JniVal::Void();
        };
        d.methods["setData"] = [](FakeJvm& j, uint64_t self, const auto& a) {
            if (!a.empty()) j.SetInstanceField(self, "data_uri", a[0]);
            return JniVal::Obj(self);
        };
        d.methods["setAction"] = [](FakeJvm&, uint64_t self, const auto&) { return JniVal::Obj(self); };
        d.methods["getStringExtra"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Obj(0); };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "android/content/Context";
        d.methods["getPackageName"] = [](FakeJvm& j, uint64_t, const auto&) {
            return JniVal::Obj(j.NewStringUtf("com.ea.games.r3_row"));
        };
        d.methods["getApplicationContext"] = [](FakeJvm&, uint64_t self, const auto&) {
            return JniVal::Obj(self);
        };
        d.methods["startActivity"] = [](FakeJvm& j, uint64_t, const auto& a) {
            if (!a.empty()) OpenIntentUrlIfHttp(j, a[0].AsObj());
            return JniVal::Void();
        };
        d.methods["getFilesDir"] = [](FakeJvm& j, uint64_t, const auto&) {
            uint64_t f = j.NewObjectInstance("java/io/File");
            j.SetInstanceField(f, "path", JniVal::Obj(j.NewStringUtf("/storage/rr3")));
            return JniVal::Obj(f);
        };
        d.methods["getExternalFilesDir"] = d.methods["getFilesDir"];
        d.methods["getAssets"] = [&firemint](FakeJvm&, uint64_t, const auto&) {
            return JniVal::Obj(firemint.AssetManagerHandle());
        };
        d.methods["getClassLoader"] = [](FakeJvm& j, uint64_t, const auto&) {
            return JniVal::Obj(j.NewObjectInstance("java/lang/ClassLoader"));
        };
        jvm.RegisterJniClass(std::move(d));
    }
    jvm.RegisterJniClass(JniClassDef{"android/app/Activity", "android/content/Context"});
    jvm.RegisterJniClass(JniClassDef{"android/content/res/AssetManager"});
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/CC_Activity";
        d.super_name = "android/app/Activity";
        d.static_methods["getNetworkConnectivity"] = [online](FakeJvm&, uint64_t, const auto&) {
            return JniVal::Int(online ? 2 : 1); // CONNECTION_TYPE_WIFI=2, CONNECTION_TYPE_NONE=1
        };
        d.static_methods["getMobileNetworkGeneration"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Int(0); };
        d.static_methods["getActivity"] = [&firemint](FakeJvm&, uint64_t, const auto&) {
            return JniVal::Obj(firemint.MainActivityHandle());
        };
        d.static_methods["canCallSuspendResume"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        jvm.RegisterJniClass(std::move(d));
    }

    // NetworkStatusMonitor (CONNECTION_TYPE_NONE=1, CONNECTION_TYPE_WIFI=2)
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/NetworkStatusMonitor";
        d.static_fields["CONNECTION_TYPE_NONE"] = JniVal::Int(1);
        d.static_fields["CONNECTION_TYPE_WIFI"] = JniVal::Int(2);
        d.static_fields["CONNECTION_TYPE_ETHERNET"] = JniVal::Int(6);
        d.static_methods["getNetworkConnectivity"] = [online](FakeJvm&, uint64_t, const auto&) {
            return JniVal::Int(online ? 2 : 1);
        };
        jvm.RegisterJniClass(std::move(d));
    }

    // CC_Component
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/CC_Component";
        uint64_t cc_inst = jvm.NewObjectInstance("com/firemonkeys/cloudcellapi/CC_Component");
        jvm.PinHandle(cc_inst);
        d.static_methods["GetInstance"] = [cc_inst](FakeJvm&, uint64_t, const auto&) { return JniVal::Obj(cc_inst); };
        d.static_methods["GetActivity"] = [&firemint](FakeJvm&, uint64_t, const auto&) {
            return JniVal::Obj(firemint.MainActivityHandle());
        };
        d.static_methods["getNetworkConnectivity"] = [online](FakeJvm&, uint64_t, const auto&) {
            return JniVal::Int(online ? 2 : 1);
        };
        d.static_methods["getIsUsingImmersiveMode"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(true); };
        d.static_methods["setIsUsingImmersiveMode"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["canCallSuspendResume"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["startDownloadService"] = [online](FakeJvm&, uint64_t, const auto&) {
            if (!online) {
                std::fprintf(stderr,
                             "[OFFLINE] RR3 requested asset download (suppressed in offline mode). "
                             "If stuck on 'Downloading assets', check that your com.ea.games.r3_row/.depot "
                             "matches your APK build, or enable Online mode for private servers.\n");
            } else if (IsVerboseLogging()) {
                std::fprintf(stdout, "[ONLINE] CC_Component.startDownloadService() active\n");
            }
            return JniVal::Void();
        };
        d.static_methods["stopDownloadService"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["setServiceStarted"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["openSettings"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["staticStartActivity"] = [](FakeJvm& j, uint64_t, const auto& a) {
            if (!a.empty()) OpenIntentUrlIfHttp(j, a[0].AsObj());
            return JniVal::Void();
        };
        d.static_methods["getStaticSystemService"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Obj(0); };
        d.static_methods["RequestMissingPermissions"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["runOnGLThreadonCloudell"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        jvm.RegisterJniClass(std::move(d));
    }

    // GetInfo
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/util/GetInfo";
        bool tv = cfg.android_tv_mode;
        d.static_methods["Initialize"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["IsInitialized"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(true); };
        d.static_methods["GetApiLevel"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Int(31); };
        d.static_methods["GetAdvertisingEnabled"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["GetAdvertisingID"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("")); };
        d.static_methods["GetImei"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("")); };
        d.static_methods["GetIsTablet"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(true); };
        d.static_methods["GetIsRunningOnTv"] = [tv](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(tv); };
        d.static_methods["GetDeviceCode"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("dm3q")); };
        d.static_methods["GetDeviceName"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("samsung SM-S918B")); };
        d.static_methods["GetDeviceManufacturer"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("samsung")); };
        d.static_methods["GetDeviceModel"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("SM-S918B")); };
        d.static_methods["GetDeviceBrand"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("samsung")); };
        d.static_methods["GetDeviceFirmwareVersion"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("12")); };
        const std::string build_ver = DetectInstalledGameVersion(cfg);
        d.static_methods["GetBuildVersion"] = [build_ver](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf(build_ver)); };
        d.static_methods["GetDeviceMacAddress"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("00:00:00:00:00:00")); };
        d.static_methods["GetPackageName"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("com.ea.games.r3_row")); };
        d.static_methods["GetIsAmazonDevice"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["GetIsChinaBuild"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["GetDeviceUID"] = [device_uid](FakeJvm& j, uint64_t, const auto&) {
            return JniVal::Obj(j.NewStringUtf(device_uid));
        };
        d.static_methods["GetLocalIp"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("127.0.0.1")); };
        d.static_methods["GetDeviceCountry"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("USA")); };
        d.static_methods["GetDeviceLanguage"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("en")); };
        d.static_methods["GetVolume"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Int(15); };
        d.static_methods["DoesPackageExist"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["IsPackageEnabled"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["GetRequestedPermissions"] = [](FakeJvm& j, uint64_t, const auto&) {
            return JniVal::Obj(j.NewObjectArray(0, "java/lang/String"));
        };
        d.static_methods["getAppInstallTime"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Long(1700000000000LL); };
        d.static_methods["getExternalStorageDir"] = [](FakeJvm& j, uint64_t, const auto&) {
            return JniVal::Obj(j.NewStringUtf("/storage/rr3"));
        };
        d.static_methods["getLegacyExternalStorageDirPath"] = d.static_methods["getExternalStorageDir"];
        d.static_methods["ShouldUseLegacyExternalFilesDir"] = [](FakeJvm& j, uint64_t, const auto&) {
            uint64_t b = j.NewObjectInstance("java/lang/Boolean");
            j.SetInstanceField(b, "value", JniVal::Bool(false));
            return JniVal::Obj(b);
        };
        jvm.RegisterJniClass(std::move(d));
    }

    // Cloudcell HttpRequest (blocks requests offline; uses async WinHTTP when online)
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/HttpRequest";
        d.create_native_state = []() -> std::any { return std::make_shared<CloudcellHttpReqState>(); };
        auto get_req = [](FakeJvm& j, uint64_t self) -> std::shared_ptr<CloudcellHttpReqState> {
            auto o = j.GetJniObject(self);
            if (!o) return nullptr;
            if (!o->native_state.has_value()) {
                o->native_state = std::make_shared<CloudcellHttpReqState>();
            }
            return std::any_cast<std::shared_ptr<CloudcellHttpReqState>>(o->native_state);
        };

        // HttpRequest.init(String ua, String method, String url, byte[] data, int readCap,
        //                  long cbPtr, boolean failOnErr, double serverTime, boolean sslCheck,
        //                  boolean addDefaultHeaders, int timeoutSec)
        const std::string http_app_ver = DetectInstalledGameVersion(cfg);
        d.methods["init"] = [online, get_req, http_app_ver](FakeJvm& j, uint64_t self, const auto& a) {
            auto st = get_req(j, self);
            if (!st) return JniVal::Void();
            st->default_app_version = http_app_ver;
            st->user_agent = a.size() > 0 ? j.GetStringUtf(a[0].AsObj()) : "";
            st->method = a.size() > 1 ? j.GetStringUtf(a[1].AsObj()) : "GET";
            st->url = a.size() > 2 ? j.GetStringUtf(a[2].AsObj()) : "";
            st->body.clear();
            if (a.size() > 3 && a[3].AsObj()) {
                if (auto bo = j.GetJniObject(a[3].AsObj())) st->body = bo->bytes;
            }
            st->read_capacity = (a.size() > 4 && a[4].AsInt() > 0) ? a[4].AsInt() : 65536;
            st->native_ptr = a.size() > 5 ? a[5].AsLong() : 0;
            st->fail_on_error_status = a.size() > 6 ? a[6].AsBool() : false;
            st->server_time = a.size() > 7 ? a[7].AsDouble() : 0.0;
            st->ssl_check = a.size() > 8 ? a[8].AsBool() : false;
            st->add_default_headers = a.size() > 9 ? a[9].AsBool() : false;
            int to_sec = a.size() > 10 ? a[10].AsInt() : 30;
            st->timeout_ms = (to_sec > 0) ? to_sec * 1000 : 30000;
            st->headers.clear();
            st->closed.store(false, std::memory_order_release);
            st->posted.store(false, std::memory_order_release);
            if (IsVerboseLogging()) {
                std::fprintf(stdout, "[%s] HttpRequest.init %s %s (body=%zuB)\n",
                             online ? "ONLINE" : "OFFLINE",
                             st->method.c_str(), st->url.c_str(), st->body.size());
            }
            return JniVal::Void();
        };
        d.methods["addHeader"] = [get_req](FakeJvm& j, uint64_t self, const auto& a) {
            auto st = get_req(j, self);
            if (st && a.size() >= 2) {
                st->headers.emplace_back(j.GetStringUtf(a[0].AsObj()), j.GetStringUtf(a[1].AsObj()));
            }
            return JniVal::Void();
        };
        d.methods["post"] = [online, get_req, &loader, &firemint](FakeJvm& j, uint64_t self, const auto&) {
            auto st = get_req(j, self);
            if (!st || st->native_ptr == 0 || st->closed.load(std::memory_order_acquire)) {
                return JniVal::Void();
            }
            if (st->posted.exchange(true)) return JniVal::Void();

            uint64_t err_cb = loader.FindExport("Java_com_firemonkeys_cloudcellapi_HttpRequest_errorCallback");
            uint64_t hdr_cb = loader.FindExport("Java_com_firemonkeys_cloudcellapi_HttpRequest_headerCallback");
            uint64_t data_cb = loader.FindExport("Java_com_firemonkeys_cloudcellapi_HttpRequest_dataCallback");
            uint64_t done_cb = loader.FindExport("Java_com_firemonkeys_cloudcellapi_HttpRequest_completeCallback");
            if (!err_cb) err_cb = loader.FindExport("Java_com_firemonkeys_cloudcellapi_CC_1HttpRequest_1Class_errorCallback");
            if (!hdr_cb) hdr_cb = loader.FindExport("Java_com_firemonkeys_cloudcellapi_CC_1HttpRequest_1Class_headerCallback");
            if (!data_cb) data_cb = loader.FindExport("Java_com_firemonkeys_cloudcellapi_CC_1HttpRequest_1Class_dataCallback");
            if (!done_cb) done_cb = loader.FindExport("Java_com_firemonkeys_cloudcellapi_CC_1HttpRequest_1Class_completeCallback");

            if (!online) {
                if (err_cb) {
                    j.PinHandle(self);
                    firemint.PostGlCallback([&j, err_cb, self, st]() {
                        if (!st->closed.load(std::memory_order_acquire)) {
                            j.Cpu().CallGuestTyped(err_cb, {
                                GuestCallArg::Ptr(j.GetJniEnvGuestPtr()),
                                GuestCallArg::Ptr(self),
                                GuestCallArg::U64(static_cast<uint64_t>(st->native_ptr)),
                                GuestCallArg::I32(-1)
                            });
                        }
                    });
                }
                return JniVal::Void();
            }

            j.PinHandle(self);
            std::thread([&j, &firemint, self, st, err_cb, hdr_cb, data_cb, done_cb]() {
                auto result = std::make_shared<CloudcellHttpResult>(ExecuteWinHttpRequest(st));
                if (IsVerboseLogging()) {
                    std::fprintf(stdout, "[ONLINE] HTTP %s %s -> status=%d (%zu bytes, ok=%d)\n",
                                 st->method.c_str(), st->url.c_str(), result->http_status,
                                 result->resp_body.size(), result->network_ok ? 1 : 0);
                }
                firemint.PostGlCallback([&j, self, st, result, err_cb, hdr_cb, data_cb, done_cb]() {
                    if (st->closed.load(std::memory_order_acquire)) return;
                    const uint64_t env = j.GetJniEnvGuestPtr();
                    const uint64_t nptr = static_cast<uint64_t>(st->native_ptr);
                    if (!result->network_ok) {
                        if (err_cb) {
                            j.Cpu().CallGuestTyped(err_cb, {
                                GuestCallArg::Ptr(env), GuestCallArg::Ptr(self),
                                GuestCallArg::U64(nptr), GuestCallArg::I32(-1)
                            });
                        }
                        return;
                    }
                    if (hdr_cb) {
                        auto hmap = std::make_shared<JavaHeaderMapState>();
                        hmap->entries = result->resp_headers;
                        uint64_t map_obj = j.NewObjectInstance("java/util/Map", hmap);
                        j.Cpu().CallGuestTyped(hdr_cb, {
                            GuestCallArg::Ptr(env), GuestCallArg::Ptr(self),
                            GuestCallArg::U64(nptr),
                            GuestCallArg::I32(static_cast<int32_t>(result->content_length)),
                            GuestCallArg::Ptr(map_obj)
                        });
                    }
                    if (st->closed.load(std::memory_order_acquire)) return;
                    if (st->fail_on_error_status && result->http_status >= 400) {
                        if (err_cb) {
                            j.Cpu().CallGuestTyped(err_cb, {
                                GuestCallArg::Ptr(env), GuestCallArg::Ptr(self),
                                GuestCallArg::U64(nptr), GuestCallArg::I32(result->http_status)
                            });
                        }
                        return;
                    }
                    if (data_cb && !result->resp_body.empty()) {
                        const size_t cap = static_cast<size_t>(std::max(4096, st->read_capacity));
                        for (size_t off = 0; off < result->resp_body.size(); off += cap) {
                            if (st->closed.load(std::memory_order_acquire)) return;
                            const size_t n = std::min(cap, result->resp_body.size() - off);
                            uint64_t jba = j.NewByteArray(result->resp_body.data() + off, n);
                            j.Cpu().CallGuestTyped(data_cb, {
                                GuestCallArg::Ptr(env), GuestCallArg::Ptr(self),
                                GuestCallArg::U64(nptr), GuestCallArg::Ptr(jba),
                                GuestCallArg::I32(static_cast<int32_t>(n))
                            });
                        }
                    }
                    if (st->closed.load(std::memory_order_acquire)) return;
                    if (done_cb) {
                        j.Cpu().CallGuestTyped(done_cb, {
                            GuestCallArg::Ptr(env), GuestCallArg::Ptr(self),
                            GuestCallArg::U64(nptr), GuestCallArg::I32(result->http_status)
                        });
                    }
                });
            }).detach();
            return JniVal::Void();
        };
        d.methods["close"] = [get_req](FakeJvm& j, uint64_t self, const auto&) {
            if (auto st = get_req(j, self)) st->closed.store(true, std::memory_order_release);
            return JniVal::Void();
        };
        d.methods["shutdown"] = d.methods["close"];
        d.methods["isClosed"] = [get_req](FakeJvm& j, uint64_t self, const auto&) {
            auto st = get_req(j, self);
            return JniVal::Bool(!st || st->closed.load(std::memory_order_acquire));
        };
        d.methods["getSSLCheck"] = [get_req](FakeJvm& j, uint64_t self, const auto&) {
            auto st = get_req(j, self);
            return JniVal::Bool(st && st->ssl_check);
        };
        d.methods["setClosedBySSLCheck"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.methods["getServerTime"] = [get_req](FakeJvm& j, uint64_t self, const auto&) {
            auto st = get_req(j, self);
            return JniVal::Double(st ? st->server_time : 0.0);
        };
        d.methods["getTimeoutMilliseconds"] = [get_req](FakeJvm& j, uint64_t self, const auto&) {
            auto st = get_req(j, self);
            return JniVal::Int(st ? st->timeout_ms : 30000);
        };
        JniClassDef legacy_http = d;
        legacy_http.name = "com/firemonkeys/cloudcellapi/CC_HttpRequest_Class";
        jvm.RegisterJniClass(std::move(d));
        jvm.RegisterJniClass(std::move(legacy_http));
    }

    // Cloudcell logging
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/Logging";
        auto log_fn = [](const char* lvl) -> JniMethodFn {
            return [lvl](FakeJvm& j, uint64_t, const auto& a) {
                std::string tag = a.size() > 0 ? j.GetStringUtf(a[0].AsObj()) : "CC";
                std::string msg = a.size() > 1 ? j.GetStringUtf(a[1].AsObj()) : "";
                if (IsVerboseLogging()) {
                    std::fprintf(stdout, "[CC_%s] %s: %s\n", lvl, tag.c_str(), msg.c_str());
                }
                return JniVal::Void();
            };
        };
        d.static_methods["CC_INFO"] = log_fn("INFO");
        d.static_methods["CC_ERROR"] = log_fn("ERR");
        d.static_methods["CC_WARN"] = log_fn("WARN");
        d.static_methods["CC_TRACE"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        jvm.RegisterJniClass(std::move(d));
    }

    // AndroidAccountManager, GooglePlayWorker, FacebookWorker, AssetManagerService, Prompts, UI
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/AndroidAccountManager";
        uint64_t inst = jvm.NewObjectInstance("com/firemonkeys/cloudcellapi/AndroidAccountManager");
        jvm.PinHandle(inst);
        d.static_methods["getInstance"] = [inst](FakeJvm&, uint64_t, const auto&) { return JniVal::Obj(inst); };
        d.methods["Constructor"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.methods["IsLoggedIn"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.methods["Login"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.methods["isLoggedIn"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.methods["getAccountName"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("")); };
        d.methods["getAccountType"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("")); };
        d.methods["login"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.methods["logout"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.methods["onResume"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/GooglePlayWorker";
        d.static_methods["isSignedIn"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["isAvailable"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["isGooglePlayServicesAvailable"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["IsInitialPhaseComplete"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(true); };
        d.static_methods["GetSessionChanged"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["IsSignedIn"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.methods["Constructor"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.methods["IsInitialPhaseComplete"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(true); };
        d.methods["GetSessionChanged"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.methods["GetSessionValid"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.methods["GetCurrentPlayer"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Obj(0); };
        d.static_methods["SignIn"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["SignOut"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["signIn"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["signOut"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["onStart"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["onStop"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        jvm.RegisterJniClass(std::move(d));
    }
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/FacebookWorker";
        d.static_methods["isLoggedIn"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        d.static_methods["login"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        d.static_methods["logout"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        jvm.RegisterJniClass(std::move(d));
    }
    jvm.RegisterJniClass(JniClassDef{"com/firemonkeys/cloudcellapi/FacebookWorker$AvatarInfo"});
    jvm.RegisterJniClass(JniClassDef{"com/firemonkeys/cloudcellapi/AndroidAssetManagerService"});
    jvm.RegisterJniClass(JniClassDef{"com/firemonkeys/cloudcellapi/AppPromptManager"});
    {
        JniClassDef d;
        d.name = "com/firemonkeys/cloudcellapi/UserInterfaceManager";
        auto wb_create = [](FakeJvm& j, uint64_t, const auto&) {
            uint64_t h = j.NewObjectInstance("android/webkit/WebView");
            j.PinHandle(h);
            return JniVal::Obj(h);
        };
        auto wb_open = [](FakeJvm& j, uint64_t, const auto& a) {
            if (a.size() >= 3) {
                std::string base = j.GetStringUtf(a[1].AsObj());
                std::string path = j.GetStringUtf(a[2].AsObj());
                std::string full = (!path.empty() &&
                                    (path.rfind("http://", 0) == 0 || path.rfind("https://", 0) == 0))
                                       ? path
                                       : (base + path);
                OpenBrowserUrlIfHttp(full);
            } else if (a.size() >= 2) {
                OpenBrowserUrlIfHttp(j.GetStringUtf(a[1].AsObj()));
            } else if (a.size() == 1) {
                OpenBrowserUrlIfHttp(j.GetStringUtf(a[0].AsObj()));
            }
            return JniVal::Void();
        };
        d.methods["WebBrowserCreate"] = wb_create;
        d.static_methods["WebBrowserCreate"] = wb_create;
        d.methods["WebBrowserOpenUrl"] = wb_open;
        d.static_methods["WebBrowserOpenUrl"] = wb_open;
        jvm.RegisterJniClass(std::move(d));
    }
    jvm.RegisterJniClass(JniClassDef{"android/webkit/WebView"});
    {
        JniClassDef d;
        d.name = "com/ea/nimble/WebView";
        auto open_any = [](FakeJvm& j, uint64_t, const auto& a) {
            for (const auto& arg : a) {
                std::string s = j.GetStringUtf(arg.AsObj());
                if (!s.empty()) OpenBrowserUrlIfHttp(s);
            }
            return JniVal::Void();
        };
        d.methods["display"] = open_any;
        d.static_methods["display"] = open_any;
        d.methods["show"] = open_any;
        d.static_methods["show"] = open_any;
        jvm.RegisterJniClass(std::move(d));
    }

    // Nimble, Push, GluAnalytics, Ads, Notifications (offline no-op stubs)
    const char* kStubClasses[] = {
        "com/ea/nimble/bridge/NimbleCppComponentRegistrar",
        "com/ea/nimble/INimbleLocalNotifications",
        "com/ea/nimble/NimbleLocalNotifications",
        "com/ea/nimble/pushtng/IPushNotification",
        "com/ea/nimble/pushtng/PushNotification",
        "com/firemint/realracing/Fiksu",
        "com/firemint/realracing/NimbleManager",
        "com/firemint/realracing/GoogleNativeAdManager",
        "com/firemint/realracing/LocalNotificationsCenter",
        "com/firemonkeys/cloudcellapi/UserInterfaceManager_Class",
        "com/firemonkeys/cloudcellapi/CC_AmazonStoreWorker_Class",
        "com/firemonkeys/cloudcellapi/CC_AppPromptManager_Class",
        "com/firemonkeys/cloudcellapi/CC_FacebookWorker_Class",
        "com/firemonkeys/cloudcellapi/CC_GCM_Helper_Class",
        "com/firemonkeys/cloudcellapi/CC_GoogleAdManager_Class",
        "com/firemonkeys/cloudcellapi/CC_GooglePlusWorker_Class",
        "com/firemonkeys/cloudcellapi/CC_GoogleStoreServiceV3_Class",
        "com/firemonkeys/cloudcellapi/Consts",
        "com/firemonkeys/cloudcellapi/util/SkuDetails",
        "com/glu/plugins/gluanalytics/AnalyticsFactory",
        "com/glu/plugins/gluanalytics/GeoLocation",
        "com/glu/plugins/gluanalytics/PerfMeasure",
        "csdk/glucentralservices/util/AndroidPlatform",
        "csdk/glucentralservices/eventbus/ServerEventBus",
        "csdk/gluads/GluAdsNativeBridge",
        "csdk/gluads/Reward",
        "csdk/glucustomersupport/NativeBridge",
        "csdk/glucustomersupport/Consts",
    };
    for (const char* nm : kStubClasses) {
        JniClassDef d;
        d.name = nm;
        auto noop = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
        auto ret_false = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Bool(false); };
        auto ret_empty = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("")); };
        if (std::string(nm) == "com/ea/nimble/bridge/NimbleCppComponentRegistrar") {
            d.static_methods["register"] = noop;
        } else if (std::string(nm) == "com/firemint/realracing/Fiksu") {
            d.static_methods["initialize"] = noop;
            d.static_methods["uploadPurchaseEvent"] = noop;
            d.static_methods["updateClientID"] = noop;
        } else if (std::string(nm) == "com/firemint/realracing/NimbleManager") {
            d.static_methods["setEnableTracking"] = noop;
            d.static_methods["uploadMtxEvent"] = noop;
            d.static_methods["getEADeviceID"] = ret_empty;
            d.static_methods["getSynergyID"] = ret_empty;
        } else if (std::string(nm) == "com/firemonkeys/cloudcellapi/CC_FacebookWorker_Class") {
            d.methods["Constructor"] = noop;
            d.methods["GetSessionValid"] = ret_false;
            d.methods["GetLoginInProgress"] = ret_false;
            d.methods["Login"] = noop;
            d.methods["Logout"] = noop;
        } else if (std::string(nm) == "com/firemonkeys/cloudcellapi/CC_GooglePlusWorker_Class") {
            d.methods["Constructor"] = noop;
            d.methods["GetLoginInProgress"] = ret_false;
            d.methods["GetSessionValid"] = ret_false;
            d.methods["GetSessionChanged"] = ret_false;
            d.methods["GetPersonId"] = ret_empty;
            d.methods["GetPersonName"] = ret_empty;
            d.methods["Login"] = noop;
            d.methods["Logout"] = noop;
        } else if (std::string(nm) == "com/firemonkeys/cloudcellapi/CC_GoogleStoreServiceV3_Class" ||
                   std::string(nm) == "com/firemonkeys/cloudcellapi/CC_GoogleAdManager_Class") {
            d.methods["Constructor"] = noop;
        } else if (std::string(nm) == "com/firemonkeys/cloudcellapi/CC_GCM_Helper_Class") {
            d.methods["setSenderID"] = noop;
            d.methods["RegisterApplicationForPushNotifications"] = noop;
        } else if (std::string(nm) == "com/firemonkeys/cloudcellapi/Consts") {
            d.static_methods["enableLog"] = noop;
        } else if (std::string(nm) == "com/firemint/realracing/LocalNotificationsCenter") {
            d.static_methods["showNotification"] = noop;
            d.static_methods["CancelAllNotifications"] = noop;
            d.static_methods["CancelNotification"] = noop;
            d.static_methods["SaveNotifications"] = noop;
            d.static_methods["LoadNotifications"] = noop;
        } else if (std::string(nm) == "csdk/glucentralservices/util/AndroidPlatform") {
            d.methods["getGpuDeviceVendor"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("PC")); };
            d.methods["getGpuDeviceName"] = [](FakeJvm& j, uint64_t, const auto&) { return JniVal::Obj(j.NewStringUtf("Direct3D 11")); };
            d.methods["sendHTTPRequest"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
            d.methods["scheduleEvent"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
            d.methods["downloadFile"] = [](FakeJvm&, uint64_t, const auto&) { return JniVal::Void(); };
            auto open_url = [](FakeJvm& j, uint64_t, const auto& a) {
                for (const auto& arg : a) {
                    std::string s = j.GetStringUtf(arg.AsObj());
                    if (!s.empty()) OpenBrowserUrlIfHttp(s);
                }
                return JniVal::Void();
            };
            d.methods["openURL"] = open_url;
            d.static_methods["openURL"] = open_url;
            d.methods["showWebView"] = open_url;
            d.static_methods["showWebView"] = open_url;
        }
        jvm.RegisterJniClass(std::move(d));
    }
}
