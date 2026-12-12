# Security boundary implementation notes

## Stage 1: URL and address policy

The operator supplies exact authorized hostnames using TargetScope. Initial requests are root-only, and redirect paths must be explicitly allowed. ASCII hostnames, matching default ports, HTTP(S), and simple literal paths are the only supported inputs. Unicode, encoded paths, query strings, credentials, fragments, and IP literals are deliberately unsupported in this MVP.

ScopedURL represents syntax and scope validation only. It is not an approved network destination. No network I/O occurs in these modules. The DNS resolver must validate all returned addresses, and the transport must pin the connection to an approved numeric address while preserving HTTP hostname and TLS identity. A DNS check alone does not prevent DNS rebinding.

The IP policy conservatively denies special-purpose addresses, even some globally reachable special assignments, and rejects mapped IPv4 and IPv6 transition forms. All DNS answers are evaluated; empty, mixed, invalid or oversized results fail closed. This policy may reject legitimate special-use destinations and is not a guarantee of actual routing or network isolation.

The next stage must implement bounded DNS, a validated destination type, pinned transport, redirect downgrade checks, resource budgets and isolated integration tests. External scanning remains disabled until the complete boundary is validated. Lab mode is a separate future path; do not weaken external policy for lab tests.

References:
- [OWASP SSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [IANA IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry)
- [IANA IPv6 special-purpose registry](https://www.iana.org/assignments/iana-ipv6-special-registry)


## Stage 2: Bounded DNS resolution

DNSResolver accepts an operator-authorized URL and resolves A and AAAA using a
shared three-second maximum lifetime, capped by the optional monotonic scan
deadline. It disables search-domain expansion and distinguishes an absent record
family (NODATA) from resolution failure. It validates every returned address and
denies incomplete, mixed unsafe, oversized or empty results. No real network
queries are needed in unit tests.

ValidatedTarget carries the canonical URL and immutable approved addresses. The
transport must dial selected_ip while preserving the original hostname for HTTP
and TLS, with no independent destination lookup. The class is an internal data
contract, not an unforgeable authorization token. Transport integration and
redirect downgrade checks remain pending, and external scanning stays disabled.

Reference: [dnspython resolver API](https://dnspython.readthedocs.io/en/stable/resolver-class.html).


## Stage 3: Request budget and single-hop transport

ScanBudget enforces a monotonic 30-second deadline and counts HTTP attempts,
separate TLS attempts and redirect hops. Each transfer is limited to five
seconds and each connect phase to three seconds or the remaining budget,
whichever is shorter. This is per-scan accounting, not API rate limiting.

SecureHTTPTransport uses a fresh curl handle, a single numeric RESOLVE mapping,
an open-socket guard and a secondary connected-peer check. The original hostname
remains in the URL for HTTP Host and TLS verification. Proxies, netrc, automatic
redirects and connection reuse are disabled. HTTP/1.1 is deliberately selected
for predictable header framing in this initial implementation.

Header bytes (including interim headers and trailers) are limited to 64 KiB;
body bytes to 512 KiB. Raw bodies are discarded. Ordered final header pairs
preserve duplicates and are transient internal evidence only; no raw headers
should be persisted or exposed to clients. Exceeding a cap aborts the transfer.
The current code does not implement partial observations after aborted transfers.

Only mocked unit tests accompany this stage. A controlled lab integration gate
must verify actual socket callback behavior, pinned connections, TLS trust,
proxy isolation and response limits against real libcurl. Redirect and TLS
collector implementations remain pending. No scanning API is enabled.

References:
- [libcurl RESOLVE](https://curl.se/libcurl/c/CURLOPT_RESOLVE.html)
- [PycURL callbacks](https://pycurl.github.io/docs/latest/callbacks.html)
