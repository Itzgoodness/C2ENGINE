// detector/main.cpp
// Passive beacon detector — Phase 1 (timing/CV) + Phase 2 (payload entropy)

#include <pcap.h>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <ctime>
#include <map>
#include <vector>
#include <string>
#include <arpa/inet.h>   // inet_ntop — added for Phase 2

// ── Network header structs ────────────────────────────────────────────────────
// Unchanged from Phase 1

struct EthHeader {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t type;
};

struct IpHeader {
    uint8_t  ver_ihl;
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dst_addr;
};

struct TcpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_offset;
    uint8_t  flags;       // SYN=0x02, ACK=0x10, PSH=0x08, FIN=0x01, RST=0x04
    uint16_t window;
    uint16_t checksum;
    uint16_t urg_ptr;
};

// ── Detection config ──────────────────────────────────────────────────────────
static const uint16_t WATCH_PORT    = 4444;
static const int      MIN_SAMPLES   = 5;
static const double   CV_THRESHOLD  = 0.7;

// Phase 2 thresholds
// Why these values:
//   AES-CBC output is indistinguishable from random bytes → H ≈ 7.8–8.0
//   Base64-encoded ciphertext → H ≈ 5.5–6.0  (not what our agent does)
//   Plaintext HTTP bodies → H ≈ 3.5–5.5
//   We set WARN at 7.2 to catch AES with some margin, ALERT at 7.6 for
//   high-confidence ciphertext. MIN_BODY is 16 because that's one AES block —
//   anything smaller can't be a complete ciphertext.
static const double   ENTROPY_WARN  = 7.2;
static const double   ENTROPY_ALERT = 7.6;
static const size_t   MIN_BODY_LEN  = 16;

// ── Per-IP state ──────────────────────────────────────────────────────────────
struct IpState {
    double              last_seen;
    std::vector<double> intervals;
    bool                flagged;
};

static std::map<std::string, IpState> ip_table;

// ── Statistics helpers ────────────────────────────────────────────────────────
// Unchanged from Phase 1

double mean(const std::vector<double>& v) {
    double sum = 0;
    for (double x : v) sum += x;
    return sum / v.size();
}

double stddev(const std::vector<double>& v, double m) {
    double sum = 0;
    for (double x : v) sum += (x - m) * (x - m);
    return sqrt(sum / v.size());
}

// ── ip_to_string ──────────────────────────────────────────────────────────────
// Kept for backward compat with Phase 1 map keys.
// For display we use inet_ntop in Phase 2 — same result, standard function.
std::string ip_to_string(uint32_t ip) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
             (ip) & 0xFF,
             (ip >>  8) & 0xFF,
             (ip >> 16) & 0xFF,
             (ip >> 24) & 0xFF);
    return std::string(buf);
}

// ═════════════════════════════════════════════════════════════════════════════
// PHASE 2: Payload entropy analysis
// ═════════════════════════════════════════════════════════════════════════════

// ── shannon_entropy ───────────────────────────────────────────────────────────
// Computes H = -Σ p_i * log2(p_i) over 256 possible byte values.
//
// The loop builds a frequency table first (O(n)), then iterates 256 buckets
// to compute entropy (O(1) relative to input size). Total O(n).
//
// Why skip freq[i]==0? Because lim(p→0) p*log2(p) = 0 mathematically,
// but log2(0) is -∞ in floating point — we'd get NaN. Skipping is correct.
//
double shannon_entropy(const uint8_t* data, size_t len) {
    if (len == 0) return 0.0;

    size_t freq[256] = {};
    for (size_t i = 0; i < len; i++)
        freq[data[i]]++;

    double H = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = (double)freq[i] / (double)len;
        H -= p * log2(p);
    }
    return H;
}

// ── extract_http_body ─────────────────────────────────────────────────────────
// HTTP/1.1 separates headers from body with "\r\n\r\n".
// We scan for that 4-byte sequence and return a pointer past it.
//
// Returns pointer to first body byte and body length.
// Returns {nullptr, 0} if no separator found (not HTTP, or headers incomplete).
//
// Note: this is intentionally minimal. We don't parse Content-Length or
// Transfer-Encoding — we just want the bytes after the header block.
// For a real IDS you'd need to handle chunked encoding etc., but for
// detecting our own agent's traffic this is sufficient.
//
std::pair<const uint8_t*, size_t>
extract_http_body(const uint8_t* payload, size_t len) {
    // Need at least 4 bytes for the separator
    if (len < 4) return {nullptr, 0};

    for (size_t i = 0; i <= len - 4; i++) {
        if (payload[i]   == '\r' &&
            payload[i+1] == '\n' &&
            payload[i+2] == '\r' &&
            payload[i+3] == '\n')
        {
            const uint8_t* body     = payload + i + 4;
            size_t         body_len = len - (i + 4);
            return {body, body_len};
        }
    }
    return {nullptr, 0};
}

// ── analyze_entropy ───────────────────────────────────────────────────────────
// Called for every TCP data packet (PSH flag set).
// Extracts the HTTP body, measures entropy, prints findings.
//
// src_ip/dst_ip are already-converted strings passed in from packet_handler
// so we don't repeat the inet_ntop call.
//
void analyze_entropy(const uint8_t* tcp_payload, size_t payload_len,
                     const std::string& src_ip, uint16_t src_port,
                     const std::string& dst_ip, uint16_t dst_port)
{
    if (payload_len == 0) return;

    // Try to peel off the HTTP headers
    auto [body, body_len] = extract_http_body(tcp_payload, payload_len);

    // If no HTTP separator found, fall back to analysing the whole payload.
    // This handles cases where the TCP segment starts mid-stream (unlikely
    // on loopback but possible on real interfaces due to segmentation).
    if (body == nullptr) {
        body     = tcp_payload;
        body_len = payload_len;
    }

    // Skip if too short — one AES block is the minimum meaningful ciphertext
    if (body_len < MIN_BODY_LEN) return;

    double H = shannon_entropy(body, body_len);

    // Determine severity
    const char* label;
    const char* marker;
    if (H >= ENTROPY_ALERT) {
        label  = "*** ALERT: HIGH ENTROPY — likely ciphertext";
        marker = "!!!";
    } else if (H >= ENTROPY_WARN) {
        label  = "**  WARN:  elevated entropy — possibly encrypted";
        marker = "!! ";
    } else {
        label  = "    OK:    normal entropy";
        marker = "   ";
    }

    printf("[E] %s %s:%u → %s:%u  body=%4zu B  H=%.3f  %s\n",
           marker,
           src_ip.c_str(), src_port,
           dst_ip.c_str(), dst_port,
           body_len, H, label);
}

// ═════════════════════════════════════════════════════════════════════════════
// packet_handler — unified handler for Phase 1 + Phase 2
// ═════════════════════════════════════════════════════════════════════════════
//
// With Phase 2 we can no longer filter only SYNs at the BPF level — data
// packets have PSH+ACK, not SYN. We now capture ALL TCP on the port and
// dispatch inside this function based on flags.
//
void packet_handler(u_char* user,
                    const struct pcap_pkthdr* header,
                    const u_char* data)
{
    (void)user;

    // ── Parse Ethernet ────────────────────────────────────────────────────────
    if (header->caplen < sizeof(EthHeader)) return;
    const EthHeader* eth = (const EthHeader*)data;
    if (ntohs(eth->type) != 0x0800) return;   // IPv4 only

    // ── Parse IP ──────────────────────────────────────────────────────────────
    const u_char* ip_start = data + sizeof(EthHeader);
    if (header->caplen < sizeof(EthHeader) + sizeof(IpHeader)) return;
    const IpHeader* ip = (const IpHeader*)ip_start;
    if (ip->protocol != 6) return;             // TCP only

    int ip_hdr_len = (ip->ver_ihl & 0x0F) * 4;

    // ── Parse TCP ─────────────────────────────────────────────────────────────
    const u_char* tcp_start = ip_start + ip_hdr_len;
    size_t tcp_offset = tcp_start - data;
    if (header->caplen < tcp_offset + sizeof(TcpHeader)) return;
    const TcpHeader* tcp = (const TcpHeader*)tcp_start;

    // Only look at our target port
    // For SYNs we watch dst_port (inbound connections to server)
    // For data we watch both directions: agent→server and server→agent
    uint16_t sport = ntohs(tcp->src_port);
    uint16_t dport = ntohs(tcp->dst_port);
    if (sport != WATCH_PORT && dport != WATCH_PORT) return;

    // Extract IP strings once — used by both paths
    char src_buf[INET_ADDRSTRLEN], dst_buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->src_addr, src_buf, sizeof(src_buf));
    inet_ntop(AF_INET, &ip->dst_addr, dst_buf, sizeof(dst_buf));
    std::string src_ip(src_buf);
    std::string dst_ip(dst_buf);

    // TCP flags
    bool is_syn = (tcp->flags & 0x02) != 0;
    bool is_ack = (tcp->flags & 0x10) != 0;
    bool is_psh = (tcp->flags & 0x08) != 0;

    // ── TCP payload extraction ─────────────────────────────────────────────────
    // data_offset is in the top 4 bits of the data_offset field (confusingly
    // named — it IS the TCP header length field, just renamed here from Phase 1).
    // Shift right 4 and multiply by 4 to get bytes.
    int tcp_hdr_len = (tcp->data_offset >> 4) * 4;
    const u_char* tcp_payload     = tcp_start + tcp_hdr_len;
    size_t        tcp_payload_len = 0;

    size_t total_header = tcp_offset + tcp_hdr_len;
    if (header->caplen > total_header)
        tcp_payload_len = header->caplen - total_header;

    // ── PATH A: SYN packet → Phase 1 timing analysis ──────────────────────────
    if (is_syn && !is_ack) {
        // Only track inbound connections (dst = server port)
        if (dport != WATCH_PORT) return;

        double now = (double)header->ts.tv_sec +
                     (double)header->ts.tv_usec / 1000000.0;

        IpState& state = ip_table[src_ip];

        if (state.last_seen > 0) {
            double interval = now - state.last_seen;

            // Filter sub-0.5s reconnects (RESULT connection in same beacon cycle)
            if (interval < 0.5) {
                state.last_seen = now;
                return;
            }

            state.intervals.push_back(interval);
            printf("[T] %s → interval %.2fs  (samples: %zu)\n",
                   src_ip.c_str(), interval, state.intervals.size());
        } else {
            printf("[+] First SYN from %s\n", src_ip.c_str());
        }
        state.last_seen = now;

        // Analyse once we have enough samples
        if ((int)state.intervals.size() >= MIN_SAMPLES && !state.flagged) {
            double m  = mean(state.intervals);
            double sd = stddev(state.intervals, m);
            double cv = (m > 0) ? (sd / m) : 999.0;

            printf("[*] %s — mean=%.2fs  stddev=%.2fs  CV=%.3f\n",
                   src_ip.c_str(), m, sd, cv);

            if (cv < CV_THRESHOLD) {
                printf("\n");
                printf("  ╔══════════════════════════════════════╗\n");
                printf("  ║   ⚠  BEACON DETECTED                 ║\n");
                printf("  ║   IP:      %-26s║\n", src_ip.c_str());
                printf("  ║   Mean:    %-6.2fs                   ║\n", m);
                printf("  ║   Std dev: %-6.2fs                   ║\n", sd);
                printf("  ║   CV:      %-6.3f (threshold: %.1f)  ║\n",
                       cv, CV_THRESHOLD);
                printf("  ╚══════════════════════════════════════╝\n\n");
                state.flagged = true;
            }
        }
        return;  // SYN path done — don't fall through to entropy
    }

    // ── PATH B: PSH+ACK packet → Phase 2 entropy analysis ────────────────────
    //
    // PSH (push) flag means the sender is telling TCP to flush the buffer to
    // the application immediately. In practice, HTTP request/response bodies
    // always have PSH set on the final segment — it's the reliable way to
    // identify "this packet contains application data" at the pcap level.
    //
    if (is_psh && is_ack && tcp_payload_len > 0) {
        analyze_entropy(tcp_payload, tcp_payload_len,
                        src_ip, sport,
                        dst_ip, dport);
    }
}

// ── main ──────────────────────────────────────────────────────────────────────
int main(int argc, char* argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];

    const char* dev = (argc > 1) ? argv[1] : "lo";

    printf("[*] Beacon detector starting on interface: %s\n", dev);
    printf("[*] Watching port %d\n", WATCH_PORT);
    printf("[*] Phase 1 — CV threshold %.1f, flag after %d samples\n",
           CV_THRESHOLD, MIN_SAMPLES);
    printf("[*] Phase 2 — entropy WARN=%.1f ALERT=%.1f\n\n",
           ENTROPY_WARN, ENTROPY_ALERT);

    pcap_t* handle = pcap_open_live(dev, 65535, 1, 1000, errbuf);
    if (!handle) {
        printf("[!] pcap_open_live failed: %s\n", errbuf);
        printf("[!] Run as root: sudo ./detector\n");
        return 1;
    }

    // ── BPF filter update ─────────────────────────────────────────────────────
    // Phase 1 used: "tcp dst port 4444"  (SYNs only, inbound)
    // Phase 2 needs both directions and data packets too.
    // "tcp port 4444" captures all TCP in either direction on port 4444.
    // The kernel still does the filtering — we just widened the expression.
    //
    char filter[64];
    snprintf(filter, sizeof(filter), "tcp port %d", WATCH_PORT);

    struct bpf_program fp;
    if (pcap_compile(handle, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) != 0) {
        printf("[!] pcap_compile: %s\n", pcap_geterr(handle));
        return 1;
    }
    if (pcap_setfilter(handle, &fp) != 0) {
        printf("[!] pcap_setfilter: %s\n", pcap_geterr(handle));
        return 1;
    }
    pcap_freecode(&fp);

    printf("[*] Listening... (Ctrl+C to stop)\n\n");

    pcap_loop(handle, -1, packet_handler, nullptr);

    pcap_close(handle);
    return 0;
}
