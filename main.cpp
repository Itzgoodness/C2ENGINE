// detector/main.cpp
// Passive beacon regularity detector.
// Captures TCP SYN packets on a target port and flags IPs whose
// connection intervals show low variance — the signature of a C2 beacon.

#include <pcap.h>           // libpcap — packet capture
#include <cstdio>
#include <cstring>
#include <cmath>            // sqrt()
#include <ctime>
#include <map>              // std::map — one entry per source IP
#include <vector>           // std::vector — stores intervals per IP
#include <string>

// ── Network header structs ────────────────────────────────────────────────────
// libpcap gives us raw bytes — we cast them to these structs to read fields.
// These match the actual byte layout of Ethernet + IP + TCP headers.

// Ethernet header — 14 bytes
struct EthHeader {
    uint8_t  dst[6];    // destination MAC
    uint8_t  src[6];    // source MAC
    uint16_t type;      // 0x0800 = IPv4
};

// IPv4 header — 20 bytes minimum
struct IpHeader {
    uint8_t  ver_ihl;   // version (4 bits) + header length in 32-bit words (4 bits)
    uint8_t  tos;       // type of service
    uint16_t tot_len;   // total packet length
    uint16_t id;        // identification
    uint16_t frag_off;  // fragment offset
    uint8_t  ttl;       // time to live
    uint8_t  protocol;  // 6 = TCP
    uint16_t checksum;
    uint32_t src_addr;  // source IP — 4 bytes
    uint32_t dst_addr;  // destination IP
};

// TCP header — 20 bytes minimum
struct TcpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_offset;  // header length in 32-bit words (top 4 bits)
    uint8_t  flags;        // SYN=0x02, ACK=0x10, FIN=0x01, RST=0x04
    uint16_t window;
    uint16_t checksum;
    uint16_t urg_ptr;
};

// ── Detection config ──────────────────────────────────────────────────────────
static const uint16_t WATCH_PORT   = 4444;   // port to monitor
static const int      MIN_SAMPLES  = 5;       // need at least 5 intervals to judge
static const double   CV_THRESHOLD = 0.7;     // CV below this = beacon suspected
                                               // 0.4 = 40% variation — tunable

// ── Per-IP state ──────────────────────────────────────────────────────────────
struct IpState {
    double              last_seen;    // timestamp of last SYN from this IP
    std::vector<double> intervals;    // time between consecutive SYNs in seconds
    bool                flagged;      // have we already printed a warning?
};

// Map from IP string to its state
static std::map<std::string, IpState> ip_table;

// ── Statistics helpers ────────────────────────────────────────────────────────
double mean(const std::vector<double>& v) {
    double sum = 0;
    for (double x : v) sum += x;
    return sum / v.size();
}

double stddev(const std::vector<double>& v, double m) {
    double sum = 0;
    for (double x : v) sum += (x - m) * (x - m);
    // population stddev — divide by n, not n-1
    // we want to measure this specific sample, not estimate a population
    return sqrt(sum / v.size());
}

// ── ip_to_string ──────────────────────────────────────────────────────────────
// Converts a 32-bit network-order IP to "x.x.x.x" string
std::string ip_to_string(uint32_t ip) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
             (ip) & 0xFF,
             (ip >> 8)  & 0xFF,
             (ip >> 16) & 0xFF,
             (ip >> 24) & 0xFF);
    return std::string(buf);
}

// ── packet_handler ────────────────────────────────────────────────────────────
// Called by libpcap for every captured packet.
// user     — unused, passed through from pcap_loop
// header   — pcap metadata: timestamp, captured length
// data     — raw packet bytes starting from Ethernet header
void packet_handler(u_char* user,
                    const struct pcap_pkthdr* header,
                    const u_char* data) {
    (void)user;  // suppress unused warning

    // ── Parse Ethernet header ─────────────────────────────────────────────────
    if (header->caplen < sizeof(EthHeader)) return;  // packet too short
    const EthHeader* eth = (const EthHeader*)data;

    // Only process IPv4 — ntohs converts from network to host byte order
    if (ntohs(eth->type) != 0x0800) return;

    // ── Parse IP header ───────────────────────────────────────────────────────
    const u_char* ip_start = data + sizeof(EthHeader);
    if (header->caplen < sizeof(EthHeader) + sizeof(IpHeader)) return;
    const IpHeader* ip = (const IpHeader*)ip_start;

    // Only process TCP (protocol 6)
    if (ip->protocol != 6) return;

    // IP header length is in the lower 4 bits of ver_ihl, in 32-bit words
    // multiply by 4 to get bytes
    int ip_hdr_len = (ip->ver_ihl & 0x0F) * 4;

    // ── Parse TCP header ──────────────────────────────────────────────────────
    const u_char* tcp_start = ip_start + ip_hdr_len;
    if (header->caplen < (size_t)(tcp_start - data) + sizeof(TcpHeader)) return;
    const TcpHeader* tcp = (const TcpHeader*)tcp_start;

    // Only look at SYN packets (flags & 0x02) without ACK (flags & 0x10)
    // SYN without ACK = new connection initiation, not part of handshake
    bool is_syn     = (tcp->flags & 0x02) != 0;
    bool is_ack     = (tcp->flags & 0x10) != 0;
    if (!is_syn || is_ack) return;

    // Only watch our target port (destination port)
    if (ntohs(tcp->dst_port) != WATCH_PORT) return;

    // ── Record the connection ─────────────────────────────────────────────────
    std::string src_ip = ip_to_string(ip->src_addr);

    // Convert pcap timestamp to double (seconds.microseconds)
    double now = (double)header->ts.tv_sec +
                 (double)header->ts.tv_usec / 1000000.0;

    IpState& state = ip_table[src_ip];  // creates entry if not exists

    if (state.last_seen > 0) {
        // We've seen this IP before — record the interval
    double interval = now - state.last_seen;

    // Ignore intervals under 0.5s — these are same-beacon reconnections
    // (agent reconnecting immediately to send RESULT)
    // not separate beacon cycles
    if (interval < 0.5) {
        state.last_seen = now;
    return;
    }
    state.intervals.push_back(interval);

        printf("[.] %s → interval %.2fs (total samples: %zu)\n",
               src_ip.c_str(), interval, state.intervals.size());
    } else {
        printf("[+] First connection from %s\n", src_ip.c_str());
    }
    state.last_seen = now;

    // ── Analyse if we have enough samples ────────────────────────────────────
    if ((int)state.intervals.size() >= MIN_SAMPLES && !state.flagged) {
        double m  = mean(state.intervals);
        double sd = stddev(state.intervals, m);
        double cv = (m > 0) ? (sd / m) : 999.0;

        printf("[*] %s — mean=%.2fs stddev=%.2fs CV=%.3f\n",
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
}

// ── main ──────────────────────────────────────────────────────────────────────
int main(int argc, char* argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];

    // Find the default network interface to listen on
    // pcap_lookupdev is deprecated but simple — fine for this project
    const char* dev = (argc > 1) ? argv[1] : "lo";
    // Default to loopback for local testing
    // Pass interface name as argument for real network: ./detector eth0

    printf("[*] Beacon detector starting on interface: %s\n", dev);
    printf("[*] Watching port %d, CV threshold %.1f\n",
           WATCH_PORT, CV_THRESHOLD);
    printf("[*] Will flag after %d samples\n\n", MIN_SAMPLES);

    // Open the interface for live capture
    // snaplen 65535 = capture full packets
    // promisc 1     = promiscuous mode — capture all packets, not just ours
    // timeout 1000  = deliver packets every 1000ms even if buffer not full
    pcap_t* handle = pcap_open_live(dev, 65535, 1, 1000, errbuf);
    if (!handle) {
        printf("[!] pcap_open_live failed: %s\n", errbuf);
        printf("[!] Try running as root: sudo ./detector\n");
        return 1;
    }

    // BPF filter — Berkeley Packet Filter
    // Tells the kernel to only give us packets matching this expression
    // This is evaluated in kernel space — only matching packets reach us
    // Much more efficient than capturing everything and filtering in userspace
    char filter[64];
    snprintf(filter, sizeof(filter), "tcp dst port %d", WATCH_PORT);

    struct bpf_program fp;
    if (pcap_compile(handle, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) != 0) {
        printf("[!] pcap_compile failed: %s\n", pcap_geterr(handle));
        return 1;
    }
    if (pcap_setfilter(handle, &fp) != 0) {
        printf("[!] pcap_setfilter failed: %s\n", pcap_geterr(handle));
        return 1;
    }
    pcap_freecode(&fp);  // free compiled filter — no longer needed

    printf("[*] Listening... (Ctrl+C to stop)\n\n");

    // pcap_loop — calls packet_handler for every captured packet
    // -1 = loop forever until error or pcap_breakloop()
    pcap_loop(handle, -1, packet_handler, nullptr);

    pcap_close(handle);
    return 0;
}