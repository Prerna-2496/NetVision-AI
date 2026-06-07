#include <iostream>
#include <pcap.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <map>
#include <set>          // for storing block lists
#include <string>
#include <sstream>

// ─────────────────────────────────────────
// Same packet headers as before
// ─────────────────────────────────────────
struct EthernetHeader {
    u_char  dest_mac[6];
    u_char  src_mac[6];
    u_short type;
};

struct IPHeader {
    u_char  version_ihl;
    u_char  tos;
    u_short total_length;
    u_short identification;
    u_short flags_offset;
    u_char  ttl;
    u_char  protocol;
    u_short checksum;
    u_char  src_ip[4];
    u_char  dest_ip[4];
};

struct TCPHeader {
    u_short src_port;
    u_short dest_port;
    u_int   seq_num;
    u_int   ack_num;
    u_char  data_offset;
    u_char  flags;
    u_short window;
    u_short checksum;
    u_short urgent;
};

struct UDPHeader {
    u_short src_port;
    u_short dest_port;
    u_short length;
    u_short checksum;
};

// ─────────────────────────────────────────
// BLOCK LISTS
// These are like your firewall rules
// Add any IP or port you want to block
// ─────────────────────────────────────────

// Blocked IP addresses
// Any packet going to/from these IPs will be blocked
std::set<std::string> blocked_ips = {
    "13.69.116.109",
    "170.72.250.146",
};

// Blocked ports
// Any packet using these ports will be blocked
std::set<int> blocked_ports = {
    // 80,   // uncomment to block all HTTP
    // 53,   // uncomment to block all DNS
};

// ─────────────────────────────────────────
// Stats counters
// Track how many packets allowed vs blocked
// ─────────────────────────────────────────
int total_packets  = 0;
int blocked_count  = 0;
int allowed_count  = 0;

// ─────────────────────────────────────────
// Helper: get service name from port
// ─────────────────────────────────────────
std::string get_service(int port) {
    switch(port) {
        case 80:   return "HTTP";
        case 443:  return "HTTPS";
        case 53:   return "DNS";
        case 22:   return "SSH";
        case 21:   return "FTP";
        case 25:   return "SMTP";
        case 8080: return "HTTP-Alt";
        default:   return std::to_string(port);
    }
}

// ─────────────────────────────────────────
// THE CORE FIREWALL FUNCTION
// Returns true  = BLOCK this packet
// Returns false = ALLOW this packet
// ─────────────────────────────────────────
bool should_block(std::string src_ip, std::string dest_ip,
                  int src_port, int dest_port,
                  std::string protocol) {

    // Rule 1: Check if destination IP is blocked
    if (blocked_ips.count(dest_ip) > 0) {
        return true;   // BLOCK
    }

    // Rule 2: Check if source IP is blocked
    if (blocked_ips.count(src_ip) > 0) {
        return true;   // BLOCK
    }

    // Rule 3: Check if destination port is blocked
    if (blocked_ports.count(dest_port) > 0) {
        return true;   // BLOCK
    }

    // Rule 4: Check if source port is blocked
    if (blocked_ports.count(src_port) > 0) {
        return true;   // BLOCK
    }

    return false;  // ALLOW
}

// ─────────────────────────────────────────
// Print live stats every 10 packets
// ─────────────────────────────────────────
void print_stats() {
    std::cout << "\n─────────────────────────────────" << std::endl;
    std::cout << " FIREWALL STATS" << std::endl;
    std::cout << "─────────────────────────────────" << std::endl;
    std::cout << "Total Packets : " << total_packets << std::endl;
    std::cout << " Allowed    : " << allowed_count << std::endl;
    std::cout << " Blocked    : " << blocked_count << std::endl;
    if (total_packets > 0) {
        int block_percent = (blocked_count * 100) / total_packets;
        std::cout << "Block Rate    : " << block_percent << "%" << std::endl;
    }
    std::cout << "─────────────────────────────────\n" << std::endl;
}

// ─────────────────────────────────────────
// Packet handler — runs for every packet
// ─────────────────────────────────────────
void packet_handler(u_char* args,
                    const struct pcap_pkthdr* header,
                    const u_char* packet) {

    total_packets++;

    // ── Step 1: Ethernet layer ──
    const EthernetHeader* eth = (const EthernetHeader*)packet;
    if (ntohs(eth->type) != 0x0800) return;

    // ── Step 2: IP layer ──
    const IPHeader* ip = (const IPHeader*)(packet + 14);

    char src_ip[INET_ADDRSTRLEN];
    char dest_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, ip->src_ip,  src_ip,  INET_ADDRSTRLEN);
    inet_ntop(AF_INET, ip->dest_ip, dest_ip, INET_ADDRSTRLEN);

    int ip_header_len = (ip->version_ihl & 0x0F) * 4;

    // ── Step 3: TCP or UDP layer ──
    int src_port = 0, dest_port = 0;
    std::string protocol = "";

    if (ip->protocol == 6) {
        const TCPHeader* tcp = (const TCPHeader*)
                               (packet + 14 + ip_header_len);
        src_port  = ntohs(tcp->src_port);
        dest_port = ntohs(tcp->dest_port);
        protocol  = "TCP";

    } else if (ip->protocol == 17) {
        const UDPHeader* udp = (const UDPHeader*)
                               (packet + 14 + ip_header_len);
        src_port  = ntohs(udp->src_port);
        dest_port = ntohs(udp->dest_port);
        protocol  = "UDP";

    } else {
        return;
    }

    // ── Step 4: Run through firewall rules ──
    bool block = should_block(src_ip, dest_ip,
                              src_port, dest_port,
                              protocol);

    if (block) {
        // BLOCKED packet
        blocked_count++;
        std::cout << " BLOCKED | " << protocol
                  << " | " << src_ip << ":" << src_port
                  << " --> " << dest_ip << ":" << dest_port
                  << " (" << get_service(dest_port) << ")"
                  << " | " << header->len << " bytes"
                  << std::endl;
    } else {
        // ALLOWED packet
        allowed_count++;
        std::cout << " ALLOWED | " << protocol
                  << " | " << src_ip << ":" << src_port
                  << " --> " << dest_ip << ":" << dest_port
                  << " (" << get_service(dest_port) << ")"
                  << " | " << header->len << " bytes"
                  << std::endl;
    }

    // Print stats every 10 packets
    if (total_packets % 10 == 0) {
        print_stats();
    }
}

// ─────────────────────────────────────────
// Main
// ─────────────────────────────────────────
int main() {
    char error_buffer[PCAP_ERRBUF_SIZE];

    // Print current block rules so user knows what's blocked
    std::cout << " FIREWALL STARTING" << std::endl;
    std::cout << "─────────────────────────────────" << std::endl;
    std::cout << "Blocked IPs:" << std::endl;
    for (auto& ip : blocked_ips) {
        std::cout << "   ❌ " << ip << std::endl;
    }
    std::cout << "Blocked Ports:" << std::endl;
    if (blocked_ports.empty()) {
        std::cout << "   (none)" << std::endl;
    }
    for (auto& port : blocked_ports) {
        std::cout << "   ❌ " << port << std::endl;
    }
    std::cout << "─────────────────────────────────\n" << std::endl;

    // Find devices
    pcap_if_t* all_devices;
    if (pcap_findalldevs(&all_devices, error_buffer) == -1) {
        std::cerr << "Error: " << error_buffer << std::endl;
        return 1;
    }

    // Select WiFi (device 3)
    pcap_if_t* selected_device = all_devices;
    for (int i = 0; i < 3; i++) {
        selected_device = selected_device->next;
    }

    std::cout << "Using: " << selected_device->description << std::endl;

    // Open device
    pcap_t* handle = pcap_open_live(
        selected_device->name,
        65536, 1, 1000,
        error_buffer
    );

    if (handle == nullptr) {
        std::cerr << "Failed: " << error_buffer << std::endl;
        return 1;
    }

    std::cout << "Firewall running... open browser!\n" << std::endl;

    // Capture 100 packets
    pcap_loop(handle, 100, packet_handler, nullptr);

    // Final stats
    std::cout << "\n===== FINAL REPORT =====" << std::endl;
    print_stats();

    pcap_freealldevs(all_devices);
    pcap_close(handle);
    return 0;
}