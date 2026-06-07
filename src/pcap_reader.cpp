#include <iostream>
#include <pcap.h>

// Windows networking headers
#include <winsock2.h>
#include <ws2tcpip.h>

// ─────────────────────────────────────────
// LAYER 1: Ethernet Header (14 bytes)
// Every packet starts with this
// It tells us the MAC addresses
// ─────────────────────────────────────────
struct EthernetHeader {
    u_char dest_mac[6];    // destination MAC address
    u_char src_mac[6];     // source MAC address
    u_short type;          // what's inside? (IP = 0x0800)
};

// ─────────────────────────────────────────
// LAYER 2: IP Header (min 20 bytes)
// Sits inside the ethernet packet
// Tells us source and destination IP
// ─────────────────────────────────────────
struct IPHeader {
    u_char  version_ihl;       // IP version + header length
    u_char  tos;               // type of service
    u_short total_length;      // total packet length
    u_short identification;
    u_short flags_offset;
    u_char  ttl;               // time to live
    u_char  protocol;          // TCP=6, UDP=17
    u_short checksum;
    u_char  src_ip[4];         // source IP address
    u_char  dest_ip[4];        // destination IP address
};

// ─────────────────────────────────────────
// LAYER 3: TCP Header (min 20 bytes)
// Sits inside the IP packet
// Tells us source and destination PORT
// ─────────────────────────────────────────
struct TCPHeader {
    u_short src_port;      // where packet came from
    u_short dest_port;     // where packet is going
    u_int   seq_num;       // sequence number
    u_int   ack_num;       // acknowledgement number
    u_char  data_offset;   // how long this header is
    u_char  flags;         // SYN, ACK, FIN flags
    u_short window;
    u_short checksum;
    u_short urgent;
};

// ─────────────────────────────────────────
// LAYER 3 (alt): UDP Header (8 bytes)
// Simpler than TCP, used for DNS, video etc
// ─────────────────────────────────────────
struct UDPHeader {
    u_short src_port;
    u_short dest_port;
    u_short length;
    u_short checksum;
};

// ─────────────────────────────────────────
// Helper: convert port number to service name
// So we know what app is using the port
// ─────────────────────────────────────────
std::string get_service(int port) {
    switch(port) {
        case 80:   return "HTTP";
        case 443:  return "HTTPS";
        case 53:   return "DNS";
        case 22:   return "SSH";
        case 21:   return "FTP";
        case 25:   return "SMTP (Email)";
        case 3306: return "MySQL";
        case 8080: return "HTTP-Alt";
        default:   return "Unknown";
    }
}

// ─────────────────────────────────────────
// This runs for EVERY packet captured
// Here we peel each layer and print info
// ─────────────────────────────────────────
void packet_handler(u_char* args, const struct pcap_pkthdr* header, const u_char* packet) {

    // ── STEP 1: Read Ethernet layer ──
    // Cast the raw bytes to our EthernetHeader struct
    const EthernetHeader* eth = (const EthernetHeader*)packet;

    // Check if this is an IP packet (type 0x0800)
    // If not IP, skip it (could be ARP etc)
    if (ntohs(eth->type) != 0x0800) return;

    // ── STEP 2: Read IP layer ──
    // Skip past ethernet header (14 bytes) to get to IP header
    const IPHeader* ip = (const IPHeader*)(packet + 14);

    // Convert raw IP bytes to readable string like "192.168.1.1"
    char src_ip[INET_ADDRSTRLEN];
    char dest_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, ip->src_ip, src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, ip->dest_ip, dest_ip, INET_ADDRSTRLEN);

    // Calculate how long the IP header is
    // Lower 4 bits of version_ihl × 4 = header length in bytes
    int ip_header_len = (ip->version_ihl & 0x0F) * 4;

    // ── STEP 3: Read TCP or UDP layer ──
    // IP header tells us protocol: 6=TCP, 17=UDP
    if (ip->protocol == 6) {
        // ── TCP Packet ──
        const TCPHeader* tcp = (const TCPHeader*)(packet + 14 + ip_header_len);

        // ntohs converts network byte order to host byte order
        int src_port  = ntohs(tcp->src_port);
        int dest_port = ntohs(tcp->dest_port);

        std::cout << "[ TCP ] ";
        std::cout << src_ip << ":" << src_port;
        std::cout << "  -->  ";
        std::cout << dest_ip << ":" << dest_port;
        std::cout << "  |  Service: " << get_service(dest_port);
        std::cout << "  |  Size: " << header->len << " bytes";
        std::cout << std::endl;

    } else if (ip->protocol == 17) {
        // ── UDP Packet ──
        const UDPHeader* udp = (const UDPHeader*)(packet + 14 + ip_header_len);

        int src_port  = ntohs(udp->src_port);
        int dest_port = ntohs(udp->dest_port);

        std::cout << "[ UDP ] ";
        std::cout << src_ip << ":" << src_port;
        std::cout << "  -->  ";
        std::cout << dest_ip << ":" << dest_port;
        std::cout << "  |  Service: " << get_service(dest_port);
        std::cout << "  |  Size: " << header->len << " bytes";
        std::cout << std::endl;
    }
}

int main() {
    char error_buffer[PCAP_ERRBUF_SIZE];

    // Find all network devices
    pcap_if_t* all_devices;
    if (pcap_findalldevs(&all_devices, error_buffer) == -1) {
        std::cerr << "Error finding devices: " << error_buffer << std::endl;
        return 1;
    }

    // Skip to device 3 (your Intel WiFi)
    pcap_if_t* selected_device = all_devices;
    for (int i = 0; i < 3; i++) {
        selected_device = selected_device->next;
    }

    std::cout << "Using device: " << selected_device->description << std::endl;

    // Open device for live capture
    pcap_t* handle = pcap_open_live(
        selected_device->name,
        65536,
        1,
        1000,
        error_buffer
    );

    if (handle == nullptr) {
        std::cerr << "Failed to open device: " << error_buffer << std::endl;
        return 1;
    }

    // Capture 50 packets this time
    std::cout << "Listening... open browser to generate traffic!\n" << std::endl;
    pcap_loop(handle, 50, packet_handler, nullptr);

    pcap_freealldevs(all_devices);
    pcap_close(handle);
    return 0;
}