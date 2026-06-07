#include <iostream>
#include <pcap.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <map>
#include <set>
#include <string>
#include <queue>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <vector>
#include <fstream>
#include <chrono>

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

struct PacketData {
    std::vector<u_char> raw_data;
    int length;
};

// ─────────────────────────────────────────
// SHARED QUEUE + GLOBALS
// ─────────────────────────────────────────
std::queue<PacketData> packet_queue;
std::mutex queue_mutex;
std::condition_variable queue_cv;
std::atomic<bool> capture_done(false);
std::atomic<int> total_packets(0);
std::atomic<int> blocked_count(0);
std::atomic<int> allowed_count(0);

std::queue<std::string> json_queue;
std::mutex json_mutex;

// ─────────────────────────────────────────
// STATIC BLOCK LIST
// ─────────────────────────────────────────
std::set<std::string> blocked_ips = {
    "13.69.116.109",
    "170.72.250.146",
};

std::set<int> blocked_ports = {};

// ─────────────────────────────────────────
// DYNAMIC BLOCK LIST (from dashboard)
// ─────────────────────────────────────────
std::set<std::string> dynamic_blocked_ips;
std::mutex blocklist_mutex;

// Read blocklist.txt every 5 seconds
void update_blocklist() {
    while (true) {
        std::this_thread::sleep_for(std::chrono::seconds(5));

        std::ifstream file("blocklist.txt");
        if (file.is_open()) {
            std::set<std::string> new_ips;
            std::string ip;
            while (std::getline(file, ip)) {
                // Remove whitespace/carriage returns
                ip.erase(ip.find_last_not_of(" \n\r\t") + 1);
                if (!ip.empty()) {
                    new_ips.insert(ip);
                }
            }
            file.close();

            std::lock_guard<std::mutex> lock(blocklist_mutex);
            
            // Only print if blocklist changed
            if (new_ips != dynamic_blocked_ips) {
                dynamic_blocked_ips = new_ips;
                if (!dynamic_blocked_ips.empty()) {
                    std::cout << "[BLOCKLIST] Updated - Blocking: ";
                    for (auto& blocked_ip : dynamic_blocked_ips) {
                        std::cout << blocked_ip << " ";
                    }
                    std::cout << std::endl;
                } else {
                    std::cout << "[BLOCKLIST] Cleared - No dynamic blocks" << std::endl;
                }
            }
        }
    }
}

// ─────────────────────────────────────────
// SNI EXTRACTION
// Extracts domain name from TLS Client Hello
// ─────────────────────────────────────────
std::string extract_sni(const u_char* payload, int payload_len) {
    if (payload_len < 5) return "";
    if (payload[0] != 0x16) return "";  // Not TLS Handshake
    if (payload_len < 6) return "";
    if (payload[5] != 0x01) return "";  // Not Client Hello

    int pos = 43;
    if (pos >= payload_len) return "";

    // Skip session ID
    int session_id_len = payload[pos];
    pos += 1 + session_id_len;
    if (pos + 2 >= payload_len) return "";

    // Skip cipher suites
    int cipher_len = (payload[pos] << 8) | payload[pos + 1];
    pos += 2 + cipher_len;
    if (pos + 1 >= payload_len) return "";

    // Skip compression methods
    int comp_len = payload[pos];
    pos += 1 + comp_len;
    if (pos + 2 >= payload_len) return "";

    // Extensions
    int ext_total_len = (payload[pos] << 8) | payload[pos + 1];
    pos += 2;
    int ext_end = pos + ext_total_len;

    while (pos + 4 < ext_end && pos + 4 < payload_len) {
        int ext_type = (payload[pos] << 8) | payload[pos + 1];
        int ext_len  = (payload[pos + 2] << 8) | payload[pos + 3];
        pos += 4;

        // SNI extension type = 0x0000
        if (ext_type == 0x0000 && pos + ext_len <= payload_len) {
            pos += 2;  // SNI list length
            pos += 1;  // SNI type
            int name_len = (payload[pos] << 8) | payload[pos + 1];
            pos += 2;
            if (pos + name_len <= payload_len && name_len > 0) {
                return std::string((char*)(payload + pos), name_len);
            }
        }
        pos += ext_len;
    }
    return "";
}

// ─────────────────────────────────────────
// HELPERS
// ─────────────────────────────────────────
std::string get_service(int port) {
    switch(port) {
        case 80:   return "HTTP";
        case 443:  return "HTTPS";
        case 53:   return "DNS";
        case 22:   return "SSH";
        default:   return std::to_string(port);
    }
}

bool should_block(std::string src_ip, std::string dest_ip,
                  int src_port, int dest_port) {
    // Check static blocklist
    if (blocked_ips.count(dest_ip) > 0) return true;
    if (blocked_ips.count(src_ip)  > 0) return true;
    if (blocked_ports.count(dest_port) > 0) return true;
    if (blocked_ports.count(src_port)  > 0) return true;

    // Check dynamic blocklist (from dashboard)
    std::lock_guard<std::mutex> lock(blocklist_mutex);
    if (dynamic_blocked_ips.count(dest_ip) > 0) return true;
    if (dynamic_blocked_ips.count(src_ip)  > 0) return true;

    return false;
}

// ─────────────────────────────────────────
// WRITE JSON TO FILE
// ─────────────────────────────────────────
void write_json_to_file() {
    while (!capture_done) {
        std::this_thread::sleep_for(std::chrono::seconds(1));

        std::lock_guard<std::mutex> lock(json_mutex);

        std::ofstream file("packets.json");
        file << "[" << std::endl;

        bool first = true;
        std::queue<std::string> temp_queue = json_queue;
        // Empty the original
        while (!json_queue.empty()) json_queue.pop();

        while (!temp_queue.empty()) {
            if (!first) file << "," << std::endl;
            file << temp_queue.front();
            temp_queue.pop();
            first = false;
        }

        file << "]" << std::endl;
        file.close();
    }
}

// ─────────────────────────────────────────
// CAPTURE CALLBACK (Thread 1)
// ─────────────────────────────────────────
void capture_callback(u_char* args,
                      const struct pcap_pkthdr* header,
                      const u_char* packet) {
    PacketData pkt;
    pkt.raw_data.assign(packet, packet + header->len);
    pkt.length = header->len;

    {
        std::lock_guard<std::mutex> lock(queue_mutex);
        packet_queue.push(pkt);
    }
    queue_cv.notify_one();
}

// ─────────────────────────────────────────
// PROCESS PACKETS (Thread 2)
// ─────────────────────────────────────────
void process_packets() {
    while (true) {
        std::unique_lock<std::mutex> lock(queue_mutex);
        queue_cv.wait(lock, [] {
            return !packet_queue.empty() || capture_done;
        });

        while (!packet_queue.empty()) {
            PacketData pkt = packet_queue.front();
            packet_queue.pop();
            lock.unlock();

            total_packets++;
            const u_char* packet = pkt.raw_data.data();

            // ── Ethernet ──
            const EthernetHeader* eth = (const EthernetHeader*)packet;
            if (ntohs(eth->type) != 0x0800) {
                lock.lock();
                continue;
            }

            // ── IP ──
            const IPHeader* ip = (const IPHeader*)(packet + 14);
            char src_ip[INET_ADDRSTRLEN];
            char dest_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, ip->src_ip,  src_ip,  INET_ADDRSTRLEN);
            inet_ntop(AF_INET, ip->dest_ip, dest_ip, INET_ADDRSTRLEN);
            int ip_header_len = (ip->version_ihl & 0x0F) * 4;

            // ── TCP/UDP ──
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
                lock.lock();
                continue;
            }

            // ── SNI Extraction for HTTPS ──
            std::string sni_domain = "";
            if (ip->protocol == 6 && (dest_port == 443 || src_port == 443)) {
                const TCPHeader* tcp = (const TCPHeader*)
                                       (packet + 14 + ip_header_len);
                int tcp_header_len = ((tcp->data_offset >> 4) & 0x0F) * 4;
                int payload_offset = 14 + ip_header_len + tcp_header_len;
                int payload_len    = pkt.length - payload_offset;

                if (payload_len > 5) {
                    sni_domain = extract_sni(packet + payload_offset, payload_len);
                }
            }

            // Use domain name if available
            std::string display_dest = sni_domain.empty() 
                ? std::string(dest_ip) 
                : sni_domain;

            // ── Check Block Rules ──
            bool block = should_block(src_ip, dest_ip, src_port, dest_port);

            // ── Print to terminal ──
            if (block) {
                blocked_count++;
                std::cout << "BLOCKED | " << protocol
                          << " | " << src_ip << ":" << src_port
                          << " --> " << display_dest << ":" << dest_port
                          << std::endl;
            } else {
                allowed_count++;
                std::cout << "ALLOWED | " << protocol
                          << " | " << src_ip << ":" << src_port
                          << " --> " << display_dest << ":" << dest_port
                          << std::endl;
            }

            // ── Build JSON ──
            std::string json = "  {"
                "\"src_ip\": \""   + std::string(src_ip)   + "\", "
                "\"dest_ip\": \""  + std::string(dest_ip)  + "\", "
                "\"domain\": \""   + display_dest           + "\", "
                "\"port\": "       + std::to_string(dest_port) + ", "
                "\"service\": \""  + get_service(dest_port) + "\", "
                "\"protocol\": \"" + protocol               + "\", "
                "\"status\": \""   + (block ? std::string("BLOCKED") : std::string("ALLOWED")) + "\", "
                "\"bytes\": "      + std::to_string(pkt.length) +
            "}";

            // ── Add to JSON queue ──
            {
                std::lock_guard<std::mutex> jlock(json_mutex);
                json_queue.push(json);
                if (json_queue.size() > 50) {
                    json_queue.pop();
                }
            }

            lock.lock();
        }

        if (capture_done && packet_queue.empty()) break;
    }

    std::cout << "\n===== FINAL REPORT =====" << std::endl;
    std::cout << "Total Packets : " << total_packets << std::endl;
    std::cout << "Allowed       : " << allowed_count << std::endl;
    std::cout << "Blocked       : " << blocked_count << std::endl;
}

// ─────────────────────────────────────────
// MAIN
// ─────────────────────────────────────────
int main() {
    char error_buffer[PCAP_ERRBUF_SIZE];

    std::cout << "\n========================================" << std::endl;
    std::cout << "   NetVision AI - Firewall Engine" << std::endl;
    std::cout << "========================================\n" << std::endl;

    std::cout << "Static Blocked IPs:" << std::endl;
    for (auto& ip : blocked_ips) {
        std::cout << "   X " << ip << std::endl;
    }
    std::cout << std::endl;

    // Find devices
    pcap_if_t* all_devices;
    if (pcap_findalldevs(&all_devices, error_buffer) == -1) {
        std::cerr << "Error: " << error_buffer << std::endl;
        return 1;
    }

    // Auto-detect WiFi device
    pcap_if_t* selected_device = all_devices;
    pcap_if_t* device = all_devices;

    while (device != nullptr) {
        std::string desc = device->description ? device->description : "";
        if (desc.find("Wi-Fi") != std::string::npos ||
            desc.find("WiFi") != std::string::npos ||
            desc.find("Wireless") != std::string::npos) {
                selected_device = device;
                break;
            }
            device = device->next;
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

    // ── Start all threads ──

    // Thread 3: Dynamic blocklist updater
    std::thread blocklist_thread(update_blocklist);
    blocklist_thread.detach();

    // Thread 4: JSON writer
    std::thread json_thread(write_json_to_file);

    // Thread 2: Packet processor
    std::thread processor_thread(process_packets);

    std::cout << "NetVision AI Firewall running!" << std::endl;
    std::cout << "Dynamic blocklist: reading blocklist.txt every 5 seconds" << std::endl;
    std::cout << "SNI extraction: enabled for HTTPS traffic" << std::endl;
    std::cout << "Writing to packets.json...\n" << std::endl;

    // Thread 1: Capture (main thread)
    pcap_loop(handle, 0, capture_callback, nullptr);

    capture_done = true;
    queue_cv.notify_all();

    processor_thread.join();
    json_thread.join();

    pcap_freealldevs(all_devices);
    pcap_close(handle);
    return 0;
}