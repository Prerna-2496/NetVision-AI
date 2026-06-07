#include <iostream>
#include <pcap.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <map>
#include <set>
#include <string>
#include <queue>          // queue to store packets between threads
#include <thread>         // for creating threads
#include <mutex>          // for thread safety
#include <condition_variable>  // for thread communication
#include <atomic>         // for thread-safe counters
#include <vector>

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
// PacketData struct
// This is what we store in the queue
// We copy raw bytes + size of each packet
// ─────────────────────────────────────────
struct PacketData {
    std::vector<u_char> raw_data;   // copy of raw packet bytes
    int length;                      // size of packet
};

// ─────────────────────────────────────────
// SHARED QUEUE between Thread 1 and Thread 2
// Thread 1 pushes packets here
// Thread 2 pops and processes them
// ─────────────────────────────────────────
std::queue<PacketData> packet_queue;

// mutex = lock
// Only one thread can touch the queue at a time
// Prevents data corruption
std::mutex queue_mutex;

// condition_variable = notification system
// Thread 2 sleeps when queue is empty
// Thread 1 wakes it up when new packet arrives
std::condition_variable queue_cv;

// atomic = thread safe variable
// Both threads can read/write without corruption
std::atomic<bool> capture_done(false);  // signals when capture is finished
std::atomic<int>  total_packets(0);
std::atomic<int>  blocked_count(0);
std::atomic<int>  allowed_count(0);

// ─────────────────────────────────────────
// Block lists (same as Day 4)
// ─────────────────────────────────────────
std::set<std::string> blocked_ips = {
    "13.69.116.109",
    "170.72.250.146",
};

std::set<int> blocked_ports = {
    // add ports here to block them
};

// ─────────────────────────────────────────
// Helper functions
// ─────────────────────────────────────────
std::string get_service(int port) {
    switch(port) {
        case 80:   return "HTTP";
        case 443:  return "HTTPS";
        case 53:   return "DNS";
        case 22:   return "SSH";
        case 21:   return "FTP";
        default:   return std::to_string(port);
    }
}

bool should_block(std::string src_ip, std::string dest_ip,
                  int src_port, int dest_port) {
    if (blocked_ips.count(dest_ip) > 0) return true;
    if (blocked_ips.count(src_ip)  > 0) return true;
    if (blocked_ports.count(dest_port) > 0) return true;
    if (blocked_ports.count(src_port)  > 0) return true;
    return false;
}

// ─────────────────────────────────────────
// THREAD 1 — Packet Capture
// This callback runs on Thread 1
// It ONLY copies packet into queue
// Does NOT process — just captures fast!
// ─────────────────────────────────────────
void capture_callback(u_char* args,
                      const struct pcap_pkthdr* header,
                      const u_char* packet) {

    // Copy packet data into our struct
    PacketData pkt;
    pkt.raw_data.assign(packet, packet + header->len);
    pkt.length = header->len;

    // Lock the queue, push packet, unlock
    {
        std::lock_guard<std::mutex> lock(queue_mutex);
        packet_queue.push(pkt);
    }

    // Wake up Thread 2 — new packet is ready!
    queue_cv.notify_one();
}

// ─────────────────────────────────────────
// THREAD 2 — Packet Processor
// This runs on a separate thread
// It wakes up when Thread 1 adds a packet
// Then processes, checks rules, prints
// ─────────────────────────────────────────
void process_packets() {

    while (true) {

        // Wait until queue has packets OR capture is done
        std::unique_lock<std::mutex> lock(queue_mutex);
        queue_cv.wait(lock, [] {
            return !packet_queue.empty() || capture_done;
        });

        // Process ALL packets currently in queue
        while (!packet_queue.empty()) {

            // Take packet from front of queue
            PacketData pkt = packet_queue.front();
            packet_queue.pop();
            lock.unlock();  // unlock so Thread 1 can add more

            total_packets++;

            // Get raw bytes
            const u_char* packet = pkt.raw_data.data();

            // ── Ethernet layer ──
            const EthernetHeader* eth = (const EthernetHeader*)packet;
            if (ntohs(eth->type) != 0x0800) {
                lock.lock();
                continue;
            }

            // ── IP layer ──
            const IPHeader* ip = (const IPHeader*)(packet + 14);
            char src_ip[INET_ADDRSTRLEN];
            char dest_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, ip->src_ip,  src_ip,  INET_ADDRSTRLEN);
            inet_ntop(AF_INET, ip->dest_ip, dest_ip, INET_ADDRSTRLEN);
            int ip_header_len = (ip->version_ihl & 0x0F) * 4;

            // ── TCP or UDP layer ──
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

            // ── Check firewall rules ──
            bool block = should_block(src_ip, dest_ip,
                                      src_port, dest_port);

            if (block) {
                blocked_count++;
                std::cout << "BLOCKED | " << protocol
                          << " | " << src_ip << ":" << src_port
                          << " --> " << dest_ip << ":" << dest_port
                          << " (" << get_service(dest_port) << ")"
                          << " | " << pkt.length << " bytes"
                          << std::endl;
            } else {
                allowed_count++;
                std::cout << "ALLOWED | " << protocol
                          << " | " << src_ip << ":" << src_port
                          << " --> " << dest_ip << ":" << dest_port
                          << " (" << get_service(dest_port) << ")"
                          << " | " << pkt.length << " bytes"
                          << std::endl;
            }

            // Print stats every 10 packets
            if (total_packets % 10 == 0) {
                std::cout << "\n--- STATS | Total: " << total_packets
                          << " | Allowed: " << allowed_count
                          << " | Blocked: " << blocked_count
                          << " ---\n" << std::endl;
            }

            lock.lock();
        }

        // If capture is done and queue empty → exit
        if (capture_done && packet_queue.empty()) break;
    }

    // Final report
    std::cout << "\n===== FINAL REPORT =====" << std::endl;
    std::cout << "Total Packets : " << total_packets << std::endl;
    std::cout << "Allowed       : " << allowed_count << std::endl;
    std::cout << "Blocked       : " << blocked_count << std::endl;
    if (total_packets > 0) {
        std::cout << "Block Rate    : "
                  << (blocked_count * 100 / total_packets)
                  << "%" << std::endl;
    }
}

// ─────────────────────────────────────────
// Main
// ─────────────────────────────────────────
int main() {
    char error_buffer[PCAP_ERRBUF_SIZE];

    std::cout << "MULTITHREADED FIREWALL STARTING" << std::endl;
    std::cout << "Thread 1 -> Capture | Thread 2 -> Process\n" << std::endl;

    // Print block rules
    std::cout << "Blocked IPs:" << std::endl;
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

    // ── START THREAD 2 first (processor) ──
    // It will wait until Thread 1 sends packets
    std::thread processor_thread(process_packets);

    // ── THREAD 1 = main thread captures packets ──
    pcap_loop(handle, 100, capture_callback, nullptr);

    // Capture done — signal Thread 2 to finish
    capture_done = true;
    queue_cv.notify_all();

    // Wait for Thread 2 to finish processing
    processor_thread.join();

    pcap_freealldevs(all_devices);
    pcap_close(handle);
    return 0;
}