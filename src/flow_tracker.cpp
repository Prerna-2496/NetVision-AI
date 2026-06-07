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

struct Flow {
    std::string src_ip;
    std::string dest_ip;
    int src_port;
    int dest_port;
    std::string protocol;
    int packet_count;
    int total_bytes;
};

std::map<std::string, Flow> flow_table;
int packet_counter = 0;

// Block lists
std::set<std::string> blocked_ips = {
    "13.69.116.109",
    "170.72.250.146",
};

std::set<int> blocked_ports = {};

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
    if (blocked_ips.count(dest_ip) > 0) return true;
    if (blocked_ips.count(src_ip)  > 0) return true;
    if (blocked_ports.count(dest_port) > 0) return true;
    if (blocked_ports.count(src_port)  > 0) return true;
    return false;
}

std::string make_flow_key(std::string src_ip, int src_port,
                          std::string dest_ip, int dest_port,
                          std::string protocol) {
    if (src_ip > dest_ip) {
        std::swap(src_ip, dest_ip);
        std::swap(src_port, dest_port);
    }
    return src_ip + ":" + std::to_string(src_port) + "-" +
           dest_ip + ":" + std::to_string(dest_port) + "-" + protocol;
}

void print_flow_table() {
    std::cout << "\n========================================" << std::endl;
    std::cout << "       ACTIVE FLOWS (" 
              << flow_table.size() << " connections)" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << "Protocol | Destination      | Port  | Packets | Bytes" << std::endl;
    std::cout << "---------|------------------|--------|---------|------" << std::endl;

    for (auto& pair : flow_table) {
        Flow& f = pair.second;
        std::cout << f.protocol << "      | "
                  << f.dest_ip << "          | "
                  << get_service(f.dest_port) << "  | "
                  << f.packet_count << "       | "
                  << f.total_bytes << " bytes"
                  << std::endl;
    }
    std::cout << "========================================\n" << std::endl;
}

void packet_handler(u_char* args, 
                    const struct pcap_pkthdr* header, 
                    const u_char* packet) {

    packet_counter++;

    const EthernetHeader* eth = (const EthernetHeader*)packet;
    if (ntohs(eth->type) != 0x0800) return;

    const IPHeader* ip = (const IPHeader*)(packet + 14);

    char src_ip[INET_ADDRSTRLEN];
    char dest_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, ip->src_ip, src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, ip->dest_ip, dest_ip, INET_ADDRSTRLEN);

    int ip_header_len = (ip->version_ihl & 0x0F) * 4;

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

    std::string key = make_flow_key(
        src_ip, src_port,
        dest_ip, dest_port,
        protocol
    );

    if (flow_table.find(key) != flow_table.end()) {
        flow_table[key].packet_count++;
        flow_table[key].total_bytes += header->len;

    } else {
        Flow new_flow;
        new_flow.src_ip       = src_ip;
        new_flow.dest_ip      = dest_ip;
        new_flow.src_port     = src_port;
        new_flow.dest_port    = dest_port;
        new_flow.protocol     = protocol;
        new_flow.packet_count = 1;
        new_flow.total_bytes  = header->len;

        flow_table[key] = new_flow;

        std::cout << "[NEW FLOW] " << protocol 
                  << "  " << src_ip << ":" << src_port
                  << " --> " << dest_ip << ":" << dest_port
                  << " (" << get_service(dest_port) << ")"
                  << std::endl;
    }

    if (packet_counter % 10 == 0) {
        print_flow_table();
    }
}

int main() {
    char error_buffer[PCAP_ERRBUF_SIZE];

    pcap_if_t* all_devices;
    if (pcap_findalldevs(&all_devices, error_buffer) == -1) {
        std::cerr << "Error: " << error_buffer << std::endl;
        return 1;
    }

    pcap_if_t* selected_device = all_devices;
    for (int i = 0; i < 3; i++) {
        selected_device = selected_device->next;
    }

    std::cout << "Using: " << selected_device->description << std::endl;

    pcap_t* handle = pcap_open_live(
        selected_device->name,
        65536, 1, 1000,
        error_buffer
    );

    if (handle == nullptr) {
        std::cerr << "Failed: " << error_buffer << std::endl;
        return 1;
    }

    std::cout << "Capturing packets... open browser to generate traffic!\n" << std::endl;

    pcap_loop(handle, 500, packet_handler, nullptr);

    // ═══════════════════════════════════════════════════════════
    // EXPORT CSV FOR ML TRAINING
    // ═══════════════════════════════════════════════════════════
    std::cout << "\n\nExporting data for ML training..." << std::endl;
    std::ofstream csv_file("firewall_training_data.csv");
    
    // CSV Header
    csv_file << "src_ip,dest_ip,src_port,dest_port,protocol,packet_count,total_bytes,label\n";

    int labeled_count = 0;
    for (auto& pair : flow_table) {
        Flow& f = pair.second;
        
        // Determine label (1=BLOCKED, 0=ALLOWED)
        int label = should_block(f.src_ip, f.dest_ip, f.src_port, f.dest_port) ? 1 : 0;
        
        // Write to CSV
        csv_file << f.src_ip << ","
                 << f.dest_ip << ","
                 << f.src_port << ","
                 << f.dest_port << ","
                 << f.protocol << ","
                 << f.packet_count << ","
                 << f.total_bytes << ","
                 << label << "\n";
        
        labeled_count++;
    }
    csv_file.close();

    std::cout << "\n========================================" << std::endl;
    std::cout << "✅ CSV EXPORT COMPLETE!" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << "File: firewall_training_data.csv" << std::endl;
    std::cout << "Flows exported: " << labeled_count << std::endl;
    std::cout << "Send this CSV to Shristi for ML training!" << std::endl;
    std::cout << "========================================\n" << std::endl;

    pcap_freealldevs(all_devices);
    pcap_close(handle);
    return 0;
}