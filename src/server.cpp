#include <cstdint>
#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <vector>
#include <array>
#include <ios>
#include "dns.h"

int main() {
    // Flush after every std::cout / std::cerr
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;

    // Disable output buffering
    setbuf(stdout, NULL);

    // You can use print statements as follows for debugging, they'll be visible when running tests.
    std::cout << "Logs from your program will appear here!" << std::endl;

    // Uncomment this block to pass the first stage
    int udpSocket;
    struct sockaddr_in clientAddress;

    udpSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if (udpSocket == -1) {
        std::cerr << "Socket creation failed: " << strerror(errno) << "..." << std::endl;
        return 1;
    }

    // Since the tester restarts your program quite often, setting REUSE_PORT
    // ensures that we don't run into 'Address already in use' errors
    int reuse = 1;
    if (setsockopt(udpSocket, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse)) < 0) {
        std::cerr << "SO_REUSEPORT failed: " << strerror(errno) << std::endl;
        return 1;
    }

    sockaddr_in serv_addr = { .sin_family = AF_INET,
                              .sin_port = htons(2053),
                              .sin_addr = { htonl(INADDR_ANY) },
                            };

    if (bind(udpSocket, reinterpret_cast<struct sockaddr*>(&serv_addr), sizeof(serv_addr)) != 0) {
        std::cerr << "Bind failed: " << strerror(errno) << std::endl;
        return 1;
    }

    int bytesRead;
    char buffer[512];
    socklen_t clientAddrLen = sizeof(clientAddress);

    while (true) {
        // Receive data
        bytesRead = recvfrom(udpSocket, buffer, sizeof(buffer), 0, reinterpret_cast<struct sockaddr*>(&clientAddress), &clientAddrLen);
        if (bytesRead == -1) {
            perror("Error receiving data");
            break;
        }

        buffer[bytesRead] = '\0';
        std::cout << "Received " << bytesRead << std::endl;

        int a = 0;
        for (int i = 0; i < bytesRead + 1; i++) {
            a++;
            std::cout << std::hex << static_cast<unsigned short int>(buffer[i]);
            std::string spacer = (buffer[i] > 16) ? " " : "  ";
            std::cout << spacer;
            if(a % 16 == 0) {
                std::cout << "\n";
            }
        }
        std::cout << std::endl;

        dns_message input;
        input.decode_dns_message(&buffer[0], bytesRead);
        OPCODE op = input.get_header_opcode();
        RCODE rc = input.get_header_rcode();
        bool rd = input.get_recursion_desired();
        uint16_t id = input.get_header_id();

        std::cout << "DNS message id: " << id << "\n";

        dns_message msg;
        msg.header.id = id;
        msg.set_header_flags(QR::RESPONSE, op, false, false, rd, false, rc);
        msg.header.qdcount = 1;
        msg.header.ancount = 1;
        msg.header.nscount = 0;
        msg.header.arcount = 0;

        //msg.encode_qname("codecrafters.io");
        msg.question.qname = input.question.qname;
        msg.question.qtype = static_cast<uint16_t>(QTYPE::A);
        msg.question.qclass = static_cast<uint16_t>(QCLASS::IN);

        msg.answer.name = input.question.qname;
        msg.answer.type = static_cast<uint16_t>(TYPE::A);
        msg.answer.Class = static_cast<uint16_t>(CLASS::IN);
        msg.answer.ttl = 60;
        IPv4_address addr = {8,8,8,8};
        std::vector<uint8_t> addr_vec = IPv4_to_vector(addr);
        msg.add_rdata(addr_vec);
        std::array<uint8_t, 1024> buffer = msg.generate_dns_message();
        
        std::cout << "IPv4 address length: " << addr_vec.size() << "\n";
        a = 0;
        for (int i = 0; i < msg.get_size(); i++) {
            a++;
            std::cout << std::hex << static_cast<unsigned int>(buffer[i]);
            std::string spacer = (buffer[i] > 16) ? " " : "  ";
            std::cout << spacer;
            if(a % 16 == 0) {
                std::cout << "\n";
            }
        }
        std::cout << std::endl;
        

        std::cout << "size of DNS packet: " << msg.get_size() << std::endl;
        

        // Send response
        if (sendto(udpSocket, &buffer[0], msg.get_size(), 0, reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen) == -1) {
            perror("Failed to send response");
        }
    }

    close(udpSocket);

    return 0;
}
