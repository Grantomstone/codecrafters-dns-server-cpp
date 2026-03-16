#include <cstdint>
#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <ios>
#include <netdb.h>
#include "dns.h"

int main(int argc, char* argv[]) {
    std::string resolverIP = "";
    std::string resolverPort = "";
    bool forwarding = false;
    if (argc == 3 && std::string(argv[1]) == "--resolver") {
        forwarding = true;
        std::string resolverAddress = std::string(argv[2]);
        for (int i = 0; i < resolverAddress.length(); i++) {
            if (resolverAddress[i] == ':') {
                resolverIP = resolverAddress.substr(0,i);
                resolverPort = resolverAddress.substr(i+1);
            }
        }
    }

    if (forwarding) {
        const struct addrinfo hints = {
            .ai_family = AF_INET,
            .ai_socktype = SOCK_DGRAM,
            .ai_protocol = 0
        };
        struct addrinfo *result;

        int status = getaddrinfo(resolverIP.c_str(), resolverPort.c_str(), &hints, &result);
        if (status != 0) {
            std::cerr << "resolver address resolution failed: " << gai_strerror(status) << "..." << std::endl;
            return 1;
        }
    }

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

        dns_message input;
        input.decode_dns_message(&buffer[0], bytesRead);
        dns_header head = input.get_header();
        uint16_t id = head.get_header_id();
        OPCODE opcode = head.get_header_opcode();
        RCODE rcode = head.get_header_rcode();
        bool rd = head.get_recursion_desired();
        std::vector<dns_question> input_questions = input.get_questions();
        std::vector<dns_answer> input_answers = input.get_answers();

        dns_message msg;
        msg.set_header(dns_header(id,QR::RESPONSE, opcode, false, false, rd, false, rcode,0,0,0,0));

        //msg.questions.push_back(dns_question(input.questions.front().get_qname(), QTYPE::A, QCLASS::IN));

        IPv4_address addr = {8,8,8,8};
        std::vector<uint8_t> addr_vec = IPv4_to_vector(addr);
        //msg.answers.push_back(dns_answer(input.questions.front().get_qname(),TYPE::A, CLASS::IN, 60, addr_vec.size(),addr_vec));
        //msg.answers.push_back(dns_answer(input.questions.back().get_qname(),TYPE::A, CLASS::IN, 60, addr_vec.size(),addr_vec));
        for (dns_question &ans : input_questions) {
            msg.add_question(dns_question(ans.get_qname(), QTYPE::A, QCLASS::IN));
            msg.add_answer(dns_answer(ans.get_qname(), TYPE::A, CLASS::IN, 60, addr_vec.size(), addr_vec));
        }
        std::vector<uint8_t> buf = msg.generate_dns_vec();

        // Send response
        if (sendto(udpSocket, &buf[0], buf.size(), 0, reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen) == -1) {
            perror("Failed to send response");
        }
    }

    close(udpSocket);

    return 0;
}
