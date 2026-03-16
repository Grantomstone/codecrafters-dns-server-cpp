#include <cstdint>
#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <ios>
#include <netdb.h>
#include <vector>
#include "dns.h"

int main(int argc, char* argv[]) {
    std::string resolverIP = "";
    std::string resolverPort = "";
    bool forwarding = false;
    struct addrinfo *resolverAddr = nullptr;
    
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

        int status = getaddrinfo(resolverIP.c_str(), resolverPort.c_str(), &hints, &resolverAddr);
        if (status != 0) {
            std::cerr << "resolver address resolution failed: " << gai_strerror(status) << "..." << std::endl;
            return 1;
        }
    }

    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;
    setbuf(stdout, NULL);

    int udpSocket;
    struct sockaddr_in clientAddress;

    udpSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if (udpSocket == -1) {
        std::cerr << "Socket creation failed: " << strerror(errno) << "..." << std::endl;
        return 1;
    }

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

    int upstreamSocket = -1;
    if (forwarding) {
        upstreamSocket = socket(AF_INET, SOCK_DGRAM, 0);
        if (upstreamSocket == -1) {
            std::cerr << "Upstream socket creation failed: " << strerror(errno) << "..." << std::endl;
            return 1;
        }
        
        struct timeval timeout;
        timeout.tv_sec = 2;
        timeout.tv_usec = 0;
        setsockopt(upstreamSocket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    }

    int bytesRead;
    char buffer[512];
    socklen_t clientAddrLen = sizeof(clientAddress);

    while (true) {
        bytesRead = recvfrom(udpSocket, buffer, sizeof(buffer), 0, reinterpret_cast<struct sockaddr*>(&clientAddress), &clientAddrLen);
        if (bytesRead == -1) {
            perror("Error receiving data");
            break;
        }

        dns_message input;
        input.decode_dns_message(&buffer[0], bytesRead);
        dns_header head = input.get_header();
        uint16_t id = head.get_header_id();
        OPCODE opcode = head.get_header_opcode();
        RCODE rcode = head.get_header_rcode();
        bool rd = head.get_recursion_desired();
        std::vector<dns_question> input_questions = input.get_questions();
        uint16_t qdcount = head.get_header_qdcount();

        dns_message response_msg;
        response_msg.set_header(dns_header(id, QR::RESPONSE, opcode, false, false, rd, true, rcode, 0, 0, 0, 0));

        for (const auto& q : input_questions) {
            response_msg.add_question(dns_question(q.get_qname(), QTYPE::A, QCLASS::IN));
        }

        if (forwarding && qdcount == 1) {
            std::vector<uint8_t> query_vec(buffer, buffer + bytesRead);
            
            ssize_t sent = sendto(upstreamSocket, query_vec.data(), query_vec.size(), 0, 
                                  resolverAddr->ai_addr, resolverAddr->ai_addrlen);
            if (sent == -1) {
                perror("Failed to forward query");
                continue;
            }

            char response_buf[512];
            struct sockaddr_storage resolver_response_addr;
            socklen_t resolver_addrlen = sizeof(resolver_response_addr);
            ssize_t resp_len = recvfrom(upstreamSocket, response_buf, sizeof(response_buf), 0,
                                         (struct sockaddr*)&resolver_response_addr, &resolver_addrlen);
            
            if (resp_len > 0) {
                dns_message upstream_response;
                upstream_response.decode_dns_message(response_buf, resp_len);
                
                std::vector<dns_answer> answers = upstream_response.get_answers();
                for (const auto& ans : answers) {
                    response_msg.add_answer(ans);
                }
            }
        } else if (forwarding && qdcount > 1) {
            std::cerr << "Multi-question handling: " << qdcount << " questions" << std::endl;
            for (size_t i = 0; i < input_questions.size(); i++) {
                dns_message single_query;
                single_query.set_header(dns_header(id, QR::QUERY, opcode, false, false, rd, false, RCODE::OK, 1, 0, 0, 0));
                single_query.add_question(dns_question(input_questions[i].get_qname(), QTYPE::A, QCLASS::IN));
                
                std::vector<uint8_t> query_vec = single_query.generate_dns_vec();
                
                std::cerr << "Query hex: ";
                for (size_t j = 0; j < query_vec.size() && j < 50; j++) {
                    std::cerr << std::hex << (int)query_vec[j] << " ";
                }
                std::cerr << std::dec << std::endl;
                
                ssize_t sent = sendto(upstreamSocket, query_vec.data(), query_vec.size(), 0,
                                       resolverAddr->ai_addr, resolverAddr->ai_addrlen);
                std::cerr << "Sent query " << i << ": " << sent << " bytes" << std::endl;
                if (sent == -1) {
                    continue;
                }

                char response_buf[512];
                struct sockaddr_storage resolver_response_addr;
                socklen_t resolver_addrlen = sizeof(resolver_response_addr);
                ssize_t resp_len = recvfrom(upstreamSocket, response_buf, sizeof(response_buf), 0,
                                             (struct sockaddr*)&resolver_response_addr, &resolver_addrlen);
                std::cerr << "Received response " << i << ": " << resp_len << " bytes" << std::endl;
                
                if (resp_len > 0) {
                    uint16_t rcode = ((uint16_t)(response_buf[3] & 0x0F));
                    std::cerr << "RCODE: " << rcode << std::endl;
                    
                    dns_message upstream_response;
                    upstream_response.decode_dns_message(response_buf, resp_len);
                    
                    std::vector<dns_answer> answers = upstream_response.get_answers();
                    std::cerr << "Answers for query " << i << ": " << answers.size() << std::endl;
                    for (const auto& ans : answers) {
                        response_msg.add_answer(ans);
                    }
                }
            }
        }

        std::vector<uint8_t> buf = response_msg.generate_dns_vec();

        if (sendto(udpSocket, &buf[0], buf.size(), 0, reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen) == -1) {
            perror("Failed to send response");
        }
    }

    close(udpSocket);
    if (upstreamSocket != -1) close(upstreamSocket);
    if (resolverAddr) freeaddrinfo(resolverAddr);

    return 0;
}
