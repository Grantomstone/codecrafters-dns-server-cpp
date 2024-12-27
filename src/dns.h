#pragma once
#include <cstdint>
#include <string>
#include <array>
#include <vector>
#include <arpa/inet.h>
#include <cstring>
#include <iostream>
#include <ios>
#include <algorithm>

//// DNS HEADER FLAGS
const uint16_t QR_QUERY = 0x8000;   // query
const uint16_t QR_REPLY = 0x0;      // reply
const uint16_t AA = 0x0800;         // authoritative answer
const uint16_t TR = 0x0400;         // truncated
const uint16_t RD = 0x0200;         // recursion desired
const uint16_t RA = 0x0100;         // recursion available

class dns_message {
    private:
        std::array<uint8_t, 1024> message;
        size_t msg_size;

        struct dns_header_t {
            uint16_t id;                    // transaction id
            uint16_t flags;
            uint16_t qdcount;               // question count
            uint16_t ancount;               // answer count
            uint16_t nscount;               // authority resource records
            uint16_t arcount;               // additional resource records
        };

        struct dns_question_t {
            std::vector<uint8_t> qname; // domain name
            uint16_t qtype;                 // query type
            uint16_t qclass;                // query class
        };

        void encode_dns_header();           // set DNS header to network order
        void encode_dns_question();         // set DNS question's static types to network order

    public:
        
        dns_header_t header;
        dns_question_t question;

        int8_t encode_qname(std::string domain_name); // take a string, and convert it to a std::vector of u8 to be encoded as per spec
        std::array<uint8_t, 1024>  generate_dns_message(); // WIP; will generate the final DNS message to send over the wire
        size_t get_size();                  // set 
};



