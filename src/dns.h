#pragma once
#include <cstddef>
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
const uint16_t AA = 0b0000010000000000;         // authoritative answer
const uint16_t TC = 0b0000001000000000;         // truncated
const uint16_t RD = 0b0000000100000000;         // recursion desired
const uint16_t RA = 0b0000000010000000;          // recursion available
// STRUCTS

struct IPv4_address {
    std::array<uint8_t, 4> address;
};

std::vector<uint8_t> IPv4_to_vector(IPv4_address addr);

// ENUM 
enum class QR : uint8_t {QUERY = 0, RESPONSE = 1};
enum class OPCODE : uint8_t {QUERY = 0, IQUERY = 1, STATUS = 2};
enum class RCODE : uint8_t {OK = 0, FMT_ERR = 1, SVR_FAIL = 2,NAME_ERR = 3, NOT_IMPL = 4, REFUSED = 5};

enum class TYPE : uint16_t {A = 1, NS = 2, CNAME = 5, SOA = 6, WKS = 11, PTR = 12, HINFO = 13, MINFO = 14, MX = 15, TXT = 16};
enum class QTYPE : uint16_t {A = 1, NS = 2, CNAME = 5, SOA = 6, WKS = 11, PTR = 12, HINFO = 13, MINFO = 14, MX = 15, TXT = 16, AXFR = 252, MAILB = 253, ASTERISK = 255};
enum class CLASS : uint16_t {IN = 1, CH = 3, HS = 4};
enum class QCLASS : uint16_t {IN = 1, CH = 3, HS = 4, ASTERISK = 255};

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
            std::vector<uint8_t> qname;     // domain name
            uint16_t qtype;                 // query type
            uint16_t qclass;                // query class
        };

        struct dns_answer_t {
            std::vector<uint8_t> name;
            uint16_t type;
            uint16_t Class;
            uint32_t ttl;
            uint16_t rdlength;
            std::vector<uint8_t> rdata;
        };


        void encode_dns_header();           // set DNS header to network order
        void encode_dns_question();         // set DNS question's static types to network order
        void encode_dns_answer();           // set DNS answer's static types to network order
        std::vector<uint8_t> decode_domain(const std::vector<uint8_t> &vec, size_t index);

    public:
        dns_header_t header;
        dns_question_t question;
        dns_answer_t answer;

        enum OPCODE get_header_opcode();    // get OPCODE in header
        enum RCODE get_header_rcode();      // get RCODE in header
        bool get_recursion_desired();       // get the Recusrion desired value
        uint16_t get_header_id();           // get ID of DNS packet
        void set_header_flags(QR qr, OPCODE opcode, bool aa, bool tc, bool rd, bool ra, RCODE rcode);   // set header flags

        int8_t encode_qname(const std::string domain_name); // take a string, and convert it to a std::vector of u8 to be encoded as per spec
        int8_t encode_name(const std::string domain_name);  // take a string, and convert it to a std::vector of u8 to be encoded as per spec
        void add_rdata(const std::vector<uint8_t> rdata);   // take a string, and set the rdata field as well as the rdlength field 
        std::array<uint8_t, 1024>  generate_dns_message();  // WIP; will generate the final DNS message to send over the wire
        size_t get_size();                  // get the number of bytes of the current dns message
        void decode_dns_message(char * ptr, size_t size); // will deserialize stream back into a DNS packet
};
