#pragma once
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>
#include <array>
#include <tuple>
#include <vector>
#include <arpa/inet.h>
#include <cstring>
#include <cstdlib>
#include <iostream>
#include <ios>
#include <algorithm>

//// DNS HEADER FLAGS
const uint16_t AA = 0b0000010000000000;         // authoritative answer
const uint16_t TC = 0b0000001000000000;         // truncated
const uint16_t RD = 0b0000000100000000;         // recursion desired
const uint16_t RA = 0b0000000010000000;         // recursion available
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

class dns_header {
    private:
        uint16_t id;                                // transaction id
        uint16_t flags;
        uint16_t qdcount;                           // question count
        uint16_t ancount;                           // answer count
        uint16_t nscount;                           // authority resource records
        uint16_t arcount;                           // additional resource records

        void set_header_flags(QR qr, OPCODE opcode, bool aa, bool tc, bool rd, bool ra, RCODE rcode);   // set header flags
    public:
        dns_header(uint16_t id, QR qr, OPCODE opcode, bool aa, bool tc, bool rd, bool ra, RCODE rcode, uint16_t qdcount, uint16_t ancount, uint16_t nscount, uint16_t arcount);
        dns_header(uint16_t id, uint16_t raw_flags, uint16_t qdcount, uint16_t ancount, uint16_t nscount, uint16_t arcount);
        dns_header();
        //void set_header(uint16_t id, uint16_t qdcount, uint16_t ancount, uint16_t nscount, uint16_t arcount);
        std::vector<uint8_t> encode_dns_header();   // set DNS header to network order

        uint16_t get_header_id() const;                 // get ID of DNS packet
        enum OPCODE get_header_opcode() const;          // get OPCODE in header
        enum RCODE get_header_rcode() const;            // get RCODE in header
        bool get_authoritative_answer() const;          // get AA value
        bool get_truncation() const;                    // get TC value
        bool get_recursion_desired() const;             // get the Recusrion desired value
        bool get_recursion_available() const;           // get RA value
        uint16_t get_header_qdcount() const;
        uint16_t get_header_ancount() const;
        uint16_t get_header_nscount() const;
        uint16_t get_header_arcount() const;
        void set_qdcount(uint16_t questions);           // set question number
        void set_ancount(uint16_t answers);             // set question number

        std::string to_string();                        // generate a string for debugging purposes
};

class dns_question {
    private:
        std::vector<uint8_t> qname;                 // domain name
        uint16_t qtype;                             // query type
        uint16_t qclass;                            // query class

        int8_t encode_qname(const std::string domain_name); // take a string, and convert it to a std::vector of u8 to be encoded as per spec
    public:
        dns_question(const std::vector<uint8_t> qname, QTYPE qtype, QCLASS qclass);
        dns_question(const std::vector<uint8_t> qname, uint16_t qtype, uint16_t qclass);
        dns_question();
        //void set_question(const std::vector<uint8_t> qname, QTYPE qtype, QCLASS qclass);
        std::vector<uint8_t> encode_dns_question(); // set DNS question's static types to network order
        std::vector<uint8_t> get_qname() const;           // get qname field

        std::string to_string();                    // generate a string for debugging purposes
};

class dns_answer {
    private:
        std::vector<uint8_t> name;
        uint16_t type;
        uint16_t Class;
        uint32_t ttl;
        uint16_t rdlength;
        std::vector<uint8_t> rdata;

        int8_t encode_name(const std::string domain_name);  // take a string, and convert it to a std::vector of u8 to be encoded as per spec
        void add_rdata(const std::vector<uint8_t> data);    // take a string, and set the rdata field as well as the rdlength field
    public:
        dns_answer(const std::vector<uint8_t> name, TYPE type, CLASS Class, uint32_t ttl, uint16_t rdlength, const std::vector<uint8_t> rdata);
        dns_answer(const std::vector<uint8_t> name, uint16_t type, uint16_t Class, uint32_t ttl, uint16_t rdlength, const std::vector<uint8_t> rdata);
        dns_answer();
        std::string to_string();
        //void set_answer(const std::vector<uint8_t> name, TYPE type, CLASS Class, uint32_t ttl, uint16_t rdlength, const std::vector<uint8_t> rdata);
        std::vector<uint8_t> encode_dns_answer();   // set DNS answer's static types to network order
};

class dns_message {
    private:
        std::tuple<std::vector<uint8_t>, size_t> decode_domain(const std::vector<uint8_t> &vec, size_t index);

        dns_header header;
        std::vector<dns_question> questions;
        std::vector<dns_answer> answers;
    public:
        dns_header get_header();                        // get header from decoded message
        std::vector<dns_question> get_questions();      // get vector of questions from message
        std::vector<dns_answer> get_answers();          // get vector of answers from message
        void set_header(dns_header head);               // add header to dns_message
        void add_question(dns_question question);      // add question to dns message
        void add_answer(dns_answer answer);             // add answer to dns message
        void set_answers(std::vector<dns_answer> answers); // set answers from parsed upstream response
        void decode_answers(const std::vector<uint8_t> &raw_bytes, size_t &index, uint16_t count); // decode answer section

        std::vector<uint8_t> generate_dns_vec();
        void decode_dns_message(char * ptr, size_t size); // will deserialize stream back into a DNS packet
};
