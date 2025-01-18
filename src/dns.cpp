#include "dns.h"
#include <cstdint>
#include <netinet/in.h>

// -- PRIVATE FUNCTIONS

struct return_name {
    int8_t status;
    std::vector<uint8_t> name;
};

return_name encode_domain(std::string domain_name) {
    uint8_t status = 0;
    std::vector<uint8_t> output{};
    if ((domain_name.size() > 253 && domain_name.back() != '.') || (domain_name.size() > 254 && domain_name.back() == '.')) {
        // Domain name should be 253 characters or 254 with trailing '.' (RFC 1035 Section 2.3.4)
        return return_name{.status = -1, .name = output};
    }
    std::vector<std::string> words;

    size_t start = 0;
    size_t end = domain_name.find('.');

    while (end != std::string::npos) {
        if (end > start) {
            words.push_back(domain_name.substr(start, end-start));
        }
        start = end + 1;
        end = domain_name.find('.', start);
    }

    if (start < domain_name.length()) {
        words.push_back(domain_name.substr(start));
    }

    for (std::string word : words) {
        uint8_t length = word.length();
        if (length > 63) {
            // individual labels should be 63 octets at most (RFC 1035 Section 2.3.4)
            return return_name{.status = -2, .name = std::vector<uint8_t>()};
        }
        output.push_back(length);
        for (const char chr : word) {
            output.push_back(chr);
        }
    }
    output.push_back(0);
    return return_name{.status = 0, .name = output};
}
// -- PUBLIC FUNCTIONS

std::vector<uint8_t> IPv4_to_vector(IPv4_address addr) {
    std::vector<uint8_t> out {};
    for (const uint8_t data : addr.address) {
        out.push_back(data);
    }
    return out;
}

// -- MEMBER FUNCTIONS

uint16_t dns_message::get_header_id() {
    return header.id;
}
enum OPCODE dns_message::get_header_opcode() {
    const uint16_t opcode_mask = 0b0111100000000000;
    uint16_t opcode = (header.flags & opcode_mask) >> 11;
    OPCODE output = static_cast<OPCODE>(opcode);
    return output;
}
enum RCODE dns_message::get_header_rcode() {
    const uint16_t rcode_mask = 0b0000000000001111;
    uint16_t rcode = (header.flags & rcode_mask);
    RCODE output = static_cast<RCODE>(rcode);
    return output;
}
bool dns_message::get_recursion_desired() {
    uint16_t rd = header.flags & RD;
    return rd != 0 ? true : false;
}

void dns_message::set_header_flags(QR qr, OPCODE opcode, bool aa, bool tc, bool rd, bool ra, RCODE rcode) {
    uint16_t output = 0;
    output = output | ((uint8_t)opcode << 11);
    if (opcode == OPCODE::QUERY) {
        output = output | (uint8_t)rcode;
    } else {
        output = output | (uint8_t)RCODE::NOT_IMPL;
    }
    if (qr == QR::RESPONSE) { output = output | 0x8000; }
    if (aa) { output = output | AA; }
    if (tc) { output = output | TC; }
    if (rd) { output = output | RD; }
    if (ra) { output = output | RA; }
    header.flags = output;
}

void dns_message::encode_dns_header() {
    header.id = htons(header.id);
    header.flags = htons(header.flags);
    header.qdcount = htons(header.qdcount);
    header.ancount = htons(header.ancount);
    header.nscount = htons(header.nscount);
    header.arcount = htons(header.arcount);
}

int8_t dns_message::encode_qname(const std::string domain_name) {
    auto [status, output] = encode_domain(domain_name);
    if (status != 0) {
        return status;
    }
    question.qname = output;
    return 0;
}

int8_t dns_message::encode_name(const std::string domain_name) {
    auto [status, vec] = encode_domain(domain_name);
    if (status != 0) {
        return status;
   }
   answer.name = vec;
    return 0;
}

void dns_message::add_rdata(const std::vector<uint8_t> rdata) {
    answer.rdlength = rdata.size();
    for (const char chr : rdata) {
        answer.rdata.push_back(chr);
    }
}

void dns_message::encode_dns_question() {
    question.qtype = htons(question.qtype);
    question.qclass = htons(question.qclass);
}

void dns_message::encode_dns_answer() {
    answer.type = htons(answer.type);
    answer.Class = htons(answer.Class);
    answer.rdlength = htons(answer.rdlength);
    answer.ttl = htonl(answer.ttl);
}

std::vector<uint8_t> dns_message::decode_domain(const std::vector<uint8_t> &vec, size_t index) {
    size_t start = index;
    uint8_t label_size = vec.at(index);
    size_t end = start + label_size + 1;
    while (label_size != 0) {
        label_size = vec.at(end);
        end = end + label_size + 1;
    }
    std::vector<uint8_t> output (vec.begin() + start, vec.begin() + end);
    return output;
}

size_t dns_message::get_size() {
    return msg_size;
}

std::array<uint8_t, 1024> dns_message::generate_dns_message() {
    message.fill(0);
    size_t offset = 0;
    //encode header section
    encode_dns_header();
    std::memcpy(&message[0], &header, sizeof(dns_header_t));
    offset += sizeof(dns_header_t);

    //encode question section
    encode_dns_question();
    std::copy(question.qname.begin(), question.qname.end(), message.begin() + offset);
    offset += question.qname.size();
    std::memcpy(&message[0] + offset, &question.qtype, sizeof(uint16_t));
    offset += sizeof(uint16_t);
    std::memcpy(&message[0] + offset, &question.qclass, sizeof(uint16_t));
    offset += sizeof(uint16_t);

    //encode answer section
    encode_dns_answer();
    std::copy(answer.name.begin(), answer.name.end(), message.begin() + offset);
    offset += answer.name.size();
    std::memcpy(&message[0] + offset, &answer.type, sizeof(uint16_t));
    offset += sizeof(uint16_t);
    std::memcpy(&message[0] + offset, &answer.Class, sizeof(uint16_t));
    offset += sizeof(uint16_t);
    std::memcpy(&message[0] + offset, &answer.ttl, sizeof(uint32_t));
    offset += sizeof(uint32_t);
    std::memcpy(&message[0] + offset, &answer.rdlength, sizeof(uint16_t));
    offset += sizeof(uint16_t);
    std::copy(answer.rdata.begin(), answer.rdata.end(), message.begin() + offset);
    offset += answer.rdata.size();

    msg_size = offset;
    std::array<uint8_t, 1024> output = message;
    return output;
}

void dns_message::decode_dns_message(char * ptr, size_t size) {
    std::vector<uint8_t> raw_bytes (ptr, ptr + size);
    header.id = ((uint16_t)raw_bytes.at(0) << 8) | raw_bytes.at(1);
    std::cout << "0x" << std::hex << int(raw_bytes[0]) << " + 0x" << std::hex << int(raw_bytes[1]) << " gives us " << header.id << "\n";
    header.flags = ((uint16_t)raw_bytes.at(2) << 8) | raw_bytes.at(3);
    std::cout << "FLAG: " << header.flags << "\n";
    header.qdcount = ((uint16_t)raw_bytes.at(4) << 8) | raw_bytes.at(5);
    header.ancount = ((uint16_t)raw_bytes.at(6) << 8) | raw_bytes.at(7);
    header.nscount = ((uint16_t)raw_bytes.at(8) << 8) | raw_bytes.at(9);
    header.arcount = ((uint16_t)raw_bytes.at(10) << 8) | raw_bytes.at(11);
    question.qname = decode_domain(raw_bytes, 12);
    size_t index = 11 + question.qname.size();
    question.qtype = ((uint16_t)raw_bytes.at(index + 1) << 8) | raw_bytes.at(index + 1);
    index += 2;
    question.qclass = ((uint16_t)raw_bytes.at(index + 1) << 8) | raw_bytes.at(index + 1);
}
