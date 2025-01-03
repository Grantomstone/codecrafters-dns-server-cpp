#include "dns.h"
#include <cstdint>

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


