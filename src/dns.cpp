#include "dns.h"

void dns_message::encode_dns_header() {
    header.id = htons(header.id);
    header.flags = htons(header.flags);
    header.qdcount = htons(header.qdcount);
    header.ancount = htons(header.ancount);
    header.nscount = htons(header.nscount);
    header.arcount = htons(header.arcount);
}

int8_t dns_message::encode_qname(std::string domain_name) {
    if ((domain_name.size() > 253 && domain_name.back() != '.') || (domain_name.size() > 254 && domain_name.back() == '.')) {
        // Domain name should be 253 characters or 254 with trailing '.' (RFC 1035 Section 2.3.4)
        return -1;
    }
    std::vector<std::string> words;
    std::vector<uint8_t> output;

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
        output.push_back(length);
        for (const char chr : word) {
            output.push_back(chr);
        }
    }
    output.push_back(0);
    question.qname = output;
    return 0;
}

void dns_message::encode_dns_question() {
    question.qtype = htons(question.qtype);
    question.qclass = htons(question.qclass);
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
    msg_size = offset;
    std::array<uint8_t, 1024> output = message;
    return output;
}
