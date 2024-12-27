#include "dns.h"

void dns_message::encode_dns_header() {
    dns_header.id = htons(dns_header.id);
    dns_header.flags = htons(dns_header.flags);
    dns_header.qdcount = htons(dns_header.qdcount);
    dns_header.ancount = htons(dns_header.ancount);
    dns_header.nscount = htons(dns_header.nscount);
    dns_header.arcount = htons(dns_header.arcount);
}

void dns_message::encode_qname(std::string domain_name) {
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
    dns_question.qname = output;
}

void dns_message::encode_dns_question() {
    dns_question.qtype = htons(dns_question.qtype);
    dns_question.qclass = htons(dns_question.qclass);
}

size_t dns_message::get_size() {
    return msg_size;
}

char * dns_message::generate_dns_message() {
    std::fill(message, message + 1024, 0);
    encode_dns_header();
    size_t offset = 0;
    std::memcpy(&message, &dns_header, sizeof(dns_header_t));
    offset += sizeof(dns_header_t);
    encode_dns_question();
    std::memcpy(&message+offset, dns_question.qname.data(), dns_question.qname.size());
    offset += dns_question.qname.size();
    std::memcpy(&message+offset, &dns_question.qtype, sizeof(uint16_t));
    offset += sizeof(uint16_t);
    std::memcpy(&message+offset, &dns_question.qclass, sizeof(uint16_t));
    offset += sizeof(uint16_t);
    msg_size = offset;
    return message;
}
