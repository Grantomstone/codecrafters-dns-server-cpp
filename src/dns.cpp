#include "dns.h"
#include <cctype>
//#include <netinet/in.h>
//#include <sys/types.h>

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

std::tuple<uint8_t, uint8_t> uint16_to_uint8(uint16_t num) {
    return {static_cast<uint8_t>((num >> 8) & 0xFF),static_cast<uint8_t>(num & 0xFF)};
}

std::tuple<uint8_t, uint8_t, uint8_t, uint8_t> uint32_to_uint8(uint32_t num) {
    return {static_cast<uint8_t>((num >> 24) & 0xFF),static_cast<uint8_t>((num >> 16) & 0xFF),static_cast<uint8_t>((num >> 8) & 0xFF),static_cast<uint8_t>(num & 0xFF)};
}

std::string opcode_to_string(OPCODE op) {
    switch(op) {
        case OPCODE::QUERY:
        return "QUERY";
        case OPCODE::IQUERY:
        return "IQUERY";
        case OPCODE::STATUS:
        return "STATUS";
    }
    return "NaN";
}

std::string rcode_to_string(RCODE rc) {
    switch (rc) {
        case RCODE::OK:
        return "NOERROR";
        case RCODE::FMT_ERR:
        return "FORMAT ERROR";
        case RCODE::REFUSED:
        return "REFUSE ERROR";
        case RCODE::NAME_ERR:
        return "NAME ERROR";
        case RCODE::NOT_IMPL:
        return "NOT IMPLEMENTED";
        case RCODE::SVR_FAIL:
        return "SERVER FAILURE";
    }
    return "NaN";
}

std::string type_to_string(TYPE type) {
    std::string output {"NaN"};
    switch(type) {
        case TYPE::A:
            output = "A";
        case TYPE::MX:
            output = "MX";
        case TYPE::NS:
            output = "NS";
        case TYPE::PTR:
            output = "PTR";
        case TYPE::SOA:
            output = "SOA";
        case TYPE::TXT:
            output = "TXT";
        case TYPE::WKS:
            output = "WKS";
        case TYPE::CNAME:
            output = "CNAME";
        case TYPE::HINFO:
            output = "HINFO";
        case TYPE::MINFO:
            output = "MINFO";
    }
    return output;
}

std::string class_to_string(CLASS Class) {
    std::string output {"NaN"};
    switch(Class) {
        case CLASS::IN:
            output = "IN";
        case CLASS::CH:
            output = "CH";
        case CLASS::HS:
            output = "HS";
    }
    return output;
}

std::string qclass_to_string(QCLASS qclass) {
    std::string output {"NaN"};
    switch(qclass) {
        case QCLASS::HS:
            output = "HS";
        case QCLASS::CH:
            output = "CH";
        case QCLASS::IN:
            output = "IN";
        case QCLASS::ASTERISK:
            output = "*";
    }
    return output;
}

std::string qtype_to_string(QTYPE qtype) {
    std::string output {"NaN"};
    switch (qtype) {
        case QTYPE::A:
            output = "A";
        case QTYPE::MX:
            output = "MX";
        case QTYPE::NS:
            output = "NS";
        case QTYPE::PTR:
            output = "PTR";
        case QTYPE::SOA:
            output = "SOA";
        case QTYPE::TXT:
            output = "TXT";
        case QTYPE::WKS:
            output = "WKS";
        case QTYPE::AXFR:
            output = "AXFR";
        case QTYPE::CNAME:
            output = "CNAME";
        case QTYPE::HINFO:
            output = "HINFO";
        case QTYPE::MINFO:
            output = "MINFO";
        case QTYPE::MAILB:
            output = "MAILB";
        case QTYPE::ASTERISK:
            output = "*";
    }
    return output;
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

dns_header::dns_header(uint16_t id, QR qr, OPCODE opcode, bool aa, bool tc, bool rd, bool ra, RCODE rcode, uint16_t qdcount, uint16_t ancount, uint16_t nscount, uint16_t arcount) {
    set_header_flags(qr, opcode, aa, tc, rd, ra, rcode);
    this->id = id;
    this->qdcount = qdcount;
    this->ancount = ancount;
    this->nscount = nscount;
    this->arcount = arcount;
}

dns_header::dns_header(uint16_t id, uint16_t raw_flags, uint16_t qdcount, uint16_t ancount, uint16_t nscount, uint16_t arcount) : id(id), flags(raw_flags), qdcount(qdcount), ancount(ancount), nscount(nscount), arcount(arcount) {}

dns_header::dns_header() : id(0), flags(0), qdcount(0), ancount(0), nscount(0), arcount(0) {}

uint16_t dns_header::get_header_id() const {
    return id;
}
enum OPCODE dns_header::get_header_opcode() const {
    const uint16_t opcode_mask = 0b0111100000000000;
    uint16_t opcode = (flags & opcode_mask) >> 11;
    OPCODE output = static_cast<OPCODE>(opcode);
    return output;
}

enum RCODE dns_header::get_header_rcode() const {
    const uint16_t rcode_mask = 0b0000000000001111;
    uint16_t rcode = (flags & rcode_mask);
    RCODE output = static_cast<RCODE>(rcode);
    return output;
}

bool dns_header::get_authoritative_answer() const {
    uint16_t aa = flags & AA;
    return aa != 0 ? true : false;
}

bool dns_header::get_truncation() const {
    uint16_t tc = flags & TC;
    return tc != 0 ? true : false;
}

bool dns_header::get_recursion_desired() const {
    uint16_t rd = flags & RD;
    return rd != 0 ? true : false;
}

bool dns_header::get_recursion_available() const {
    uint16_t ra = flags & RA;
    return ra != 0 ? true : false;
}

uint16_t dns_header::get_header_qdcount() const {
    return qdcount;
}

uint16_t dns_header::get_header_ancount() const {
    return ancount;
}

uint16_t dns_header::get_header_nscount() const {
    return nscount;
}

uint16_t dns_header::get_header_arcount() const {
    return arcount;
}

void dns_header::set_header_flags(QR qr, OPCODE opcode, bool aa, bool tc, bool rd, bool ra, RCODE rcode) {
    uint16_t output = 0;
    output = output | ((uint8_t)opcode << 11);
    if (qr == QR::RESPONSE) {
        output = output | (uint8_t)rcode;
    }
    if (qr == QR::RESPONSE) { output = output | 0x8000; }
    if (aa) { output = output | AA; }
    if (tc) { output = output | TC; }
    if (rd) { output = output | RD; }
    if (ra) { output = output | RA; }
    flags = output;
}

void dns_header::set_qdcount(uint16_t questions) {
    qdcount = questions;
}

void dns_header::set_ancount(uint16_t answers) {
    ancount = answers;
}

std::vector<uint8_t> dns_header::encode_dns_header() {
    std::vector<uint8_t> output;
    output.reserve(12);
    auto [high, low] = uint16_to_uint8(id);
    output.push_back(high);
    output.push_back(low);
    auto [fl1, fl2] = uint16_to_uint8(flags);
    output.push_back(fl1);
    output.push_back(fl2);
    auto [qd1, qd2] = uint16_to_uint8(qdcount);
    output.push_back(qd1);
    output.push_back(qd2);
    auto [an1, an2] = uint16_to_uint8(ancount);
    output.push_back(an1);
    output.push_back(an2);
    auto [ns1, ns2] = uint16_to_uint8(nscount);
    output.push_back(ns1);
    output.push_back(ns2);
    auto [ar1, ar2] = uint16_to_uint8(arcount);
    output.push_back(ar1);
    output.push_back(ar2);
    return output;
}

std::string dns_header::to_string() {
    std::stringstream os;
    os << "header\n------\n";
    std::string opcode =  opcode_to_string(get_header_opcode());
    std::string rcode = rcode_to_string(get_header_rcode());
    os << "opcode: " << opcode << ", status: " << rcode << ", id: " << id << "\n";
    os << "flags: ";
    if (get_recursion_desired()) {
        os << " rd;";
    }
    os << "QUERY: " << qdcount << ", ANSWER: " << ancount << ", AUTHORITY: " << nscount << ", ADDITIONAL: " << arcount << "\n";
    return os.str();
}

dns_question::dns_question(const std::vector<uint8_t> qname, enum QTYPE qtype, enum QCLASS qclass) {
    this->qname = qname;
    this->qtype = static_cast<uint16_t>(qtype);
    this->qclass = static_cast<uint16_t>(qclass);
}

dns_question::dns_question(const std::vector<uint8_t> qname, uint16_t qtype, uint16_t qclass) : qname(qname), qtype(qtype), qclass(qclass) {}

dns_question::dns_question() : qname(0), qtype(0), qclass(0) {}

int8_t dns_question::encode_qname(const std::string domain_name) {
    auto [status, output] = encode_domain(domain_name);
    if (status != 0) {
        return status;
    }
    qname = output;
    return 0;
}

std::vector<uint8_t> dns_question::encode_dns_question() {
    std::vector<uint8_t> output(qname.begin(), qname.end());
    auto [qt1, qt2] = uint16_to_uint8(qtype);
    output.push_back(qt1);
    output.push_back(qt2);
    auto [qc1, qc2] = uint16_to_uint8(qclass);
    output.push_back(qc1);
    output.push_back(qc2);
    return output;
}

std::vector<uint8_t> dns_question::get_qname() const {
    return qname;
}

std::string dns_question::to_string() {
    std::stringstream output;
    output << "question\n--------\n";
    for (const uint8_t chr : qname) {
        if (isprint(chr)) {
            output << chr;
        } else {
            output << '.';
        }
        output << "\t" << qtype_to_string((QTYPE)qtype) << "\t" << qclass_to_string((QCLASS)qclass) << "\n";
    }
    return output.str();

}

dns_answer::dns_answer(const std::vector<uint8_t> name, enum TYPE type, enum CLASS Class, uint32_t ttl, uint16_t rdlength, const std::vector<uint8_t> rdata) {
    this->name = name;
    this->type = static_cast<uint16_t>(type);
    this->Class = static_cast<uint16_t>(Class);
    this->ttl = ttl;
    this->rdlength = rdlength;
    this->rdata = rdata;
}

dns_answer::dns_answer(const std::vector<uint8_t> name, uint16_t type, uint16_t Class, uint32_t ttl, uint16_t rdlength, const std::vector<uint8_t> rdata) {
    this->name = name;
    this->type = type;
    this->Class = Class;
    this->ttl = ttl;
    this->rdlength = rdlength;
    this->rdata = rdata;
}


std::string dns_answer::to_string() {
    std::string output;
    output.append("answer\n------\nname: ");
    for (const uint8_t chr : name) {
        output.append(std::to_string(int(chr)));
        output.append(" ");
    }
    output.append("\ntype: ");
    output.append(/*type_to_string(static_cast<TYPE>(type))*/ std::to_string(type));
    output.append(", class: ");
    output.append(class_to_string(static_cast<CLASS>(Class)));
    output.append(", ttl: ");
    output.append(std::to_string(ttl));
    output.append(", rdlength: ");
    output.append(std::to_string(rdlength));
    output.append("\nrdata: ");
    for (const uint8_t chr : rdata) {
        output.append(std::to_string(int(chr)));
    }
    output.append("\n");
    return output;
}
std::vector<uint8_t> dns_answer::encode_dns_answer() {
    std::vector<uint8_t> output(name.begin(), name.end());
    auto [ty1, ty2] = uint16_to_uint8(type);
    output.push_back(ty1);
    output.push_back(ty2);
    auto [cl1, cl2] = uint16_to_uint8(Class);
    output.push_back(cl1);
    output.push_back(cl2);
    auto [ttl1, ttl2, ttl3, ttl4] = uint32_to_uint8(ttl);
    output.push_back(ttl1);
    output.push_back(ttl2);
    output.push_back(ttl3);
    output.push_back(ttl4);
    auto [rd1, rd2] = uint16_to_uint8(rdlength);
    output.push_back(rd1);
    output.push_back(rd2);
    output.insert(output.end(), rdata.begin(), rdata.end());
    return output;
}

int8_t dns_answer::encode_name(const std::string domain_name) {
    auto [status, vec] = encode_domain(domain_name);
    if (status != 0) {
        return status;
    }
    name = vec;
    return 0;
}

void dns_answer::add_rdata(const std::vector<uint8_t> data) {
    rdlength = data.size();
    rdata.insert(rdata.end(), data.begin(), data.end());
}


dns_header dns_message::get_header() {
    return header;
}
std::vector<dns_question> dns_message::get_questions() {
    return questions;
}

std::vector<dns_answer> dns_message::get_answers() {
    return answers;
}

void dns_message::set_header(dns_header head) {
    header = head;
}

void dns_message::add_question(dns_question question) {
    questions.push_back(question);
    header.set_qdcount(header.get_header_qdcount() + 1);
}
void dns_message::add_answer(dns_answer answer) {
    answers.push_back(answer);
    header.set_ancount(header.get_header_ancount() + 1);
}

void dns_message::set_answers(std::vector<dns_answer> new_answers) {
    answers = new_answers;
    header.set_ancount(answers.size());
}

void dns_message::decode_answers(const std::vector<uint8_t> &raw_bytes, size_t &index, uint16_t count) {
    for (uint16_t i = 0; i < count; i++) {
        auto [name, name_offset] = decode_domain(raw_bytes, index);
        index += name_offset;
        
        uint16_t type = ((uint16_t)raw_bytes.at(index) << 8) | raw_bytes.at(index + 1);
        index += 2;
        uint16_t qclass = ((uint16_t)raw_bytes.at(index) << 8) | raw_bytes.at(index + 1);
        index += 2;
        uint32_t ttl = ((uint32_t)raw_bytes.at(index) << 24) | 
                       ((uint32_t)raw_bytes.at(index + 1) << 16) |
                       ((uint32_t)raw_bytes.at(index + 2) << 8) |
                       ((uint32_t)raw_bytes.at(index + 3));
        index += 4;
        uint16_t rdlength = ((uint16_t)raw_bytes.at(index) << 8) | raw_bytes.at(index + 1);
        index += 2;
        
        std::vector<uint8_t> rdata(raw_bytes.begin() + index, raw_bytes.begin() + index + rdlength);
        index += rdlength;
        
        dns_answer answer(name, type, qclass, ttl, rdlength, rdata);
        answers.push_back(answer);
    }
    header.set_ancount(answers.size());
}

std::tuple<std::vector<uint8_t>, size_t> dns_message::decode_domain(const std::vector<uint8_t> &vec, size_t index) {
    size_t ptr = index;
    size_t out_offset = 0;
    bool offset_reached = false;
    uint16_t offset = 0;
    std::vector<uint8_t> output;
    uint8_t label_size = vec.at(ptr);
    while (label_size >= 0xC0) {
        offset_reached = true;
        out_offset += 2;
        uint16_t raw_pointer = ((uint16_t) label_size << 8) | vec.at(ptr + 1);
        offset = raw_pointer & 0x3FFF;
        ptr = offset;
        label_size = vec.at(offset);
    }
    while (label_size != 0) {
        output.insert(output.end(), vec.begin() + ptr, vec.begin() + ptr + label_size + 1);
        ptr += label_size + 1;
        if (offset_reached == false) {
            out_offset += label_size + 1;
        }
        label_size = vec.at(ptr);
        while (label_size >= 0xC0) {
            offset_reached = true;
            out_offset += 2;
            uint16_t raw_pointer = ((uint16_t) label_size << 8) | vec.at(ptr + 1);
            offset = raw_pointer & 0x3FFF;
            ptr = offset;
            label_size = vec.at(offset);
        }
    }
    output.push_back(0);
    if (!offset_reached) {
        out_offset += 1;  // Add 1 for the terminating 0
    }
    auto out = std::make_tuple(output, out_offset);
    return out;
}

std::vector<uint8_t> dns_message::generate_dns_vec() {
    std::vector<uint8_t> output;
    std::vector<uint8_t> header_vec = header.encode_dns_header();
    output.insert(output.end(), header_vec.begin(), header_vec.end());
    for (dns_question question : questions) {
        std::vector<uint8_t> question_vec = question.encode_dns_question();
        output.insert(output.end(), question_vec.begin(), question_vec.end());
    }
    for (dns_answer answer : answers) {
        std::vector<uint8_t> ans_vec = answer.encode_dns_answer();
        output.insert(output.end(), ans_vec.begin(), ans_vec.end());
    }
    return output;
}


void dns_message::decode_dns_message(char * ptr, size_t size) {
    std::vector<uint8_t> raw_bytes (ptr, ptr + size);
    uint16_t header_id = ((uint16_t)raw_bytes.at(0) << 8) | raw_bytes.at(1);
    uint16_t header_flags = ((uint16_t)raw_bytes.at(2) << 8) | raw_bytes.at(3);
    uint16_t header_qdcount = ((uint16_t)raw_bytes.at(4) << 8) | raw_bytes.at(5);
    uint16_t header_ancount = ((uint16_t)raw_bytes.at(6) << 8) | raw_bytes.at(7);
    uint16_t header_nscount = ((uint16_t)raw_bytes.at(8) << 8) | raw_bytes.at(9);
    uint16_t header_arcount = ((uint16_t)raw_bytes.at(10) << 8) | raw_bytes.at(11);
    header = dns_header(header_id, header_flags, header_qdcount, header_ancount, header_nscount, header_arcount);
    size_t index = 12;
    ///////////////////
    for (uint16_t i = header_qdcount; i != 0; i--) {
        auto [qname, offset] = decode_domain(raw_bytes, index);
        index += offset;
        uint16_t qtype = ((uint16_t)raw_bytes.at(index) << 8) | raw_bytes.at(index + 1);
        index += 2;
        uint16_t qclass = ((uint16_t)raw_bytes.at(index) << 8) | raw_bytes.at(index + 1);
        index += 2;
        dns_question question(qname, qtype, qclass);
        questions.push_back(question);
    }
    
    decode_answers(raw_bytes, index, header_ancount);
}
