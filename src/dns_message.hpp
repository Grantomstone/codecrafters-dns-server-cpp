#pragma once
#include <cstdint>

struct dns_flags {
    unsigned int qr : 1;        // query (0) or reply (1)
    unsigned int opcode : 4;    // DNS operation
    unsigned int aa : 1;        // authoritative answer
    unsigned int tr : 1;        // truncation done
    unsigned int rd : 1;        // recursion desired
    unsigned int ra : 1;        // recursion available
    unsigned int z : 3;         // zero
    unsigned int rcode : 4;     // resposnse code
};

struct dns_message {
    uint16_t id;                // transaction id
    //dns_flags flags;            // flags
    uint16_t flags;
    uint16_t questions;         // question count
    uint16_t answers;           // answer count
    uint16_t authority_rr;      // authority resource records
    uint16_t additional_rr;     // additional resource records
};

