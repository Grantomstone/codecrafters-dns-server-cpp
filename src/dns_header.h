#pragma once
#include <cstdint>

const uint16_t QR_QUERY = 0x8000;   // query
const uint16_t QR_REPLY = 0x0;      // reply
const uint16_t AA = 0x0800;         // authoritative answer
const uint16_t TR = 0x0400;         // truncated
const uint16_t RD = 0x0200;         // recursion desired
const uint16_t RA = 0x0100;         // recursion available

struct dns_header {
    uint16_t id;                // transaction id
    uint16_t flags;
    uint16_t questions;         // question count
    uint16_t answers;           // answer count
    uint16_t authority_rr;      // authority resource records
    uint16_t additional_rr;     // additional resource records
};

