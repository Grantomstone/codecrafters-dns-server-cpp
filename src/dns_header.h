#pragma once
#include <cstdint>

const uint16_t QR_QUERY = 0x8000;
const uint16_t QR_REPLY = 0x0;
const uint16_t AA = 0x0800;
const uint16_t TR = 0x0400;
const uint16_t RD = 0x0200;
const uint16_t RA = 0x0100;

struct dns_message {
    uint16_t id;                // transaction id
    uint16_t flags;
    uint16_t questions;         // question count
    uint16_t answers;           // answer count
    uint16_t authority_rr;      // authority resource records
    uint16_t additional_rr;     // additional resource records
};

