#include "dns_processor.hpp"

#include <arpa/inet.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <syslog.h>

namespace {

constexpr uint16_t DNS_TYPE_A     = 1;
constexpr uint16_t DNS_TYPE_AAAA  = 28;
constexpr uint16_t DNS_TYPE_SVCB  = 64;
constexpr uint16_t DNS_TYPE_HTTPS = 65;

constexpr uint16_t DNS_FLAG_QR    = 0x8000;
constexpr uint16_t DNS_RCODE_MASK = 0x000F;

uint16_t read_u16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                  static_cast<uint16_t>(p[1]));
}

uint32_t read_u32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
}

void write_u16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

void write_u32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

// Пропускает доменное имя в wire-формате (с поддержкой указателей сжатия RFC 1035).
// Возвращает смещение сразу после имени или 0 при ошибке.
size_t skip_dns_name(const uint8_t* buf, size_t len, size_t offset) {
    size_t pos = offset;
    size_t jumps = 0;

    while (pos < len) {
        uint8_t c = buf[pos];
        if (c == 0) {
            return pos + 1;
        }
        if ((c & 0xC0) == 0xC0) {
            if (pos + 1 >= len) return 0;
            return pos + 2;
        }
        if ((c & 0xC0) != 0) {
            return 0;
        }
        pos += static_cast<size_t>(c) + 1;
        if (++jumps > 255) return 0;
    }
    return 0;
}

// Читает доменное имя в читаемую строку (для debug-логов).
std::string decode_dns_name(const uint8_t* buf, size_t len, size_t offset) {
    std::string out;
    size_t pos = offset;
    size_t jumps = 0;
    bool jumped = false;
    size_t end_after_first = 0;

    while (pos < len) {
        uint8_t c = buf[pos];
        if (c == 0) {
            if (!jumped) end_after_first = pos + 1;
            break;
        }
        if ((c & 0xC0) == 0xC0) {
            if (pos + 1 >= len) return out;
            size_t ptr = ((static_cast<size_t>(c & 0x3F)) << 8) | static_cast<size_t>(buf[pos + 1]);
            if (ptr >= len) return out;
            if (!jumped) {
                end_after_first = pos + 2;
                jumped = true;
            }
            pos = ptr;
            if (++jumps > 64) return out;
            continue;
        }
        if ((c & 0xC0) != 0) {
            return out;
        }
        ++pos;
        if (pos + c > len) return out;
        if (!out.empty()) out.push_back('.');
        out.append(reinterpret_cast<const char*>(buf + pos), c);
        pos += c;
        if (++jumps > 255) return out;
    }

    (void)end_after_first;
    return out;
}

uint8_t* dup_wire(const uint8_t* src, size_t len, size_t& out_len) {
    auto* dst = static_cast<uint8_t*>(std::malloc(len));
    if (!dst) {
        out_len = 0;
        return nullptr;
    }
    std::memcpy(dst, src, len);
    out_len = len;
    return dst;
}

} // namespace

void process_packet(uint8_t*& out_buf, size_t& out_len, uint8_t* in_buf, size_t in_len,
                    IPManager& manager, bool debug) {
    out_buf = nullptr;
    out_len = 0;

    if (!in_buf || in_len < 12) return;

    uint16_t flags   = read_u16(in_buf + 2);
    uint16_t qdcount = read_u16(in_buf + 4);
    uint16_t ancount = read_u16(in_buf + 6);

    size_t pos = 12;
    uint16_t qtype = 0;
    size_t qname_offset = 12;

    if (qdcount > 0) {
        qname_offset = pos;
        size_t after_qname = skip_dns_name(in_buf, in_len, pos);
        if (after_qname == 0 || after_qname + 4 > in_len) {
            out_buf = dup_wire(in_buf, in_len, out_len);
            return;
        }
        qtype = read_u16(in_buf + after_qname);
        pos = after_qname + 4; // пропускаем QTYPE (2) + QCLASS (2)

        // Пропускаем остальные вопросы, если QDCOUNT > 1
        for (uint16_t q = 1; q < qdcount; ++q) {
            size_t next_q = skip_dns_name(in_buf, in_len, pos);
            if (next_q == 0 || next_q + 4 > in_len) {
                out_buf = dup_wire(in_buf, in_len, out_len);
                return;
            }
            pos = next_q + 4;
        }
    }

    // Блокируем AAAA / SVCB / HTTPS пустым ответом NOERROR
    if (qtype == DNS_TYPE_AAAA || qtype == DNS_TYPE_SVCB || qtype == DNS_TYPE_HTTPS) {
        if (debug) {
            syslog(LOG_DEBUG, "[ DEBUG ]: Blocking query type: %u", static_cast<unsigned>(qtype));
        }

        // Оставляем заголовок (12 байт) + первую секцию вопроса (если была), обрезая ответы/доп. записи
        size_t resp_len = (qdcount > 0) ? pos : 12;
        if (resp_len > in_len) resp_len = in_len;

        auto* resp = static_cast<uint8_t*>(std::malloc(resp_len));
        if (!resp) return;

        std::memcpy(resp, in_buf, resp_len);
        uint16_t new_flags = static_cast<uint16_t>((flags | DNS_FLAG_QR) & ~DNS_RCODE_MASK);
        write_u16(resp + 2, new_flags);
        write_u16(resp + 4, qdcount > 0 ? 1 : 0);
        write_u16(resp + 6, 0);  // ANCOUNT = 0
        write_u16(resp + 8, 0);  // NSCOUNT = 0
        write_u16(resp + 10, 0); // ARCOUNT = 0

        out_buf = resp;
        out_len = resp_len;
        return;
    }

    out_buf = dup_wire(in_buf, in_len, out_len);
    if (!out_buf) return;

    if (qtype == DNS_TYPE_A && ancount > 0) {
        std::string qname = debug ? decode_dns_name(out_buf, out_len, qname_offset) : std::string();

        for (uint16_t i = 0; i < ancount; ++i) {
            size_t after_name = skip_dns_name(out_buf, out_len, pos);
            if (after_name == 0 || after_name + 10 > out_len) break;

            uint16_t rr_type  = read_u16(out_buf + after_name);
            uint16_t rdlength = read_u16(out_buf + after_name + 8);
            size_t rdata_pos  = after_name + 10;

            if (rdata_pos + rdlength > out_len) break;

            if (rr_type == DNS_TYPE_A && rdlength == 4) {
                uint32_t real_ip = read_u32(out_buf + rdata_pos);
                uint32_t fake_ip = manager.get_or_create(real_ip);

                if (fake_ip != 0) {
                    if (debug) {
                        struct in_addr f_addr {};
                        f_addr.s_addr = htonl(fake_ip);
                        char ip_buf[INET_ADDRSTRLEN] = {0};
                        inet_ntop(AF_INET, &f_addr, ip_buf, sizeof(ip_buf));
                        syslog(LOG_DEBUG, "[  MAP  ]: %s -> %s (API)",
                               qname.empty() ? "<unknown>" : qname.c_str(), ip_buf);
                    }

                    write_u32(out_buf + rdata_pos, fake_ip);
                    write_u32(out_buf + after_name + 4, 60); // TTL = 60
                }
            }

            pos = rdata_pos + rdlength;
        }
    }
}
