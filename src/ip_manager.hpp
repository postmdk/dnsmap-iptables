#ifndef IP_MANAGER_HPP
#define IP_MANAGER_HPP

#include <string>
#include <deque>
#include <map>
#include <vector>
#include <cstdint>
#include <mutex>

class IPManager {
public:
    IPManager(const std::string& cidr, bool debug_mode = false);
    ~IPManager() = default;

    uint32_t get_or_create(uint32_t real_ip);

private:
    bool debug;
    std::mutex mtx;
    std::string cidr_str;
    std::string base_ip_str;
    int prefix_len = 0;

    std::deque<uint32_t> free_ips;
    std::map<uint32_t, uint32_t> real_to_fake;

    static constexpr const char* CHAIN_NAME = "DNSMAP";

    void parse_cidr(const std::string& cidr);
    void sync_with_kernel();
    void setup_base_structure();

    bool run_iptables(const std::vector<std::string>& args);
    std::string exec_iptables_capture(const std::vector<std::string>& args);
};

#endif
