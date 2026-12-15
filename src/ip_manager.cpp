#include "ip_manager.hpp"
#include <fcntl.h>
#include <algorithm>
#include <arpa/inet.h>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

using namespace std;

IPManager::IPManager(const string& cidr, bool debug_mode)
    : debug(debug_mode), cidr_str(cidr) {
    parse_cidr(cidr);
    setup_base_structure();
}

void IPManager::parse_cidr(const string& cidr) {
    size_t slash = cidr.find('/');
    if (slash == string::npos) {
        syslog(LOG_ERR, "[ ERR ]: Invalid CIDR format: %s", cidr.c_str());
        return;
    }

    base_ip_str = cidr.substr(0, slash);
    prefix_len = stoi(cidr.substr(slash + 1));

    struct in_addr addr {};
    if (inet_pton(AF_INET, base_ip_str.c_str(), &addr) <= 0) {
        syslog(LOG_ERR, "[ ERR ]: Invalid IP in CIDR: %s", base_ip_str.c_str());
        return;
    }

    if (prefix_len < 0 || prefix_len > 32) {
        syslog(LOG_ERR, "[ ERR ]: Invalid prefix length: %d", prefix_len);
        return;
    }

    uint32_t start_ip = ntohl(addr.s_addr);
    uint32_t host_bits = 32 - prefix_len;
    uint32_t num_hosts = (host_bits == 32) ? 0xFFFFFFFFu : (1u << host_bits);

    free_ips.clear();
    if (prefix_len == 32) {
        free_ips.push_back(start_ip);
    } else if (prefix_len == 31) {
        free_ips.push_back(start_ip);
        free_ips.push_back(start_ip + 1);
    } else if (num_hosts > 2) {
        for (uint32_t i = 1; i < num_hosts - 1; ++i) {
            free_ips.push_back(start_ip + i);
        }
    }

    if (debug) {
        syslog(LOG_INFO, "[ INIT ]: Pool initialized for %s. Total available: %zu",
               cidr.c_str(), free_ips.size());
    }
}

bool IPManager::run_iptables(const vector<string>& args) {
    vector<string> full_args = {"iptables-legacy", "-w", "-t", "nat"};
    full_args.insert(full_args.end(), args.begin(), args.end());

    vector<char*> argv;
    argv.reserve(full_args.size() + 1);
    for (auto& s : full_args) {
        argv.push_back(const_cast<char*>(s.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = fork();
    if (pid < 0) {
        syslog(LOG_ERR, "[ ERR ]: fork() failed for iptables: %m");
        return false;
    }

    if (pid == 0) {
        execvp("iptables-legacy", argv.data());
        _exit(127);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return false;
        }
    }

    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

string IPManager::exec_iptables_capture(const vector<string>& args) {
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return {};
    }

    vector<string> full_args = {"iptables-legacy", "-w", "-t", "nat"};
    full_args.insert(full_args.end(), args.begin(), args.end());

    vector<char*> argv;
    argv.reserve(full_args.size() + 1);
    for (auto& s : full_args) {
        argv.push_back(const_cast<char*>(s.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return {};
    }

    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        execvp("iptables-legacy", argv.data());
        _exit(127);
    }

    close(pipefd[1]);
    string output;
    char buf[4096];
    ssize_t n;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
        output.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return {};
    }
    return output;
}

void IPManager::setup_base_structure() {
    // 1. Создать цепочку DNSMAP в таблице nat, если её ещё нет
    if (!run_iptables({"-N", CHAIN_NAME})) {
        // Если уже существует — это нормально, проверим ниже
    }

    // 2. Восстановить существующие маппинги из цепочки DNSMAP
    sync_with_kernel();

    // 3. Убедиться, что в PREROUTING есть прыжок в DNSMAP для нашего CIDR
    if (!cidr_str.empty()) {
        if (!run_iptables({"-C", "PREROUTING", "-d", cidr_str, "-j", CHAIN_NAME})) {
            if (!run_iptables({"-I", "PREROUTING", "1", "-d", cidr_str, "-j", CHAIN_NAME})) {
                syslog(LOG_ERR, "[ ERR ]: Failed to add PREROUTING jump rule for %s", cidr_str.c_str());
            }
        }
    }
}

uint32_t IPManager::get_or_create(uint32_t real_ip) {
    lock_guard<mutex> lock(mtx);

    auto it = real_to_fake.find(real_ip);
    if (it != real_to_fake.end()) {
        return it->second;
    }

    if (free_ips.empty()) {
        syslog(LOG_ERR, "[ ALERT ]: IP Pool is exhausted!");
        return 0;
    }

    uint32_t fake_ip = free_ips.front();

    char f_s[INET_ADDRSTRLEN], r_s[INET_ADDRSTRLEN];
    struct in_addr f_addr { .s_addr = htonl(fake_ip) };
    struct in_addr r_addr { .s_addr = htonl(real_ip) };
    inet_ntop(AF_INET, &f_addr, f_s, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &r_addr, r_s, INET_ADDRSTRLEN);

    string dst_cidr = string(f_s) + "/32";
    if (!run_iptables({"-A", CHAIN_NAME, "-d", dst_cidr, "-j", "DNAT", "--to-destination", r_s})) {
        syslog(LOG_ERR, "[ ERR ]: Failed to add DNAT rule %s -> %s", f_s, r_s);
        return 0;
    }

    free_ips.pop_front();
    real_to_fake[real_ip] = fake_ip;

    if (debug) {
        syslog(LOG_INFO, "[  NEW  ]: Mapping created: %s -> %s", f_s, r_s);
    }

    return fake_ip;
}

void IPManager::sync_with_kernel() {
    string dump = exec_iptables_capture({"-S", CHAIN_NAME});
    if (dump.empty()) {
        return;
    }

    istringstream iss(dump);
    string line;
    size_t recovered = 0;

    while (getline(iss, line)) {
        // Ожидаемый формат: -A DNSMAP -d 10.64.0.1/32 -j DNAT --to-destination 1.2.3.4
        istringstream ls(line);
        string tok, fake_arg, real_ip_str;
        while (ls >> tok) {
            if (tok == "-d" && (ls >> fake_arg)) {
                auto slash = fake_arg.find('/');
                if (slash != string::npos) {
                    fake_arg = fake_arg.substr(0, slash);
                }
            } else if (tok == "--to-destination" && (ls >> real_ip_str)) {
                auto dash = real_ip_str.find('-');
                if (dash != string::npos) {
                    real_ip_str = real_ip_str.substr(0, dash);
                }
            }
        }

        if (fake_arg.empty() || real_ip_str.empty()) {
            continue;
        }

        struct in_addr f_addr {}, r_addr {};
        if (inet_pton(AF_INET, fake_arg.c_str(), &f_addr) <= 0 ||
            inet_pton(AF_INET, real_ip_str.c_str(), &r_addr) <= 0) {
            continue;
        }

        uint32_t f_ip = ntohl(f_addr.s_addr);
        uint32_t r_ip = ntohl(r_addr.s_addr);

        real_to_fake[r_ip] = f_ip;
        free_ips.erase(
            remove(free_ips.begin(), free_ips.end(), f_ip),
            free_ips.end()
        );
        ++recovered;
    }

    if (recovered > 0) {
        syslog(LOG_INFO, "[ SYNC ]: Recovered %zu mappings from iptables", recovered);
    }
}
