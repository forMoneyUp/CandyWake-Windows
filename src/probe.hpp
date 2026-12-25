#pragma once
#include "core.hpp"
#include <optional>
namespace cw {
constexpr ULONGLONG probeIntervalMs=60000;
constexpr ULONGLONG probeStaleMs=120000;
constexpr size_t maxVisibleProbe=128;
enum class ProbeState { unknown, replied, noReply };
struct ProbeReport{
    uint32_t ip=0;
    ProbeState state=ProbeState::unknown;
    ULONGLONG at=0;
    SYSTEMTIME local{};
};
using EchoProbe=std::function<ProbeState(uint32_t)>;
std::optional<uint32_t> probe_target(const Device&);
bool probe_unicast(uint32_t);
ProbeState echo_ipv4(uint32_t);
ProbeState echo_ipv4_from(uint32_t ip,uint32_t source);
ProbeState current_probe_state(const ProbeReport*,uint32_t,ULONGLONG);
std::vector<ProbeReport> probe_addresses(const std::vector<uint32_t>&,std::atomic_bool&,EchoProbe echo={});
}
