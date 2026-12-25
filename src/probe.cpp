#include "probe.hpp"
#include <iphlpapi.h>
#include <icmpapi.h>
#include <algorithm>
#include <exception>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>
namespace cw {
namespace {
bool no_reply(DWORD status){
    return status==IP_REQ_TIMED_OUT||status==ERROR_TIMEOUT||status==IP_DEST_NET_UNREACHABLE||
      status==IP_DEST_HOST_UNREACHABLE||status==IP_DEST_PROT_UNREACHABLE||status==IP_DEST_PORT_UNREACHABLE;
}
struct IcmpHandle{
    HANDLE h=IcmpCreateFile();
    ~IcmpHandle(){if(h!=INVALID_HANDLE_VALUE)IcmpCloseHandle(h);}
};
uint32_t mask(unsigned prefix){return prefix==0?0:0xffffffffu<<(32-prefix);}
}
bool probe_unicast(uint32_t ip){return ip!=0&&(ip>>24)<224;}
std::optional<uint32_t> probe_target(const Device& d){
    // SSH retains dormant UDP fields; no independent endpoint address has been configured for that mode.
    uint32_t ip=0,broadcast=0;
    if(d.mode!=1||!parse_ipv4(d.deviceIp?*d.deviceIp:d.unicast,ip)||!probe_unicast(ip))return {};
    if(parse_ipv4(d.broadcast,broadcast)&&broadcast==ip)return {};
    return ip;
}
ProbeState echo_ipv4(uint32_t ip){return echo_ipv4_from(ip,0);}
ProbeState echo_ipv4_from(uint32_t ip,uint32_t source){
    if(!probe_unicast(ip))return ProbeState::unknown;
    IcmpHandle handle;if(handle.h==INVALID_HANDLE_VALUE)return ProbeState::unknown;
    const char payload[]="CandyWake";
    alignas(ICMP_ECHO_REPLY) unsigned char buffer[sizeof(ICMP_ECHO_REPLY)+sizeof(payload)+16]{};
    const auto size=static_cast<WORD>(sizeof(payload)-1);
    DWORD n=source?IcmpSendEcho2Ex(handle.h,nullptr,nullptr,nullptr,htonl(source),htonl(ip),const_cast<char*>(payload),size,nullptr,buffer,static_cast<DWORD>(sizeof buffer),600):IcmpSendEcho(handle.h,htonl(ip),const_cast<char*>(payload),size,nullptr,buffer,static_cast<DWORD>(sizeof buffer),600);
    if(!n)return no_reply(GetLastError())?ProbeState::noReply:ProbeState::unknown;
    auto* reply=reinterpret_cast<ICMP_ECHO_REPLY*>(buffer);
    return reply->Status==IP_SUCCESS&&reply->Address==htonl(ip)?ProbeState::replied:ProbeState::noReply;
}
ProbeState current_probe_state(const ProbeReport* report,uint32_t ip,ULONGLONG now){
    if(!report||report->ip!=ip||now<report->at||now-report->at>=probeStaleMs)return ProbeState::unknown;
    return report->state;
}
std::vector<ProbeReport> probe_addresses(const std::vector<uint32_t>& addresses,std::atomic_bool& stop,EchoProbe echo){
    if(stop.load())return {};
    if(addresses.size()>maxVisibleProbe)throw std::runtime_error("探测范围超限");
    std::set<uint32_t> built;std::vector<uint32_t> targets;
    std::set<uint32_t> blocked;
    if(!echo){
        // Do not send ICMP to the actual local IPv4 network/broadcast addresses, even if misconfigured as unicast.
        for(auto& a:adapters()){const auto network=a.ip&mask(a.prefix);blocked.insert(network);blocked.insert(network|~mask(a.prefix));}
        echo=echo_ipv4;
    }
    for(auto ip:addresses)if(probe_unicast(ip)&&!blocked.count(ip)&&built.insert(ip).second)targets.push_back(ip);
    std::vector<ProbeReport> reports(targets.size());std::atomic_size_t next{0};std::vector<std::thread> workers;
    std::mutex mutex;std::exception_ptr failure;
    auto run=[&]{try{
        while(!stop.load()){
            size_t i=next.fetch_add(1);if(i>=targets.size()||stop.load())return;
            ProbeReport report;report.ip=targets[i];report.state=echo(targets[i]);report.at=GetTickCount64();GetLocalTime(&report.local);reports[i]=report;
        }
    }catch(...){stop=true;std::lock_guard<std::mutex> lock(mutex);if(!failure)failure=std::current_exception();}};
    try{for(size_t i=0;i<std::min(size_t{4},targets.size());++i)workers.emplace_back(run);}
    catch(...){stop=true;for(auto& t:workers)t.join();throw;}
    for(auto& t:workers)t.join();if(failure)std::rethrow_exception(failure);
    reports.erase(std::remove_if(reports.begin(),reports.end(),[](const ProbeReport& r){return r.ip==0;}),reports.end());return reports;
}
}
