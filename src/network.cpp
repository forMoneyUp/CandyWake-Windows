#include "core.hpp"
#include "probe.hpp"
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <limits>
#include <exception>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>

namespace cw {
namespace {
uint32_t mask(unsigned prefix){return prefix==0?0:0xffffffffu<<(32-prefix);}
struct Socket { SOCKET s=INVALID_SOCKET;~Socket(){if(s!=INVALID_SOCKET)closesocket(s);} };
bool valid_mac(const Mac& m){return (m[0]&1)==0&&std::any_of(m.begin(),m.end(),[](uint8_t b){return b!=0;});}

}
std::vector<Adapter> adapters(){
    ULONG size=15000;std::vector<uint8_t> buf;ULONG ret;
    for(int attempt=0;attempt<3;++attempt){
        buf.resize(size);ret=GetAdaptersAddresses(AF_INET,GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST|GAA_FLAG_SKIP_DNS_SERVER,nullptr,reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()),&size);
        if(ret!=ERROR_BUFFER_OVERFLOW)break;
    }
    if(ret==ERROR_NO_DATA)return {};
    if(ret!=NO_ERROR)throw std::runtime_error("Cannot enumerate IPv4 interfaces");
    std::vector<Adapter> result;
    for(auto* a=reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());a;a=a->Next){
        if(a->OperStatus!=IfOperStatusUp||a->IfType==IF_TYPE_SOFTWARE_LOOPBACK)continue;
        for(auto* u=a->FirstUnicastAddress;u;u=u->Next){
            if(!u->Address.lpSockaddr||u->Address.lpSockaddr->sa_family!=AF_INET||u->OnLinkPrefixLength>30||u->OnLinkPrefixLength<1)continue;
            auto ip=ntohl(reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr)->sin_addr.s_addr);
            if(!ip||(ip>>24)==127||(ip>>24)>=224)continue;
            result.push_back({a->FriendlyName?a->FriendlyName:L"IPv4",ip,u->OnLinkPrefixLength,a->IfIndex,a->AdapterName?a->AdapterName:""});
        }
    }
    return result;
}
ScanRange scan_range(const Adapter& a,const std::string& cidr){
    auto slash=cidr.find('/');if(slash==std::string::npos||a.prefix<1||a.prefix>30)throw std::runtime_error("Use an IPv4 CIDR (e.g. 192.168.1.0/24)");
    uint32_t ip;if(!parse_ipv4(cidr.substr(0,slash),ip))throw std::runtime_error("Invalid scan IPv4 address");
    const auto p=cidr.substr(slash+1);
    if(p.empty()||p.size()>2||!std::all_of(p.begin(),p.end(),[](char c){return c>='0'&&c<='9';}))throw std::runtime_error("Invalid prefix");
    unsigned prefix=static_cast<unsigned>(std::stoi(p));
    if(prefix<20||prefix>30||prefix<a.prefix)throw std::runtime_error("Scan /20 to /30 only, within the selected local subnet");
    uint32_t network=ip&mask(prefix),end=network|~mask(prefix),local=a.ip&mask(a.prefix),broadcast=local|~mask(a.prefix);
    if(network<local||end>broadcast)throw std::runtime_error("Scan range outside selected interface");
    return {std::max(network,local+1),std::min(end,broadcast-1),broadcast};
}
std::optional<ArpCache> arp_cache_snapshot(const Adapter& adapter,ScanRange range){
    if(!adapter.index)return std::nullopt;
    struct Table{MIB_IPNET_TABLE2* p=nullptr;~Table(){if(p)FreeMibTable(p);}} table;
    auto error=GetIpNetTable2(AF_INET,&table.p);
    if(error==ERROR_NOT_FOUND)return ArpCache{};
    if(error!=NO_ERROR||!table.p)return std::nullopt;
    ArpCache cached;
    for(ULONG i=0;i<table.p->NumEntries;++i){
        const auto& row=table.p->Table[i];
        if(row.InterfaceIndex!=adapter.index||row.Address.si_family!=AF_INET||row.PhysicalAddressLength!=6||row.State==NlnsIncomplete)continue;
        const auto ip=ntohl(row.Address.Ipv4.sin_addr.s_addr);
        if(ip==adapter.ip||ip<range.first||ip>range.last)continue;
        Mac mac{};std::copy_n(row.PhysicalAddress,mac.size(),mac.begin());
        if(valid_mac(mac))cached.emplace(ip,mac);
    }
    return cached;
}
Ipv6Neighbors ipv6_neighbor_snapshot(const Adapter& adapter){
    Ipv6Neighbors result;
    NET_LUID luid{};
    if(!adapter.index||ConvertInterfaceIndexToLuid(adapter.index,&luid)!=NO_ERROR)return result;
    struct Table{MIB_IPNET_TABLE2* p=nullptr;~Table(){if(p)FreeMibTable(p);}} table;
    if(GetIpNetTable2(AF_INET6,&table.p)!=NO_ERROR||!table.p)return result;
    for(ULONG i=0;i<table.p->NumEntries;++i){
        const auto& row=table.p->Table[i];
        if(row.InterfaceLuid.Value!=luid.Value||row.Address.si_family!=AF_INET6||row.PhysicalAddressLength!=6||row.State==NlnsIncomplete)continue;
        const auto& address=row.Address.Ipv6.sin6_addr;
        if(IN6_IS_ADDR_UNSPECIFIED(&address)||IN6_IS_ADDR_LOOPBACK(&address)||IN6_IS_ADDR_MULTICAST(&address))continue;
        Mac mac{};std::copy_n(row.PhysicalAddress,mac.size(),mac.begin());
        if(!valid_mac(mac))continue;
        char buf[INET6_ADDRSTRLEN]{};
        if(!InetNtopA(AF_INET6,&address,buf,sizeof buf))continue;
        std::string value=buf;
        if(IN6_IS_ADDR_LINKLOCAL(&address))value+="%"+std::to_string(row.InterfaceIndex);
        // One representative address for display, prefer link-local; no persistent IPv6 identity.
        auto it=result.find(mac);
        if(it==result.end()){if(result.size()<maxScan)result.emplace(mac,std::move(value));}
        else if(value.compare(0,4,"fe80")==0&&it->second.compare(0,4,"fe80")!=0)it->second=std::move(value);
    }
    return result;
}
bool arp_probe(uint32_t ip,uint32_t source,Mac& output){
    ULONG buffer[2]={},length=6;
    if(SendARP(htonl(ip),htonl(source),buffer,&length)!=NO_ERROR||length!=6)return false;
    const auto* b=reinterpret_cast<const uint8_t*>(buffer);
    std::copy_n(b,6,output.begin());
    return valid_mac(output);
}
int cpu_percent(CpuTimes before,CpuTimes after){
    if(after.idle<before.idle||after.kernel<before.kernel||after.user<before.user)return -1;
    auto idle=after.idle-before.idle,kernel=after.kernel-before.kernel,user=after.user-before.user;
    if(idle>kernel||kernel>(std::numeric_limits<uint64_t>::max)()-user||kernel+user==0)return -1;
    const auto total=kernel+user;return static_cast<int>(100.0*static_cast<double>(total-idle)/static_cast<double>(total)+0.5);
}
int CpuFeedback::observe(int percent){
    if(percent<0||percent>100){lowCount=highCount=0;return 0;}
    if(percent>=90){lowCount=highCount=0;return -2;}
    const int threshold=speed==Speed::low?50:speed==Speed::normal?70:85;
    if(percent<=35){highCount=0;if(++lowCount>=2){lowCount=0;return 1;}}
    else if(percent>=threshold){lowCount=0;if(++highCount>=2){highCount=0;return -1;}}
    else lowCount=highCount=0;
    return 0;
}
ScanControl::ScanControl(Speed speed,unsigned cores):feedback{speed}{
    unsigned hardwareCap=std::max(4u,std::min(cores,6u)*8u);
    ceiling=std::min(hardwareCap,speed==Speed::low?8u:speed==Speed::normal?32u:48u);
    floor=std::min(ceiling,speed==Speed::low?2u:4u);limit=std::min(ceiling,speed==Speed::low?4u:speed==Speed::normal?16u:24u);
    initial=limit;gapMs=speed==Speed::low?20u:speed==Speed::normal?7u:4u;
}
void ScanControl::observe(int percent){
    int action=feedback.observe(percent);
    if(action>0)limit=std::min(ceiling,limit+(ceiling<=8?2u:4u));
    else if(action<0)limit=std::max(floor,limit-std::max(1u,limit/(action==-2?2u:4u)));
}
unsigned wake_gap(Speed speed){return speed==Speed::low?50u:speed==Speed::normal?25u:15u;}
uint64_t estimated_wake_ms(size_t count,Speed speed,const WakePreferences& p){
    if(!p.valid())throw std::runtime_error("Invalid wake preferences");
    if(count<2)return 0;
    const uint64_t intervals=count-1,batches=p.split?intervals/p.batchSize:0;
    return (intervals-batches)*wake_gap(speed)+batches*uint64_t(p.pauseSeconds)*1000;
}
void WakeControl::observe(int percent){
    int action=feedback.observe(percent);
    if(action>0)multiplier=std::max(1u,multiplier-1);
    else if(action<0)multiplier=std::min(8u,action==-2?multiplier*2:multiplier+1);
}
namespace {
struct SystemCpu {
    CpuTimes previous{};bool ready=false;
    static uint64_t ticks(FILETIME f){return (uint64_t(f.dwHighDateTime)<<32)|f.dwLowDateTime;}
    int sample(){FILETIME idle{},kernel{},user{};if(!GetSystemTimes(&idle,&kernel,&user)){ready=false;return -1;}
        CpuTimes now{ticks(idle),ticks(kernel),ticks(user)};int value=ready?cpu_percent(previous,now):-1;previous=now;ready=true;return value;}
};
}
std::vector<ScanHit> scan(const Adapter& a,ScanRange r,std::atomic_bool& stop,const Progress& progress,ArpProbe probe,const ScanObserver& found,const ScanOptions& options){
    if(a.prefix<1||a.prefix>30||r.first>r.last||static_cast<uint64_t>(r.last)-r.first+1>maxScan||r.first<=(a.ip&mask(a.prefix))||r.last>=((a.ip&mask(a.prefix))|~mask(a.prefix)))throw std::runtime_error("Invalid scan range");
    size_t count=static_cast<size_t>(r.last-r.first)+1;std::vector<ScanHit> hits(count);std::atomic_size_t done{0};
    if(stop.load())return {};
    // A single read-only snapshot taken before any probe can invalidate a neighbor entry.
    const auto cached=options.verifyOnline?(options.cacheSnapshot?options.cacheSnapshot(a,r):arp_cache_snapshot(a,r)):std::nullopt;
    if(stop.load())return {};
    const auto ipv6=options.includeIpv6?(options.ipv6Snapshot?options.ipv6Snapshot(a):ipv6_neighbor_snapshot(a)):Ipv6Neighbors{};
    if(stop.load())return {};
    SYSTEM_INFO system{};GetSystemInfo(&system);ScanControl control(options.speed,options.processors?options.processors:system.dwNumberOfProcessors);
    SystemCpu cpu;if(!options.cpu)cpu.sample();auto lastSample=std::chrono::steady_clock::now(),nextStart=lastSample;
    int load=-1;std::mutex mutex;std::condition_variable changed;size_t next=0,active=0;std::exception_ptr failure;
    if(options.telemetry)options.telemetry(control.limit,control.ceiling,load);
    // Workers exist only during this explicit scan. Idle workers sleep on the condition variable.
    auto run=[&]{
        try{while(true){
            size_t i=0;std::chrono::steady_clock::time_point when;
            {std::unique_lock<std::mutex> lock(mutex);changed.wait(lock,[&]{return stop.load()||next>=count||active<control.limit;});
                if(stop.load()||next>=count)return;
                i=next++;++active;when=std::max(nextStart,std::chrono::steady_clock::now());nextStart=when+std::chrono::milliseconds(control.launch_gap());}
            if(options.cancelEvent){
                auto remaining=std::chrono::ceil<std::chrono::milliseconds>(when-std::chrono::steady_clock::now()).count();
                if(remaining>0)WaitForSingleObject(options.cancelEvent,static_cast<DWORD>(remaining));
            }else std::this_thread::sleep_until(when);
            if(!stop.load()){
                const uint32_t ip=r.first+static_cast<uint32_t>(i);Mac m{};
                if(ip!=a.ip){
                    const Mac* old=nullptr;
                    if(cached){auto it=cached->find(ip);if(it!=cached->end()&&valid_mac(it->second))old=&it->second;}
                    if(probe(ip,a.ip,m)&&valid_mac(m)){
                        auto cache=old?(*old==m?CacheEvidence::present:CacheEvidence::changed):cached?CacheEvidence::absent:CacheEvidence::unknown;
                        bool replied=options.verifyOnline&&!stop.load()&&(options.online?options.online(ip):echo_ipv4_from(ip,a.ip)==ProbeState::replied);
                        hits[i]={ip,m,cache,replied};
                    }else if(old&&!stop.load()){
                        // A cached MAC remains useful for WOL but is not a confirmed online identity.
                        hits[i]={ip,*old,CacheEvidence::cachedOnly,false};
                    }
                    if(hits[i].ip){auto v=ipv6.find(hits[i].mac);if(v!=ipv6.end())hits[i].ipv6=v->second;if(found)found(hits[i]);}
                }
                const auto scanned=done.fetch_add(1)+1;if(progress)progress(scanned,count);
            }
            bool wakeAll=false;
            {std::lock_guard<std::mutex> lock(mutex);--active;auto now=std::chrono::steady_clock::now();
                if(!stop.load()&&now-lastSample>=std::chrono::milliseconds(options.sampleMillis)){
                    lastSample=now;load=options.cpu?options.cpu():cpu.sample();auto old=control.limit;control.observe(load);wakeAll=control.limit!=old;
                    if(options.telemetry)options.telemetry(control.limit,control.ceiling,load);
                }
                wakeAll=wakeAll||stop.load()||next>=count;
            }
            if(wakeAll)changed.notify_all();else changed.notify_one();
        }}catch(...){stop=true;{std::lock_guard<std::mutex> lock(mutex);if(!failure)failure=std::current_exception();}changed.notify_all();}
    };
    std::vector<std::thread> pool;pool.reserve(std::min<size_t>(control.ceiling,count));
    try{for(size_t i=0;i<std::min<size_t>(control.ceiling,count);++i)pool.emplace_back(run);}
    catch(...){stop=true;changed.notify_all();for(auto& t:pool)t.join();throw;}
    for(auto& t:pool)t.join();if(failure)std::rethrow_exception(failure);
    hits.erase(std::remove_if(hits.begin(),hits.end(),[](const ScanHit& h){return h.ip==0;}),hits.end());
    if(!stop.load()&&!ipv6.empty()){
        std::set<Mac> known;for(const auto& hit:hits)known.insert(hit.mac);
        for(const auto& [mac,address]:ipv6){
            if(stop.load()||hits.size()>=maxScan)break;
            if(!valid_mac(mac)||address.empty()||!known.insert(mac).second)continue;
            hits.push_back({0,mac,CacheEvidence::cachedOnly,false,address});if(found)found(hits.back());
        }
    }
    return hits;
}
std::vector<WakeResult> wake(const std::vector<Device>& devices,Speed speed,std::atomic_bool& stop,const Progress& progress,const WakeOptions& options){
    if(!options.preferences.valid())throw std::runtime_error("Invalid wake preferences");
    using Clock=std::chrono::steady_clock;
    const auto& pref=options.preferences;
    std::vector<WakeResult> results(devices.size());Socket sock;int enabledBroadcast=-1,sourceError=0;
    WakeControl control(speed);SystemCpu cpu;int load=-1;size_t done=0,submitted=0,inBatch=0;
    bool adaptive=devices.size()>1,attempted=false;auto started=Clock::now();Clock::duration pausedTime{};
    auto active_now=[&]{return Clock::now()-pausedTime;};
    auto lastSample=started,lastSend=started;
    auto clock_report=[&](bool paused){if(options.clock)options.clock(static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(active_now()-started).count()),paused);};
    if((options.bindIp==0)!=(options.interfaceIndex==0))throw std::runtime_error("Invalid source interface");
    if(options.pauseRequested&&(!options.stateEvent||!options.cancelEvent))throw std::runtime_error("Pause needs task events");
    auto checkpoint=[&]{
        if(stop.load())return false;
        if(options.pauseRequested&&options.pauseRequested->load()){
            auto from=Clock::now();clock_report(true);
            HANDLE events[]{options.cancelEvent,options.stateEvent};
            while(options.pauseRequested->load()&&!stop.load()){
                DWORD r=WaitForMultipleObjects(2,events,FALSE,INFINITE);
                if(r==WAIT_OBJECT_0)break;if(r==WAIT_FAILED)throw std::runtime_error("Pause wait failed");
            }
            pausedTime+=Clock::now()-from;clock_report(false);
        }return !stop.load();
    };
    if(adaptive&&!options.cpu)cpu.sample();
    auto publish=[&](unsigned wait=0){if(options.telemetry)options.telemetry(control.gap(),load,wait,submitted);};
    auto sample=[&]{auto now=active_now();if(adaptive&&now-lastSample>=std::chrono::milliseconds(options.sampleMillis)){
        lastSample=now;load=options.cpu?options.cpu():cpu.sample();control.observe(load);publish();}};
    auto wait_until=[&](Clock::time_point deadline){
        while(checkpoint()){
            auto remaining=std::chrono::ceil<std::chrono::milliseconds>(deadline-active_now()).count();if(remaining<=0)return true;
            if(options.cancelEvent){
                HANDLE events[]{options.cancelEvent,options.stateEvent};
                DWORD r=options.stateEvent?WaitForMultipleObjects(2,events,FALSE,static_cast<DWORD>(remaining)):WaitForSingleObject(options.cancelEvent,static_cast<DWORD>(remaining));
                if(r==WAIT_OBJECT_0)return false;if(r==WAIT_FAILED)throw std::runtime_error("Wake wait failed");
            }else std::this_thread::sleep_for(std::chrono::milliseconds(std::min<int64_t>(remaining,50)));
        }return false;
    };
    publish();clock_report(false);
    // UDP is paced globally. A single serial sender reuses one socket, so a delayed
    // worker can never cause a catch-up burst; no parallel worker is needed.
    for(size_t i=0;i<devices.size()&&checkpoint();++i){
        const auto& d=devices[i];WakeResult result{};
        if(!d.enabled)result.state=WakeState::disabled;
        else if(d.mode!=1)result.state=WakeState::unsupported;
        else{
            uint32_t ip=0;
            if(!active_ipv4(d.address(),d.useUnicast,ip)||d.port<1||d.port>65535)result={WakeState::failed,WSAEINVAL};
            else {
                std::array<uint8_t,102> packet{};bool valid=true;
                try{packet=magic(parse_mac(d.mac));}catch(...){result={WakeState::failed,WSAEINVAL};valid=false;}
                if(valid){
                    // Wait only when another valid target actually exists. No final-batch wait.
                    if(pref.split&&inBatch>=pref.batchSize){
                        if(progress)progress(done,devices.size());
                        auto deadline=lastSend+std::chrono::seconds(pref.pauseSeconds);
                        while(checkpoint()&&active_now()<deadline){
                            auto now=active_now();auto remaining=std::chrono::ceil<std::chrono::seconds>(deadline-now).count();
                            publish(static_cast<unsigned>(remaining));clock_report(false);
                            if(!wait_until(std::min(deadline,now+std::chrono::seconds(1))))break;
                        }
                        if(stop.load())break;inBatch=0;publish();
                    }
                    sample();
                    if(attempted&&!wait_until(lastSend+std::chrono::milliseconds(control.gap())))break;
                    if(!checkpoint())break;
                    int error=sourceError;
                    if(!error&&sock.s==INVALID_SOCKET){
                        sock.s=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);enabledBroadcast=-1;
                        if(sock.s==INVALID_SOCKET)error=WSAGetLastError();
                        else{DWORD timeout=2000;if(setsockopt(sock.s,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&timeout),sizeof timeout)==SOCKET_ERROR){error=WSAGetLastError();closesocket(sock.s);sock.s=INVALID_SOCKET;}}
                    }
                    if(!error&&options.bindIp&&enabledBroadcast==-1){
                        DWORD index=htonl(options.interfaceIndex);sockaddr_in local{};local.sin_family=AF_INET;local.sin_addr.s_addr=htonl(options.bindIp);
                        if(setsockopt(sock.s,IPPROTO_IP,IP_UNICAST_IF,reinterpret_cast<const char*>(&index),sizeof index)==SOCKET_ERROR||
                           bind(sock.s,reinterpret_cast<const sockaddr*>(&local),sizeof local)==SOCKET_ERROR){
                            error=WSAGetLastError();sourceError=error;closesocket(sock.s);sock.s=INVALID_SOCKET;
                        }
                    }
                    BOOL broadcast=d.useUnicast?FALSE:TRUE;
                    if(!error&&enabledBroadcast!=broadcast){
                        if(setsockopt(sock.s,SOL_SOCKET,SO_BROADCAST,reinterpret_cast<const char*>(&broadcast),sizeof broadcast)==SOCKET_ERROR){error=WSAGetLastError();closesocket(sock.s);sock.s=INVALID_SOCKET;}
                        else enabledBroadcast=broadcast;
                    }
                    if(error)result={WakeState::failed,error};
                    else{
                        if(!checkpoint())break;
                        sockaddr_in address{};address.sin_family=AF_INET;address.sin_port=htons(static_cast<u_short>(d.port));address.sin_addr.s_addr=htonl(ip);
                        int n=sendto(sock.s,reinterpret_cast<const char*>(packet.data()),static_cast<int>(packet.size()),0,reinterpret_cast<sockaddr*>(&address),sizeof address);
                        result=n==static_cast<int>(packet.size())?WakeResult{WakeState::submitted,0}:WakeResult{WakeState::failed,WSAGetLastError()};
                        if(result.state==WakeState::submitted)++submitted;
                        lastSend=active_now();attempted=true;++inBatch;
                    }
                }
            }
        }
        results[i]=result;++done;if(options.result)options.result(i,result);
        if(done==1||done%16==0||done==devices.size()){if(progress)progress(done,devices.size());publish();clock_report(false);}
    }
    for(size_t i=0;i<results.size();++i)if(results[i].state==WakeState::pending){results[i].state=WakeState::cancelled;if(options.result)options.result(i,results[i]);}
    clock_report(false);return results;
}
}
