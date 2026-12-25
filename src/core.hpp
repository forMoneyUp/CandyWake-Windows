#pragma once
#include <winsock2.h>
#include <windows.h>
#include <array>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace cw {
constexpr size_t maxDevices = 20000;
constexpr size_t maxFile = 32 * 1024 * 1024;
constexpr size_t maxScan = 4096;
using Mac = std::array<uint8_t, 6>;
using Progress = std::function<void(size_t, size_t)>;

struct Device {
    std::string id, name, mac, broadcast, unicast, group;
    std::vector<std::string> tags;
    std::optional<std::string> deviceIp; // nullopt = legacy UDP unicast fallback; empty = explicitly unknown
    // Only explicitly allowed non-secret Android configuration fields.
    std::map<std::string, std::string> sshText;
    std::map<std::string, int> sshInt;
    std::vector<std::string> alternateHosts;
    int mode = 1, port = 9;
    bool useUnicast = false, enabled = true, pinned = false;
    std::string address() const { return useUnicast ? unicast : broadcast; }
};

std::wstring wide(const std::string&);
std::string utf8(const std::wstring&);
std::string new_id();
Mac parse_mac(const std::string&);
std::string mac_text(const Mac&);
std::array<uint8_t,102> magic(const Mac&);
bool parse_ipv4(const std::string&, uint32_t&);
std::string ipv4_text(uint32_t);
bool active_ipv4(const std::string&,bool unicast,uint32_t&);
enum class TargetSupport { valid, unsupported, invalid };
TargetSupport target_support(const Device&);
void validate(Device&);
std::string encode(const std::vector<Device>&);
std::vector<Device> decode(const std::string&);
std::string read_file(const std::wstring&);
void save_file(const std::wstring&, const std::string&);
struct Merge { size_t added=0, skipped=0, conflicts=0; };
Merge merge_devices(std::vector<Device>&, const std::vector<Device>&);

enum class Speed { low, normal, high };

struct Adapter { std::wstring name; uint32_t ip; unsigned prefix; unsigned index=0; std::string identity; };
struct ScanRange { uint32_t first, last; uint32_t broadcast; };
enum class CacheEvidence { unknown, absent, present, cachedOnly, changed };
struct ScanHit { uint32_t ip; Mac mac; CacheEvidence cache=CacheEvidence::unknown;bool replied=false; std::string ipv6; };
using ArpCache=std::map<uint32_t,Mac>;
using Ipv6Neighbors=std::map<Mac,std::string>;
Ipv6Neighbors ipv6_neighbor_snapshot(const Adapter&);
std::optional<ArpCache> arp_cache_snapshot(const Adapter&,ScanRange);
std::vector<Adapter> adapters();
ScanRange scan_range(const Adapter&, const std::string&);
using ScanObserver=std::function<void(const ScanHit&)>;
using ArpProbe = std::function<bool(uint32_t, uint32_t, Mac&)>;
bool arp_probe(uint32_t, uint32_t, Mac&);
struct CpuTimes{uint64_t idle=0,kernel=0,user=0;};
int cpu_percent(CpuTimes before,CpuTimes after);
struct CpuFeedback {
    Speed speed;
    unsigned lowCount=0,highCount=0;
    int observe(int percent); // 1 recover; -1 throttle; -2 emergency shrink
};
struct ScanControl {
    unsigned limit, ceiling, floor, gapMs, initial;
    CpuFeedback feedback;
    explicit ScanControl(Speed,unsigned logicalProcessors);
    void observe(int percent);
    unsigned launch_gap() const { return gapMs*std::max(1u,(initial+limit-1)/limit); }
};
struct ScanOptions {
    Speed speed=Speed::normal;
    unsigned processors=0; // zero uses the system logical CPU count
    unsigned sampleMillis=1000;
    HANDLE cancelEvent=nullptr; // optional task-owned manual-reset signal for paced starts
    std::function<int()> cpu; // optional deterministic test sampler; -1 unknown
    std::function<void(unsigned,unsigned,int)> telemetry; // limit, ceiling, CPU percent
    bool verifyOnline=false;
    std::function<std::optional<ArpCache>(const Adapter&,ScanRange)> cacheSnapshot;
    std::function<bool(uint32_t)> online;
    bool includeIpv6=false;
    std::function<Ipv6Neighbors(const Adapter&)> ipv6Snapshot;
};
std::vector<ScanHit> scan(const Adapter&, ScanRange, std::atomic_bool&, const Progress&, ArpProbe probe=arp_probe,const ScanObserver& found={},const ScanOptions& options={});

enum class WakeState { pending, submitted, failed, unsupported, cancelled, disabled };
struct WakeResult { WakeState state=WakeState::pending; int error=0; };
struct WakePreferences {
    bool split=false,suppressPowerWarning=false;
    unsigned batchSize=20,pauseSeconds=30;
    std::string adapterId,sourceIp; // local only, empty = system routing
    unsigned logLimitMiB=8;
    bool valid() const {
        uint32_t ip=0;return (logLimitMiB==1||logLimitMiB==2||logLimitMiB==4||logLimitMiB==8||logLimitMiB==16)&&batchSize>=1&&batchSize<=maxDevices&&pauseSeconds>=1&&pauseSeconds<=600&&
            ((adapterId.empty()&&sourceIp.empty())||(!adapterId.empty()&&adapterId.size()<=256&&sourceIp.size()<=15&&parse_ipv4(sourceIp,ip)&&ip&&(ip>>24)<224));
    }
    bool operator==(const WakePreferences& x) const {return split==x.split&&suppressPowerWarning==x.suppressPowerWarning&&batchSize==x.batchSize&&pauseSeconds==x.pauseSeconds&&adapterId==x.adapterId&&sourceIp==x.sourceIp&&logLimitMiB==x.logLimitMiB;}
};
unsigned wake_gap(Speed speed);
uint64_t estimated_wake_ms(size_t count,Speed,const WakePreferences&);
struct WakeControl {
    CpuFeedback feedback;unsigned baseGap,multiplier=1;
    explicit WakeControl(Speed speed):feedback{speed},baseGap(wake_gap(speed)){}
    void observe(int percent);
    unsigned gap()const{return baseGap*multiplier;}
};
struct WakeOptions {
    WakePreferences preferences;
    HANDLE cancelEvent=nullptr;
    unsigned sampleMillis=1000;
    uint32_t bindIp=0;unsigned interfaceIndex=0;
    const std::atomic_bool* pauseRequested=nullptr;HANDLE stateEvent=nullptr;
    std::function<void(uint64_t,bool)> clock; // elapsed active ms, acknowledged pause
    std::function<void(size_t,WakeResult)> result;
    std::function<int()> cpu;
    std::function<void(unsigned,int,unsigned,size_t)> telemetry; // gap, system CPU, batch wait seconds, submitted
};
std::vector<WakeResult> wake(const std::vector<Device>&, Speed, std::atomic_bool&, const Progress&,const WakeOptions& options={});
}
