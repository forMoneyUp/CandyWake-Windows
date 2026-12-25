#include "schedule.hpp"
#include "task_log.hpp"
#include "json.hpp"
#include <set>
#include <stdexcept>
#include <cstdio>
#include <utility>
namespace cw {
namespace {
using J=nlohmann::json;
void need(bool value,const char* error){if(!value)throw std::runtime_error(error);}
constexpr uint64_t ticksSec=10000000ull,ticksDay=86400ull*ticksSec;
uint64_t civil_ticks(const SYSTEMTIME& t){
    FILETIME ft{};if(!SystemTimeToFileTime(&t,&ft))return 0;
    return (static_cast<uint64_t>(ft.dwHighDateTime)<<32)|ft.dwLowDateTime;
}
SYSTEMTIME civil_time(uint64_t ticks){
    FILETIME f{static_cast<DWORD>(ticks),static_cast<DWORD>(ticks>>32)};SYSTEMTIME t{};FileTimeToSystemTime(&f,&t);return t;
}
bool same_civil(const SYSTEMTIME& a,const SYSTEMTIME& b){
    return a.wYear==b.wYear&&a.wMonth==b.wMonth&&a.wDay==b.wDay&&a.wHour==b.wHour&&a.wMinute==b.wMinute&&a.wSecond==b.wSecond;
}
bool path_exists(const std::wstring& path){
    DWORD attrs=GetFileAttributesW(path.c_str());if(attrs!=INVALID_FILE_ATTRIBUTES){need(!(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)),"定时数据路径异常");return true;}
    auto err=GetLastError();need(err==ERROR_FILE_NOT_FOUND||err==ERROR_PATH_NOT_FOUND,"无法读取定时数据");return false;
}
std::string read_snapshot(const std::wstring& path){
    HANDLE h=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    need(h!=INVALID_HANDLE_VALUE,"无法打开配置快照");
    struct Close{HANDLE h;~Close(){CloseHandle(h);}} close{h};
    BY_HANDLE_FILE_INFORMATION info{};LARGE_INTEGER size{};
    need(GetFileInformationByHandle(h,&info)&&info.nNumberOfLinks==1&&!(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))&&GetFileSizeEx(h,&size)&&size.QuadPart>=0&&size.QuadPart<=static_cast<LONGLONG>(maxFile),"配置文件异常或过大");
    std::string result(static_cast<size_t>(size.QuadPart),'\0');DWORD got=0;
    need(ReadFile(h,result.data(),static_cast<DWORD>(result.size()),&got,nullptr)&&got==result.size(),"无法读取完整配置");return result;
}
uint64_t checked_uint(const J& j,uint64_t max){
    need(j.is_number_integer(),"定时数字字段类型无效");
    uint64_t v=0;if(j.is_number_unsigned())v=j.get<uint64_t>();else{auto n=j.get<int64_t>();need(n>=0,"定时数字字段无效");v=static_cast<uint64_t>(n);}
    need(v<=max,"定时数字超限");return v;
}
J prefs_json(const WakePreferences& p){return {{"split",p.split},{"batch",p.batchSize},{"pause",p.pauseSeconds},{"adapter",p.adapterId},{"source",p.sourceIp},{"logMiB",p.logLimitMiB}};}
WakePreferences parse_prefs(const J& j){
    WakePreferences p;p.split=j.at("split").get<bool>();p.batchSize=static_cast<unsigned>(checked_uint(j.at("batch"),maxDevices));p.pauseSeconds=static_cast<unsigned>(checked_uint(j.at("pause"),600));p.adapterId=j.at("adapter").get<std::string>();p.sourceIp=j.at("source").get<std::string>();p.logLimitMiB=static_cast<unsigned>(checked_uint(j.at("logMiB"),16));need(p.valid(),"定时唤醒参数无效");return p;
}
J plan_json(const WakePlan& p){
    return {{"id",p.id},{"revision",p.revision},{"name",p.name},{"start",p.start},{"repeat",static_cast<int>(p.repeat)},{"enabled",p.enabled},{"wakeComputer",p.wakeComputer},{"speed",static_cast<int>(p.speed)},{"preferences",prefs_json(p.preferences)},{"devices",p.devices},{"lastSlot",p.lastSlot},{"lastResult",p.lastResult},{"logFailed",p.logFailed},{"sent",p.sent},{"failed",p.failed},{"skipped",p.skipped}};
}
WakePlan parse_plan(const J& j){
    WakePlan p;p.id=j.at("id").get<std::string>();p.revision=j.at("revision").get<std::string>();p.name=j.at("name").get<std::string>();p.start=j.at("start").get<std::string>();p.repeat=static_cast<Repeat>(checked_uint(j.at("repeat"),2));p.enabled=j.at("enabled").get<bool>();p.wakeComputer=j.at("wakeComputer").get<bool>();p.speed=static_cast<Speed>(checked_uint(j.at("speed"),2));p.preferences=parse_prefs(j.at("preferences"));
    const auto& ids=j.at("devices");need(ids.is_array()&&ids.size()<=maxDevices,"定时设备数量超限");p.devices=ids.get<std::vector<std::string>>();
    p.lastSlot=j.at("lastSlot").get<std::string>();p.lastResult=j.at("lastResult").get<std::string>();p.logFailed=j.value("logFailed",false);p.sent=static_cast<size_t>(checked_uint(j.at("sent"),maxDevices));p.failed=static_cast<size_t>(checked_uint(j.at("failed"),maxDevices));p.skipped=static_cast<size_t>(checked_uint(j.at("skipped"),maxDevices));validate_plan(p);return p;
}
auto find_plan(ScheduleBook& b,const std::string& id){return std::find_if(b.plans.begin(),b.plans.end(),[&](const WakePlan& p){return p.id==id;});}
}
TaskGate::TaskGate(const std::wstring& path,unsigned waitMs){
    const auto start=GetTickCount64();
    do{
        handle_=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE|DELETE,0,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_DELETE_ON_CLOSE|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(handle_!=INVALID_HANDLE_VALUE){
            BY_HANDLE_FILE_INFORMATION info{};if(GetFileInformationByHandle(handle_,&info)&&info.nNumberOfLinks==1&&!(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))return;
            CloseHandle(handle_);handle_=INVALID_HANDLE_VALUE;return;
        }
        auto e=GetLastError();if(e!=ERROR_SHARING_VIOLATION&&e!=ERROR_ACCESS_DENIED)return;
        if(GetTickCount64()-start>=waitMs)return;Sleep(20);
    }while(true);
}
TaskGate::~TaskGate(){if(handle_!=INVALID_HANDLE_VALUE)CloseHandle(handle_);}
TaskGate::TaskGate(TaskGate&& other) noexcept:handle_(std::exchange(other.handle_,INVALID_HANDLE_VALUE)){}
TaskGate& TaskGate::operator=(TaskGate&& other) noexcept{if(this!=&other){if(handle_!=INVALID_HANDLE_VALUE)CloseHandle(handle_);handle_=std::exchange(other.handle_,INVALID_HANDLE_VALUE);}return *this;}
std::wstring schedule_path(const std::wstring& store){return store+L".schedules.json";}
std::wstring schedule_lock_path(const std::wstring& store){return store+L".schedules.lock";}
std::wstring task_gate_path(const std::wstring& store){return store+L".task.lock";}
std::wstring executable_path(){
    wchar_t path[32768]{};DWORD n=GetModuleFileNameW(nullptr,path,static_cast<DWORD>(std::size(path)));need(n&&n<std::size(path),"无法定位程序");return {path,n};
}
std::wstring config_key(const std::wstring& store){
    auto slash=store.find_last_of(L"\\/");need(slash!=std::wstring::npos,"配置路径必须为绝对路径");auto dir=store.substr(0,slash==2?slash+1:slash);
    HANDLE h=CreateFileW(dir.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    if(h!=INVALID_HANDLE_VALUE){wchar_t p[32768]{};auto n=GetFinalPathNameByHandleW(h,p,static_cast<DWORD>(std::size(p)),FILE_NAME_NORMALIZED|VOLUME_NAME_GUID);if(!n||n>=std::size(p))n=GetFinalPathNameByHandleW(h,p,static_cast<DWORD>(std::size(p)),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);if(n&&n<std::size(p))dir.assign(p,n);CloseHandle(h);}
    while(!dir.empty()&&(dir.back()==L'\\'||dir.back()==L'/'))dir.pop_back();dir+=L'\\';dir+=store.substr(slash+1);CharUpperBuffW(dir.data(),static_cast<DWORD>(dir.size()));
    uint64_t hash=14695981039346656037ull;for(auto ch:dir){hash^=static_cast<uint16_t>(ch);hash*=1099511628211ull;}return std::to_wstring(hash);
}
bool schedule_uuid(const std::string& s){
    if(s.size()!=36)return false;for(size_t i=0;i<s.size();++i){bool dash=i==8||i==13||i==18||i==23;if(dash?s[i]!='-':!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')))return false;}return true;
}
bool parse_plan_time(const std::string& s,SYSTEMTIME& t){
    if(s.size()!=19||s[4]!='-'||s[7]!='-'||s[10]!='T'||s[13]!=':'||s[16]!=':')return false;
    auto digits=[&](size_t pos,size_t n){unsigned value=0;for(size_t i=pos;i<pos+n;++i){if(s[i]<'0'||s[i]>'9')return 99999u;value=value*10+static_cast<unsigned>(s[i]-'0');}return value;};
    unsigned y=digits(0,4),m=digits(5,2),d=digits(8,2),h=digits(11,2),min=digits(14,2),sec=digits(17,2);
    if(y<2020||y>2099||m<1||m>12||d<1||d>31||h>23||min>59||sec>59)return false;
    t={static_cast<WORD>(y),static_cast<WORD>(m),0,static_cast<WORD>(d),static_cast<WORD>(h),static_cast<WORD>(min),static_cast<WORD>(sec),0};
    auto ticks=civil_ticks(t);if(!ticks)return false;auto round=civil_time(ticks);if(!same_civil(t,round))return false;t=round;return true;
}
std::string plan_time(const SYSTEMTIME& t){char b[32]{};std::snprintf(b,sizeof b,"%04u-%02u-%02uT%02u:%02u:%02u",t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond);return b;}
std::optional<std::string> due_slot(const WakePlan& p,const SYSTEMTIME& now){
    SYSTEMTIME start{};if(!p.enabled||!parse_plan_time(p.start,start))return {};
    auto n=civil_ticks(now),s=civil_ticks(start);if(!n||n<s)return {};
    uint64_t period=p.repeat==Repeat::daily?ticksDay:p.repeat==Repeat::weekly?7*ticksDay:0;
    uint64_t slot=period?s+(n-s)/period*period:s;
    if(n-slot>scheduleLateSeconds*ticksSec)return {};
    auto stamp=plan_time(civil_time(slot));if(!p.lastSlot.empty()&&stamp<=p.lastSlot)return {};return stamp;
}
void validate_plan(const WakePlan& p){
    need(schedule_uuid(p.id)&&schedule_uuid(p.revision),"定时任务标识异常");validate_label(p.name);
    SYSTEMTIME t{};need(parse_plan_time(p.start,t)&&t.wSecond==0,"定时时间无效");
    need(p.repeat==Repeat::once||p.repeat==Repeat::daily||p.repeat==Repeat::weekly,"重复方式无效");
    need(p.speed==Speed::low||p.speed==Speed::normal||p.speed==Speed::high,"定时性能档位无效");
    need(p.preferences.valid()&&!p.devices.empty()&&p.devices.size()<=maxDevices,"定时设备或参数无效");
    std::set<std::string> unique;for(auto& id:p.devices)need(schedule_uuid(id)&&unique.insert(id).second,"定时设备ID重复或无效");
    need(p.lastSlot.empty()||parse_plan_time(p.lastSlot,t),"定时认领记录异常");
    need(p.lastResult.empty()||p.lastResult=="running"||p.lastResult=="done"||p.lastResult=="failed"||p.lastResult=="busy","定时执行记录异常");
    need(p.sent<=maxDevices&&p.failed<=maxDevices&&p.skipped<=maxDevices&&p.sent+p.failed+p.skipped<=maxDevices,"定时统计异常");
}
std::string encode_schedules(const ScheduleBook& b){
    need(b.plans.size()<=maxPlans,"定时任务数量超限");J out={{"version",1},{"notify",b.notify},{"plans",J::array()}};std::set<std::string> ids;
    for(const auto& p:b.plans){validate_plan(p);need(ids.insert(p.id).second,"定时任务ID重复");out["plans"].push_back(plan_json(p));}
    auto encoded=out.dump();need(encoded.size()<=maxFile,"定时数据超限");return encoded;
}
ScheduleBook decode_schedules(const std::string& data){
    need(!data.empty()&&data.size()<=maxFile,"定时数据异常");std::vector<std::set<std::string>> keys;auto j=J::parse(data,[&](int depth,J::parse_event_t event,J& parsed){
        need(depth<=16,"定时 JSON 嵌套超限");
        if(event==J::parse_event_t::object_start)keys.emplace_back();
        else if(event==J::parse_event_t::key)need(!keys.empty()&&keys.back().insert(parsed.get<std::string>()).second,"定时 JSON 键重复");
        else if(event==J::parse_event_t::object_end)keys.pop_back();
        return true;
    });need(checked_uint(j.at("version"),1)==1&&j.at("plans").is_array()&&j.at("plans").size()<=maxPlans,"定时数据版本或数量异常");
    ScheduleBook b;b.notify=j.at("notify").get<bool>();std::set<std::string> ids;
    for(auto& value:j.at("plans")){auto p=parse_plan(value);need(ids.insert(p.id).second,"定时任务ID重复");b.plans.push_back(std::move(p));}return b;
}
ScheduleBook load_schedules(const std::wstring& store){auto path=schedule_path(store);return path_exists(path)?decode_schedules(read_snapshot(path)):ScheduleBook{};}
ScheduleBook load_schedules_for_view(const std::wstring& store,bool& taskIdle){
    taskIdle=false;auto b=load_schedules(store);
    if(std::none_of(b.plans.begin(),b.plans.end(),[](const WakePlan& p){return p.lastResult=="running";}))return b;
    // Never change the durable claim merely to display an unconfirmed result.
    TaskGate state(schedule_lock_path(store));if(!state)return b;
    TaskGate gate(task_gate_path(store));b=load_schedules(store);taskIdle=bool(gate);return b;
}
void save_schedules(const std::wstring& store,const ScheduleBook& b){
    auto path=schedule_path(store);if(path_exists(path))(void)decode_schedules(read_snapshot(path));save_file(path,encode_schedules(b));
}
std::vector<Device> plan_targets(const WakePlan& p,const Catalog& c){
    std::map<std::string,const Device*> ids;for(auto& d:c.devices)ids.emplace(d.id,&d);
    std::vector<Device> out;out.reserve(p.devices.size());for(auto& id:p.devices){auto i=ids.find(id);if(i!=ids.end()&&i->second->enabled&&i->second->mode==1)out.push_back(*i->second);}return out;
}
bool claim_occurrence(WakePlan& p,const std::string& slot){
    if(!p.lastSlot.empty()&&slot<=p.lastSlot)return false;p.lastSlot=slot;p.lastResult="running";p.logFailed=false;p.sent=p.failed=p.skipped=0;return true;
}
void put_plan(const std::wstring& store,WakePlan p,const RegisterPlan& registerTask){
    TaskGate state(schedule_lock_path(store),1000);need(bool(state),"定时配置正在使用");TaskGate gate(task_gate_path(store));need(bool(gate),"唤醒或扫描任务正在执行，暂不能修改计划");
    auto b=load_schedules(store),old=b;auto i=find_plan(b,p.id);
    if(i!=b.plans.end()){p.lastSlot=i->lastSlot;p.lastResult=i->lastResult;p.logFailed=i->logFailed;p.sent=i->sent;p.failed=i->failed;p.skipped=i->skipped;*i=p;}else{need(b.plans.size()<maxPlans,"定时任务最多32项");b.plans.push_back(p);}
    validate_plan(p);save_schedules(store,b);
    try{registerTask(p);}catch(...){save_schedules(store,old);throw;}
}
void remove_plan(const std::wstring& store,const std::string& id,const RemovePlan& removeTask){
    TaskGate state(schedule_lock_path(store),1000);need(bool(state),"定时配置正在使用");TaskGate gate(task_gate_path(store));need(bool(gate),"唤醒或扫描任务正在执行，暂不能删除计划");
    auto b=load_schedules(store);auto i=find_plan(b,id);need(i!=b.plans.end(),"定时任务已不存在");removeTask(*i);b.plans.erase(i);save_schedules(store,b);
}
void repair_plan(const std::wstring& store,const std::string& id,const SYSTEMTIME& now,const RegisterPlan& registerTask){
    TaskGate state(schedule_lock_path(store),1000);need(bool(state),"定时配置正在使用");TaskGate gate(task_gate_path(store));need(bool(gate),"有任务正在执行，暂不能修复计划");
    auto b=load_schedules(store);auto i=find_plan(b,id);need(i!=b.plans.end(),"定时任务已不存在");
    // Repair only registration, retaining revision and durable claim. Do not revive an expired once plan.
    need(!i->enabled||i->repeat!=Repeat::once||i->start>plan_time(now),"单次计划已经到期，请编辑设置未来时间");
    need(!due_slot(*i,now),"当前计划正在到期窗口内，请稍后再修复，避免重复调度");
    registerTask(*i);
}
void set_schedule_notify(const std::wstring& store,bool value){
    TaskGate state(schedule_lock_path(store),1000);need(bool(state),"定时配置正在使用");auto b=load_schedules(store);if(b.notify!=value){b.notify=value;save_schedules(store,b);}
}
int run_scheduled(const std::wstring& store,const std::string& id,const std::string& revision,const SYSTEMTIME& now){
    if(!schedule_uuid(id)||!schedule_uuid(revision))return 3;
    WakePlan p;TaskGate gate;bool claimed=false;unsigned logLimit=8;
    try{
        {TaskGate state(schedule_lock_path(store),2000);need(bool(state),"定时配置正在使用");auto b=load_schedules(store);auto i=find_plan(b,id);if(i==b.plans.end()||i->revision!=revision)return 0;
        auto slot=due_slot(*i,now);if(!slot||!claim_occurrence(*i,*slot))return 0;
        gate=TaskGate(task_gate_path(store));if(!gate){i->lastResult="busy";i->skipped=i->devices.size();save_schedules(store,b);return 2;}
        p=*i;save_schedules(store,b);claimed=true;}
        auto c=decode_catalog(read_snapshot(store),true);auto targets=plan_targets(p,c);p.skipped=p.devices.size()-targets.size();
        auto prefs=p.preferences;prefs.logLimitMiB=logLimit=c.wakePreferences.logLimitMiB;
        WakeOptions options;options.preferences=prefs;
        if(!prefs.adapterId.empty()){
            auto nics=adapters();auto it=std::find_if(nics.begin(),nics.end(),[&](const Adapter& a){return a.identity==prefs.adapterId&&ipv4_text(a.ip)==prefs.sourceIp&&a.index;});
            need(it!=nics.end(),"指定发送网卡不可用");options.bindIp=it->ip;options.interfaceIndex=it->index;
        }
        TaskLog log(store+L".tasks.log",prefs.logLimitMiB);
        log.line(task_time()+" schedule id="+p.id+" slot="+p.lastSlot+" selected="+std::to_string(p.devices.size()));log.flush();
        std::atomic_bool stop{false};
        HANDLE signal=CreateEventW(nullptr,TRUE,FALSE,nullptr);need(signal!=nullptr,"无法建立任务等待信号");
        struct Signal{HANDLE h;~Signal(){CloseHandle(h);}} waiter{signal};options.cancelEvent=signal;
        options.result=[&](size_t i,WakeResult r){if(r.state==WakeState::submitted)++p.sent;else ++p.failed;log.line(wake_log_row(targets[i],r));};
        if(!targets.empty())wake(targets,p.speed,stop,{},options);
        log.line(task_time()+" schedule end sent="+std::to_string(p.sent)+" failed="+std::to_string(p.failed)+" skipped="+std::to_string(p.skipped));log.flush();p.logFailed=!log.good();p.lastResult="done";
    }catch(...){
        if(!claimed){
            // Best-effort diagnostic only; never claim or retry an occurrence after failed persistence.
            try{if(!gate)gate=TaskGate(task_gate_path(store));if(gate){auto c=decode_catalog(read_snapshot(store),true);TaskLog log(store+L".tasks.log",c.wakePreferences.logLimitMiB);log.line(task_time()+" schedule error id="+id+" state=claim_failed");log.flush();}}catch(...){}return 3;
        }p.lastResult="failed";p.failed=p.devices.size()-std::min(p.devices.size(),p.sent+p.skipped);
        TaskLog log(store+L".tasks.log",logLimit);log.line(task_time()+" schedule error id="+p.id+" slot="+p.lastSlot+" sent="+std::to_string(p.sent)+" failed="+std::to_string(p.failed));log.flush();p.logFailed=!log.good();
    }
    bool reminder=false,stored=false;
    // Retry only the result commit, while retaining the original claim and task gate. Never send again.
    for(unsigned attempt=0;attempt<2&&!stored;++attempt){
        try{
            TaskGate state(schedule_lock_path(store),2000);need(bool(state),"定时配置正在使用");auto b=load_schedules(store);auto i=find_plan(b,id);if(i==b.plans.end()||i->revision!=revision||i->lastSlot!=p.lastSlot)return 3;
            *i=p;save_schedules(store,b);reminder=b.notify;stored=true;
        }catch(...){if(attempt==0)Sleep(100);}
    }
    if(!stored){
        TaskLog log(store+L".tasks.log",logLimit);log.line(task_time()+" schedule error id="+p.id+" slot="+p.lastSlot+" state=result_not_saved sent="+std::to_string(p.sent)+" failed="+std::to_string(p.failed)+" skipped="+std::to_string(p.skipped));log.flush();return 3;
    }
    gate=TaskGate{};if(reminder)notify_schedule_result(store,p);
    return p.lastResult=="done"?0:3;
}
}
