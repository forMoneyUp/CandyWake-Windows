#pragma once
#include "catalog.hpp"
namespace cw {
constexpr size_t maxPlans=32;
constexpr unsigned scheduleLateSeconds=60;
enum class Repeat { once, daily, weekly };
struct WakePlan {
    std::string id,revision,name,start,lastSlot,lastResult;
    Repeat repeat=Repeat::once;
    bool enabled=true,wakeComputer=false,logFailed=false;
    Speed speed=Speed::normal;
    WakePreferences preferences;
    std::vector<std::string> devices;
    size_t sent=0,failed=0,skipped=0;
};
struct ScheduleBook { bool notify=false;std::vector<WakePlan> plans; };
class TaskGate {
    HANDLE handle_=INVALID_HANDLE_VALUE;
public:
    TaskGate()=default;
    explicit TaskGate(const std::wstring& path,unsigned waitMs=0);
    ~TaskGate();
    TaskGate(const TaskGate&)=delete;TaskGate& operator=(const TaskGate&)=delete;
    TaskGate(TaskGate&&) noexcept;TaskGate& operator=(TaskGate&&) noexcept;
    explicit operator bool()const{return handle_!=INVALID_HANDLE_VALUE;}
};
std::wstring schedule_path(const std::wstring& store);
std::wstring schedule_lock_path(const std::wstring& store);
std::wstring task_gate_path(const std::wstring& store);
std::wstring executable_path();
std::wstring config_key(const std::wstring& store);
bool schedule_uuid(const std::string&);
bool parse_plan_time(const std::string&,SYSTEMTIME&);
std::string plan_time(const SYSTEMTIME&);
std::optional<std::string> due_slot(const WakePlan&,const SYSTEMTIME& now);
void validate_plan(const WakePlan&);
std::string encode_schedules(const ScheduleBook&);
ScheduleBook decode_schedules(const std::string&);
ScheduleBook load_schedules(const std::wstring& store);
ScheduleBook load_schedules_for_view(const std::wstring& store,bool& taskIdle);
void save_schedules(const std::wstring& store,const ScheduleBook&);
std::vector<Device> plan_targets(const WakePlan&,const Catalog&);
bool claim_occurrence(WakePlan&,const std::string& slot);
using RegisterPlan=std::function<void(const WakePlan&)>;
using RemovePlan=std::function<void(const WakePlan&)>;
void put_plan(const std::wstring& store,WakePlan,const RegisterPlan&);
void remove_plan(const std::wstring& store,const std::string& id,const RemovePlan&);
void set_schedule_notify(const std::wstring& store,bool value);
void repair_plan(const std::wstring& store,const std::string& id,const SYSTEMTIME& now,const RegisterPlan&);
void register_plan(const std::wstring& store,const WakePlan&);
void unregister_plan(const std::wstring& store,const WakePlan&);
bool registered_plan(const std::wstring& store,const WakePlan&);
std::wstring task_name(const std::wstring& store,const WakePlan&);
bool enable_schedule_notifications(const std::wstring& store);
bool notify_schedule_result(const std::wstring& store,const WakePlan&,bool display=true) noexcept;
int run_scheduled(const std::wstring& store,const std::string& id,const std::string& revision,const SYSTEMTIME& now);
}
