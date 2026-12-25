#include "schedule.hpp"
#include <taskschd.h>
#include <wrl/client.h>
#include <sddl.h>
#include <stdexcept>
namespace cw {
namespace {
using Microsoft::WRL::ComPtr;
void check(HRESULT hr,const char* what){if(FAILED(hr))throw std::runtime_error(std::string(what)+" (HRESULT "+std::to_string(static_cast<unsigned long>(hr))+")");}
struct Apartment{
    HRESULT hr=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    Apartment(){if(hr!=RPC_E_CHANGED_MODE)check(hr,"无法初始化系统任务计划");}
    ~Apartment(){if(SUCCEEDED(hr))CoUninitialize();}
};
struct Bstr{
    BSTR value=nullptr;
    explicit Bstr(const std::wstring& text):value(SysAllocStringLen(text.data(),static_cast<UINT>(text.size()))){if(!value)throw std::bad_alloc();}
    ~Bstr(){SysFreeString(value);}
    operator BSTR()const{return value;}
};
std::wstring user_sid(){
    HANDLE token=nullptr;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))throw std::runtime_error("无法读取当前用户");
    struct Close{HANDLE h;~Close(){CloseHandle(h);}} close{token};DWORD bytes=0;GetTokenInformation(token,TokenUser,nullptr,0,&bytes);
    if(!bytes)throw std::runtime_error("无法取得当前用户标识");std::vector<BYTE> data(bytes);
    if(!GetTokenInformation(token,TokenUser,data.data(),bytes,&bytes))throw std::runtime_error("无法取得当前用户标识");
    LPWSTR sid=nullptr;if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,&sid))throw std::runtime_error("无法格式化当前用户标识");
    std::wstring result(sid);LocalFree(sid);return result;
}
struct Service{
    Apartment com;ComPtr<ITaskService> service;ComPtr<ITaskFolder> folder;
    Service(){
        check(CoCreateInstance(CLSID_TaskScheduler,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&service)),"无法连接 Windows 任务计划程序");
        VARIANT empty{};check(service->Connect(empty,empty,empty,empty),"任务计划程序不可用");
        check(service->GetFolder(Bstr(L"\\"),&folder),"无法访问任务计划目录");
    }
    ComPtr<IRegisteredTask> find(const std::wstring& name){
        ComPtr<IRegisteredTask> task;auto hr=folder->GetTask(Bstr(name),&task);
        if(hr==HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)||hr==HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND))return {};
        check(hr,"无法读取系统任务");return task;
    }
};
std::wstring source(const std::wstring& store){return L"CandyWake:"+config_key(store);}
std::wstring arguments(const WakePlan& p){return L"--scheduled "+wide(p.id)+L" "+wide(p.revision);}
std::wstring take(BSTR b){std::wstring value=b?b:L"";SysFreeString(b);return value;}
void verify_owned(IRegisteredTask* task,const std::wstring& store,const WakePlan& p){
    ComPtr<ITaskDefinition> def;ComPtr<IRegistrationInfo> info;check(task->get_Definition(&def),"无法读取任务定义");check(def->get_RegistrationInfo(&info),"无法读取任务来源");
    BSTR value=nullptr;check(info->get_Source(&value),"无法读取任务来源");if(take(value)!=source(store))throw std::runtime_error("系统任务名称冲突，不修改其他任务");
    ComPtr<IActionCollection> actions;check(def->get_Actions(&actions),"无法读取任务操作");LONG count=0;check(actions->get_Count(&count),"无法读取任务操作");
    if(count!=1)throw std::runtime_error("系统任务已被外部修改");
    ComPtr<IAction> action;ComPtr<IExecAction> exec;check(actions->get_Item(1,&action),"无法读取系统任务操作");check(action.As(&exec),"系统任务不是唤醒程序");
    value=nullptr;check(exec->get_Arguments(&value),"无法读取任务参数");
    auto args=take(value),prefix=L"--scheduled "+wide(p.id)+L" ";
    if(args.size()!=prefix.size()+36||args.compare(0,prefix.size(),prefix)!=0||!schedule_uuid(utf8(args.substr(prefix.size()))))throw std::runtime_error("系统任务已被外部修改");
}
}
std::wstring task_name(const std::wstring& store,const WakePlan& p){
    if(!schedule_uuid(p.id))throw std::runtime_error("定时任务标识异常");return L"CandyWake-"+config_key(store)+L"-"+wide(p.id);
}
void register_plan(const std::wstring& store,const WakePlan& p){
    validate_plan(p);Service svc;auto name=task_name(store,p);auto old=svc.find(name);if(old)verify_owned(old.Get(),store,p);
    ComPtr<ITaskDefinition> def;check(svc.service->NewTask(0,&def),"无法创建任务定义");
    ComPtr<IRegistrationInfo> info;check(def->get_RegistrationInfo(&info),"无法初始化任务说明");
    check(info->put_Source(Bstr(source(store))),"无法设置任务来源");check(info->put_Description(Bstr(L"糖心唤醒 · "+wide(p.name)+L"（仅到点执行，无常驻进程）")),"无法设置任务说明");
    auto sid=user_sid();Bstr sidValue(sid);
    ComPtr<IPrincipal> principal;check(def->get_Principal(&principal),"无法初始化运行身份");
    check(principal->put_UserId(sidValue),"无法设置当前用户");check(principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN),"无法设置登录状态");check(principal->put_RunLevel(TASK_RUNLEVEL_LUA),"无法设置普通权限");
    ComPtr<ITaskSettings> settings;check(def->get_Settings(&settings),"无法初始化定时设置");
    check(settings->put_Enabled(p.enabled?VARIANT_TRUE:VARIANT_FALSE),"无法设置启用状态");check(settings->put_StartWhenAvailable(VARIANT_FALSE),"无法设置迟到策略");check(settings->put_MultipleInstances(TASK_INSTANCES_IGNORE_NEW),"无法设置重复任务策略");
    check(settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE),"无法设置电池策略");check(settings->put_StopIfGoingOnBatteries(VARIANT_FALSE),"无法设置电池策略");check(settings->put_WakeToRun(p.wakeComputer?VARIANT_TRUE:VARIANT_FALSE),"无法设置睡眠唤醒");
    check(settings->put_ExecutionTimeLimit(Bstr(L"PT24H")),"无法设置执行时限");check(settings->put_AllowDemandStart(VARIANT_FALSE),"无法限制非计划启动");
    ComPtr<ITriggerCollection> triggers;check(def->get_Triggers(&triggers),"无法初始化触发器");
    ComPtr<ITrigger> trigger;auto kind=p.repeat==Repeat::daily?TASK_TRIGGER_DAILY:p.repeat==Repeat::weekly?TASK_TRIGGER_WEEKLY:TASK_TRIGGER_TIME;
    check(triggers->Create(kind,&trigger),"无法创建定时触发器");check(trigger->put_StartBoundary(Bstr(wide(p.start))),"无法设置定时时间");
    if(p.repeat==Repeat::daily){ComPtr<IDailyTrigger> daily;check(trigger.As(&daily),"无法设置每日计划");check(daily->put_DaysInterval(1),"无法设置每日计划");}
    if(p.repeat==Repeat::weekly){ComPtr<IWeeklyTrigger> weekly;check(trigger.As(&weekly),"无法设置每周计划");SYSTEMTIME day{};if(!parse_plan_time(p.start,day))throw std::runtime_error("计划日期无效");check(weekly->put_WeeksInterval(1),"无法设置每周计划");check(weekly->put_DaysOfWeek(static_cast<short>(1<<day.wDayOfWeek)),"无法设置星期");}
    ComPtr<IActionCollection> actions;ComPtr<IAction> action;ComPtr<IExecAction> exec;
    check(def->get_Actions(&actions),"无法初始化任务操作");check(actions->Create(TASK_ACTION_EXEC,&action),"无法创建执行操作");check(action.As(&exec),"无法设置执行程序");
    auto exe=executable_path();check(exec->put_Path(Bstr(exe)),"无法设置程序路径");check(exec->put_Arguments(Bstr(arguments(p))),"无法设置任务编号");check(exec->put_WorkingDirectory(Bstr(exe.substr(0,exe.find_last_of(L"\\/")))),"无法设置程序目录");
    VARIANT user{},empty{};user.vt=VT_BSTR;user.bstrVal=sidValue.value;ComPtr<IRegisteredTask> registered;
    check(svc.folder->RegisterTaskDefinition(Bstr(name),def.Get(),old?TASK_UPDATE:TASK_CREATE,user,empty,TASK_LOGON_INTERACTIVE_TOKEN,empty,&registered),"系统任务注册失败");
}
void unregister_plan(const std::wstring& store,const WakePlan& p){
    Service svc;auto name=task_name(store,p);auto existing=svc.find(name);if(!existing)return;verify_owned(existing.Get(),store,p);check(svc.folder->DeleteTask(Bstr(name),0),"无法删除系统任务");
}
bool registered_plan(const std::wstring& store,const WakePlan& p){
    Service svc;auto existing=svc.find(task_name(store,p));if(!existing)return false;verify_owned(existing.Get(),store,p);
    ComPtr<ITaskDefinition> def;ComPtr<IActionCollection> actions;ComPtr<IAction> action;ComPtr<IExecAction> exec;
    check(existing->get_Definition(&def),"无法读取系统任务");check(def->get_Actions(&actions),"无法读取任务操作");check(actions->get_Item(1,&action),"无法读取任务操作");check(action.As(&exec),"无法读取执行程序");
    BSTR value=nullptr;check(exec->get_Arguments(&value),"无法读取计划版本");if(take(value)!=arguments(p))return false;
    value=nullptr;check(exec->get_Path(&value),"无法读取计划程序");auto path=take(value);auto exe=executable_path();
    // The sibling x86/x64 EXE is equally valid for the same fixed config directory.
    auto slash=path.find_last_of(L"\\/");if(slash==std::wstring::npos||CompareStringOrdinal(path.substr(0,slash).c_str(),-1,exe.substr(0,exe.find_last_of(L"\\/")).c_str(),-1,TRUE)!=CSTR_EQUAL)return false;
    auto name=path.substr(slash+1);auto current=exe.substr(exe.find_last_of(L"\\/")+1);
    auto same=[](const std::wstring& a,const wchar_t* b){return CompareStringOrdinal(a.c_str(),-1,b,-1,TRUE)==CSTR_EQUAL;};
    if(!same(name,current.c_str())&&!same(name,L"CandyWake-x86.exe")&&!same(name,L"CandyWake-x64.exe")&&!same(name,L"CandyWake.exe"))return false;
    DWORD attrs=GetFileAttributesW(path.c_str());if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return false;
    VARIANT_BOOL enabled=VARIANT_FALSE;check(existing->get_Enabled(&enabled),"无法读取任务启用状态");if((enabled!=VARIANT_FALSE)!=p.enabled)return false;
    ComPtr<ITriggerCollection> triggers;check(def->get_Triggers(&triggers),"无法读取系统任务");LONG count=0;check(triggers->get_Count(&count),"无法读取系统任务");if(count!=1)return false;
    ComPtr<ITrigger> trigger;check(triggers->get_Item(1,&trigger),"无法读取系统任务");TASK_TRIGGER_TYPE2 type{};
    check(trigger->get_Type(&type),"无法读取系统任务");if(type!=(p.repeat==Repeat::daily?TASK_TRIGGER_DAILY:p.repeat==Repeat::weekly?TASK_TRIGGER_WEEKLY:TASK_TRIGGER_TIME))return false;
    value=nullptr;check(trigger->get_StartBoundary(&value),"无法读取系统任务");if(take(value)!=wide(p.start))return false;
    value=nullptr;check(trigger->get_EndBoundary(&value),"无法读取系统任务");if(!take(value).empty())return false;
    check(trigger->get_Enabled(&enabled),"无法读取系统任务");if(enabled==VARIANT_FALSE)return false;
    ComPtr<IRepetitionPattern> repetition;check(trigger->get_Repetition(&repetition),"无法读取系统任务");
    value=nullptr;check(repetition->get_Interval(&value),"无法读取系统任务");if(!take(value).empty())return false;
    if(p.repeat==Repeat::daily){ComPtr<IDailyTrigger> daily;check(trigger.As(&daily),"无法读取系统任务");short interval=0;check(daily->get_DaysInterval(&interval),"无法读取系统任务");if(interval!=1)return false;
        value=nullptr;check(daily->get_RandomDelay(&value),"无法读取系统任务");auto delay=take(value);if(!delay.empty()&&delay!=L"PT0S")return false;}
    else if(p.repeat==Repeat::weekly){ComPtr<IWeeklyTrigger> weekly;check(trigger.As(&weekly),"无法读取系统任务");short interval=0,days=0;SYSTEMTIME day{};if(!parse_plan_time(p.start,day))return false;
        check(weekly->get_WeeksInterval(&interval),"无法读取系统任务");check(weekly->get_DaysOfWeek(&days),"无法读取系统任务");if(interval!=1||days!=(1<<day.wDayOfWeek))return false;
        value=nullptr;check(weekly->get_RandomDelay(&value),"无法读取系统任务");auto delay=take(value);if(!delay.empty()&&delay!=L"PT0S")return false;}
    else{ComPtr<ITimeTrigger> once;check(trigger.As(&once),"无法读取系统任务");value=nullptr;check(once->get_RandomDelay(&value),"无法读取系统任务");auto delay=take(value);if(!delay.empty()&&delay!=L"PT0S")return false;}
    ComPtr<ITaskSettings> settings;check(def->get_Settings(&settings),"无法读取系统任务");check(settings->get_WakeToRun(&enabled),"无法读取系统任务");if((enabled!=VARIANT_FALSE)!=p.wakeComputer)return false;
    check(settings->get_StartWhenAvailable(&enabled),"无法读取系统任务");if(enabled!=VARIANT_FALSE)return false;
    value=nullptr;check(settings->get_ExecutionTimeLimit(&value),"无法读取系统任务");auto limit=take(value);if(limit!=L"PT24H"&&limit!=L"P1D")return false;
    TASK_INSTANCES_POLICY policy{};check(settings->get_MultipleInstances(&policy),"无法读取系统任务");if(policy!=TASK_INSTANCES_IGNORE_NEW)return false;
    ComPtr<IPrincipal> principal;check(def->get_Principal(&principal),"无法读取系统任务");TASK_LOGON_TYPE logon{};TASK_RUNLEVEL_TYPE level{};
    check(principal->get_LogonType(&logon),"无法读取系统任务");check(principal->get_RunLevel(&level),"无法读取系统任务");return logon==TASK_LOGON_INTERACTIVE_TOKEN&&level==TASK_RUNLEVEL_LUA;
}
}
