#include "catalog.hpp"
#include "probe.hpp"
#include "task_log.hpp"
#include "detector.hpp"
#include "schedule.hpp"
#include <iphlpapi.h>
#include <shlobj.h>
#include <algorithm>
#include <chrono>
#include <iostream>
#include <set>
#include <stdexcept>
#include <thread>
#include <future>
using namespace cw;
namespace {
int count=0;
void require(bool b,const char* why){if(!b)throw std::runtime_error(why);}
template<class F>void test(const char* name,F f){f();++count;std::cout<<"PASS "<<name<<"\n";}
template<class F>void rejects(F f){bool failed=false;try{f();}catch(...){failed=true;}require(failed,"expected rejection");}
Device device(int i=1){
    Device d;d.id=new_id();d.name="测试设备";d.mac="02:00:01:02:03:"+std::string(i<10?"0":"")+std::to_string(i);d.broadcast="192.168.1.255";d.unicast="127.0.0.1";d.useUnicast=true;validate(d);return d;
}
struct Socket{SOCKET h=INVALID_SOCKET;~Socket(){if(h!=INVALID_SOCKET)closesocket(h);}};
std::wstring test_dir(){auto path=executable_path();return path.substr(0,path.find_last_of(L"\\/"));}
std::wstring unit_store(){return test_dir()+L"\\cw-schedule-unit-"+wide(new_id())+L".json";}
struct ScheduleFixture{
    std::wstring store;
    ~ScheduleFixture(){for(auto p:{store,store+L".bak",store+L".tasks.log",schedule_path(store)})DeleteFileW(p.c_str());}
};
SYSTEMTIME test_time(const std::string& s){SYSTEMTIME t{};require(parse_plan_time(s,t),"valid test time");return t;}
WakePlan test_plan(const std::vector<std::string>& ids,const std::string& start="2026-12-23T10:00:00"){
    WakePlan p;p.id=new_id();p.revision=new_id();p.name="定时测试";p.start=start;p.devices=ids;return p;
}
uint16_t bind_loopback(Socket& receiver,DWORD timeout=300){
    receiver.h=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);require(receiver.h!=INVALID_SOCKET,"loopback socket");
    sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);int length=sizeof a;
    require(setsockopt(receiver.h,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof timeout)==0&&!bind(receiver.h,reinterpret_cast<sockaddr*>(&a),sizeof a)&&!getsockname(receiver.h,reinterpret_cast<sockaddr*>(&a),&length),"loopback bind");
    return ntohs(a.sin_port);
}
std::optional<Mac> read_magic(SOCKET socket){
    std::array<uint8_t,256> bytes{};int n=recv(socket,reinterpret_cast<char*>(bytes.data()),static_cast<int>(bytes.size()),0);
    if(n==SOCKET_ERROR){require(WSAGetLastError()==WSAETIMEDOUT||WSAGetLastError()==WSAEWOULDBLOCK,"receive timeout");return {};}
    require(n==102,"magic length");return decode_magic(bytes.data(),static_cast<size_t>(n));
}
bool isolated_schedule_dir(){
    auto dir=test_dir();return dir.substr(dir.find_last_of(L"\\/")+1).rfind(L"cw-schedule-test-",0)==0;
}
std::string next_system_start(){
    SYSTEMTIME t{};GetLocalTime(&t);unsigned seconds=t.wSecond; t.wSecond=t.wMilliseconds=0;
    FILETIME f{};SystemTimeToFileTime(&t,&f);ULARGE_INTEGER u{};u.LowPart=f.dwLowDateTime;u.HighPart=f.dwHighDateTime;u.QuadPart+=(seconds>=40?120ull:60ull)*10000000;
    f.dwLowDateTime=u.LowPart;f.dwHighDateTime=u.HighPart;FileTimeToSystemTime(&f,&t);return plan_time(t);
}
int actual_system_schedule(){
    require(isolated_schedule_dir(),"system task test requires isolated directory");
    ScheduleFixture f{test_dir()+L"\\CandyWake.devices.json"};require(GetFileAttributesW(f.store.c_str())==INVALID_FILE_ATTRIBUTES&&GetFileAttributesW(schedule_path(f.store).c_str())==INVALID_FILE_ATTRIBUTES,"isolated fixture files absent");
    Socket rx;auto d=device();d.port=bind_loopback(rx,1000);Catalog c;c.devices={d};save_catalog_file(f.store,c);
    auto p=test_plan({d.id},next_system_start());bool registered=false;
    try{
        put_plan(f.store,p,[&](const WakePlan& value){register_plan(f.store,value);registered=true;});
        require(registered_plan(f.store,p),"system registration verified");
        auto mismatch=p;mismatch.wakeComputer=!p.wakeComputer;require(!registered_plan(f.store,mismatch),"wake flag drift detected");
        mismatch=p;mismatch.repeat=Repeat::daily;require(!registered_plan(f.store,mismatch),"trigger type drift detected");
        mismatch=p;mismatch.start="2099-12-23T10:00:00";require(!registered_plan(f.store,mismatch),"trigger boundary drift detected");
        std::cout<<"PASS native task registration "<<p.start<<std::endl;
        auto deadline=GetTickCount64()+100000;bool received=false;
        while(GetTickCount64()<deadline){auto mac=read_magic(rx.h);if(mac){require(*mac==parse_mac(d.mac),"scheduled exact MAC");received=true;break;}}
        require(received,"system timed trigger did not deliver");
        auto finish=GetTickCount64()+6000;while(GetTickCount64()<finish){auto b=load_schedules(f.store);if(!b.plans.empty()&&b.plans[0].lastResult=="done")break;Sleep(50);}
        auto b=load_schedules(f.store);require(b.plans.size()==1&&b.plans[0].lastResult=="done"&&b.plans[0].sent==1&&b.plans[0].lastSlot==p.start,"durable completion");
        require(!read_magic(rx.h),"no extra datagram");
        auto changed=b.plans[0];changed.revision=new_id();changed.enabled=false;
        put_plan(f.store,changed,[&](const WakePlan& value){register_plan(f.store,value);});
        require(registered_plan(f.store,changed),"system update/disable verified");
        remove_plan(f.store,p.id,[&](const WakePlan& value){unregister_plan(f.store,value);});registered=false;
        require(load_schedules(f.store).plans.empty()&&!registered_plan(f.store,changed),"system removed");
        std::cout<<"PASS real Windows timed trigger, exact loopback UDP, claim, disable, deletion"<<std::endl;return 0;
    }catch(...){if(registered)try{unregister_plan(f.store,p);}catch(...){std::cerr<<"System test task cleanup requires attention\n";}throw;}
}

}
int wmain(int argc,wchar_t** argv){
    if(argc==3&&std::wstring(argv[1])==L"--verify-config"){
        try{auto catalog=decode_catalog(read_file(argv[2]),true);auto restored=decode_catalog(encode_catalog(catalog,true),true);require(encode_catalog(restored,true)==encode_catalog(catalog,true),"configuration roundtrip");std::cout<<"Existing configuration format verified; no write performed.\n";return 0;}catch(...){std::cerr<<"Existing configuration could not be migrated safely.\n";return 1;}
    }
    WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 1;
    try{
        if(argc==2&&std::wstring(argv[1])==L"--schedule-notify-test"){
            require(isolated_schedule_dir(),"notification test requires isolated directory");auto store=test_dir()+L"\\CandyWake.devices.json";wchar_t programs[MAX_PATH]{};
            require(SUCCEEDED(SHGetFolderPathW(nullptr,CSIDL_PROGRAMS,nullptr,SHGFP_TYPE_CURRENT,programs)),"user programs folder");
            auto link=std::wstring(programs)+L"\\CandyWake-"+config_key(store)+L".lnk";require(GetFileAttributesW(link.c_str())==INVALID_FILE_ATTRIBUTES,"isolated notification link absent");
            struct Link{std::wstring path;~Link(){DeleteFileW(path.c_str());}} cleanup{link};
            require(enable_schedule_notifications(store),"notification identity registration");Sleep(1000);auto plan=test_plan({new_id()});plan.lastResult="done";plan.sent=1;
            require(notify_schedule_result(store,plan,false),"system notification test submission without banner");
            require(DeleteFileW(link.c_str()),"temporary notification shortcut removed");std::cout<<"PASS native notification setup and silent system submission; test history removed"<<std::endl;WSACleanup();return 0;
        }
        if(argc==2&&std::wstring(argv[1])==L"--schedule-system-test"){int code=actual_system_schedule();WSACleanup();return code;}
        if(argc==4&&std::wstring(argv[1])==L"--scheduled"){
            require(isolated_schedule_dir(),"scheduled test must be isolated");SYSTEMTIME now{};GetLocalTime(&now);int code=run_scheduled(test_dir()+L"\\CandyWake.devices.json",utf8(argv[2]),utf8(argv[3]),now);WSACleanup();return code;
        }
        if(argc==3&&std::wstring(argv[1])==L"--prepare-schedule-fixture"){
            require(isolated_schedule_dir(),"schedule fixture must be isolated");auto store=test_dir()+L"\\CandyWake.devices.json";
            require(GetFileAttributesW(store.c_str())==INVALID_FILE_ATTRIBUTES,"fixture already present");auto d=device();int port=std::stoi(argv[2]);require(port>=1&&port<=65535,"fixture port");d.port=port;Catalog c;c.devices={d};save_catalog_file(store,c);
            SYSTEMTIME now{};GetLocalTime(&now);now.wSecond=now.wMilliseconds=0;auto p=test_plan({d.id},plan_time(now));put_plan(store,p,[](const WakePlan&){});std::cout<<p.id<<" "<<p.revision<<std::endl;WSACleanup();return 0;
        }
        test("schedule civil boundaries, missed window and persistent single claim",[]{
            auto p=test_plan({new_id()},"2026-12-23T23:59:00");SYSTEMTIME t{};
            require(!parse_plan_time("2026-02-29T10:00:00",t)&&parse_plan_time("2028-02-29T10:00:00",t),"Gregorian date validation");
            require(!due_slot(p,test_time("2026-12-23T23:58:59"))&&due_slot(p,test_time("2026-12-24T00:00:00"))==p.start&&!due_slot(p,test_time("2026-12-24T00:00:01")),"bounded late window across midnight");
            p.repeat=Repeat::daily;auto slot=due_slot(p,test_time("2026-12-24T23:59:20"));require(slot&&*slot=="2026-12-24T23:59:00"&&claim_occurrence(p,*slot),"daily claim");
            require(!due_slot(p,test_time("2026-12-24T23:59:30"))&&!claim_occurrence(p,*slot),"same slot never repeats");
            require(due_slot(p,test_time("2026-12-25T23:59:01")).has_value(),"next daily slot");p.repeat=Repeat::weekly;
            require(!due_slot(p,test_time("2026-12-25T23:59:01"))&&due_slot(p,test_time("2026-12-30T23:59:01")).has_value(),"weekly cadence");
            p.enabled=false;require(!due_slot(p,test_time("2026-12-30T23:59:01")),"disabled fail closed");
        });
        test("schedule strict local JSON and device identity resolution",[]{
            auto d=device(),e=device(2),f=device(3);e.enabled=false;f.mode=3;Catalog c;c.devices={d,e,f};
            auto p=test_plan({f.id,new_id(),d.id,e.id});ScheduleBook b;b.plans={p};
            auto bytes=encode_schedules(b);require(encode_schedules(decode_schedules(bytes))==bytes,"roundtrip");
            auto targets=plan_targets(p,c);require(targets.size()==1&&targets[0].id==d.id,"only current enabled UDP IDs");
            auto bad=b;bad.plans.push_back(p);rejects([&]{encode_schedules(bad);});bad=b;bad.plans[0].devices.push_back(d.id);rejects([&]{encode_schedules(bad);});
            auto duplicate=bytes;duplicate.insert(1,"\"version\":1,");rejects([&]{decode_schedules(duplicate);});
            auto overflow=bytes;auto pos=overflow.find("\"repeat\":0");require(pos!=std::string::npos,"fixture repeat");overflow.replace(pos,10,"\"repeat\":4294967296");rejects([&]{decode_schedules(overflow);});
            rejects([]{decode_schedules(std::string(80,'[')+std::string(80,']'));});
        });
        test("schedule failed registration rollback and exclusive task gate",[]{
            ScheduleFixture f{unit_store()};auto p=test_plan({new_id()});unsigned registrations=0;put_plan(f.store,p,[&](const WakePlan&){++registrations;});
            require(!load_schedules(f.store).notify,"reminder default off");set_schedule_notify(f.store,true);require(load_schedules(f.store).notify,"opt-in persisted");set_schedule_notify(f.store,false);
            auto original=read_file(schedule_path(f.store));auto edited=p;edited.name="Edited";edited.revision=new_id();
            rejects([&]{put_plan(f.store,edited,[](const WakePlan&){throw std::runtime_error("registration failed");});});
            require(read_file(schedule_path(f.store))==original,"rollback after rejected registration");
            {TaskGate gate(task_gate_path(f.store));require(bool(gate)&&!TaskGate(task_gate_path(f.store)),"exclusive file gate");rejects([&]{put_plan(f.store,edited,[&](const WakePlan&){++registrations;});});}
            require(registrations==1,"busy did not register");
            rejects([&]{remove_plan(f.store,p.id,[](const WakePlan&){throw std::runtime_error("delete failed");});});require(read_file(schedule_path(f.store))==original,"failed delete preserves plan");
            remove_plan(f.store,p.id,[](const WakePlan&){});require(load_schedules(f.store).plans.empty(),"delete");
        });
        test("schedule registration repair preserves durable revision and claim, no overdue replay",[]{
            ScheduleFixture f{unit_store()};auto p=test_plan({new_id()});p.repeat=Repeat::daily;p.lastSlot=p.start;p.lastResult="done";p.sent=1;
            put_plan(f.store,p,[](const WakePlan&){});auto before=read_file(schedule_path(f.store));unsigned calls=0;
            auto verify=[&](const WakePlan& value){++calls;require(value.id==p.id&&value.revision==p.revision&&value.lastSlot==p.lastSlot&&value.sent==1,"same durable plan");};
            repair_plan(f.store,p.id,test_time("2026-12-24T09:59:00"),verify);
            require(calls==1&&read_file(schedule_path(f.store))==before,"repair is registration only");
            rejects([&]{repair_plan(f.store,p.id,test_time("2026-12-24T10:00:30"),verify);});
            {TaskGate gate(task_gate_path(f.store));require(bool(gate),"busy gate");rejects([&]{repair_plan(f.store,p.id,test_time("2026-12-24T10:03:00"),verify);});}
            rejects([&]{repair_plan(f.store,p.id,test_time("2026-12-24T10:03:00"),[](const WakePlan&){throw std::runtime_error("unavailable scheduler");});});
            require(calls==1&&read_file(schedule_path(f.store))==before,"failed repair cannot change state");
            auto once=test_plan({new_id()});put_plan(f.store,once,[](const WakePlan&){});rejects([&]{repair_plan(f.store,once.id,test_time("2026-12-24T09:59:00"),verify);});
        });
        test("unconfirmed schedule result view preserves durable claim and active gate",[]{
            ScheduleFixture f{unit_store()};auto p=test_plan({new_id()});require(claim_occurrence(p,p.start),"durable claim");put_plan(f.store,p,[](const WakePlan&){});
            auto before=read_file(schedule_path(f.store));bool idle=false;
            {TaskGate gate(task_gate_path(f.store));require(bool(gate),"task gate");auto b=load_schedules_for_view(f.store,idle);require(!idle&&b.plans[0].lastResult=="running","active result not misclassified");}
            auto b=load_schedules_for_view(f.store,idle);require(idle&&b.plans[0].lastResult=="running"&&b.plans[0].lastSlot==p.start,"unconfirmed result view only");
            require(read_file(schedule_path(f.store))==before&&!due_slot(b.plans[0],test_time(p.start)),"claim preserved, no replay");
        });
        test("schedule failed claim notes error without emitting or overwriting source data",[]{
            ScheduleFixture f{unit_store()};Catalog c;c.devices={device()};c.wakePreferences.logLimitMiB=1;save_catalog_file(f.store,c);
            auto p=test_plan({c.devices[0].id});save_file(schedule_path(f.store),"broken fixture");
            require(run_scheduled(f.store,p.id,p.revision,test_time("2026-12-23T10:00:00"))==3,"failed claim");
            require(read_file(schedule_path(f.store))=="broken fixture","source untouched");
            require(read_file(f.store+L".tasks.log").find("claim_failed")!=std::string::npos,"bounded diagnostic");
        });
        test("final schedule commit failure preserves claim, logs uncertainty and never replays",[]{
            ScheduleFixture f{unit_store()};Socket rx;auto port=bind_loopback(rx,3500);auto d=device(),e=device(2);d.port=e.port=port;
            Catalog c;c.devices={d,e};save_catalog_file(f.store,c);auto p=test_plan({d.id,e.id});p.preferences.split=true;p.preferences.batchSize=1;p.preferences.pauseSeconds=2;put_plan(f.store,p,[](const WakePlan&){});
            auto now=test_time(p.start);auto done=std::async(std::launch::async,[&]{return run_scheduled(f.store,p.id,p.revision,now);});
            require(read_magic(rx.h)==parse_mac(d.mac),"first packet before result commit");
            // Deny replacement of the already-claimed schedule only during final persistence.
            HANDLE h=CreateFileW(schedule_path(f.store).c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
            require(h!=INVALID_HANDLE_VALUE,"lock schedule file");
            struct Close{HANDLE h;~Close(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}} hold{h};
            require(read_magic(rx.h)==parse_mac(e.mac),"second packet delivered");
            require(done.get()==3,"final result persistence failure");CloseHandle(hold.h);hold.h=INVALID_HANDLE_VALUE;
            bool idle=false;auto b=load_schedules_for_view(f.store,idle);require(idle&&b.plans[0].lastSlot==p.start&&b.plans[0].lastResult=="running","claim durable, outcome unconfirmed");
            require(read_file(f.store+L".tasks.log").find("result_not_saved")!=std::string::npos,"diagnostic retained");
            require(run_scheduled(f.store,p.id,p.revision,now)==0&&!read_magic(rx.h),"never replay after final save failure");
        });
        test("schedule loopback exact targets, duplicate, disabled, busy and wrong revision",[]{
            ScheduleFixture f{unit_store()};Socket rx;auto port=bind_loopback(rx);auto d=device(),e=device(2),disabled=device(3);d.port=e.port=disabled.port=port;disabled.enabled=false;
            Catalog c;c.devices={d,e,disabled};save_catalog_file(f.store,c);auto p=test_plan({e.id,disabled.id,d.id,new_id()});put_plan(f.store,p,[](const WakePlan&){});
            auto now=test_time(p.start);require(run_scheduled(f.store,p.id,new_id(),now)==0&&!read_magic(rx.h),"wrong revision no traffic");
            require(run_scheduled(f.store,p.id,p.revision,now)==0,"scheduled send");
            auto one=read_magic(rx.h),two=read_magic(rx.h);require(one==parse_mac(e.mac)&&two==parse_mac(d.mac),"exact send and configured order");require(!read_magic(rx.h),"no extra");
            auto book=load_schedules(f.store);require(book.plans[0].sent==2&&book.plans[0].skipped==2&&book.plans[0].lastResult=="done","completion persisted");
            require(run_scheduled(f.store,p.id,p.revision,now)==0&&!read_magic(rx.h),"duplicate claim no send");
            auto busy=test_plan({d.id});put_plan(f.store,busy,[](const WakePlan&){});{TaskGate gate(task_gate_path(f.store));require(bool(gate)&&run_scheduled(f.store,busy.id,busy.revision,now)==2,"busy skips");}
            require(run_scheduled(f.store,busy.id,busy.revision,now)==0&&!read_magic(rx.h),"busy occurrence not replayed");
            auto missed=test_plan({d.id});put_plan(f.store,missed,[](const WakePlan&){});require(run_scheduled(f.store,missed.id,missed.revision,test_time("2026-12-23T10:01:01"))==0&&!read_magic(rx.h),"expired no packet");
        });
        test("magic 102 bytes",[]{auto m=parse_mac("02-12-34-56-78-9a");auto p=magic(m);require(p.size()==102,"length");for(size_t i=0;i<6;++i)require(p[i]==255,"header");for(size_t i=6;i<p.size();++i)require(p[i]==m[(i-6)%6],"MAC repeated");});
        test("MAC validation",[]{require(mac_text(parse_mac("02123456789a"))=="02:12:34:56:78:9A","normalize");for(auto s:{"00:00:00:00:00:00","FF:FF:FF:FF:FF:FF","01:00:00:00:00:01","02:12-34:56:78:9A","broken"})rejects([&]{parse_mac(s);});});
        test("IPv4 validation",[]{uint32_t ip;require(parse_ipv4("192.168.1.255",ip)&&ipv4_text(ip)=="192.168.1.255","parse");for(auto s:{"1.2.3","1.2.3.256","1.2.3.04","1.2.3.4.5","1.2.3.-1"})require(!parse_ipv4(s,ip),"bad IP");});
        test("JSON UTF8 and platform parameters",[]{auto d=device();d.group="研发";d.tags={"标签","A"};d.mode=3;d.sshText={{"routerHost","example.test"},{"ethInterface","br-lan"},{"merlinInterface","br0"},{"vyosInterface","eth0"},{"wolTargetBroadcast","192.168.2.255"},{"ubuntuTargetBroadcast","192.168.3.255"}};d.sshInt={{"sshPort",2222},{"sshAuthMethod",7},{"sshWakeMethod",5},{"wolUdpPort",7},{"ubuntuUdpPort",9}};d.alternateHosts={"2001:db8::1","backup.test"};auto text=encode({d});auto out=decode(text);require(encode(out)==text,"round trip");require(out[0].mode==3&&out[0].tags==d.tags,"metadata");});
        test("schema rejection and secrets not exported",[]{auto d=device();auto text=encode({d});auto pos=text.find("\"macAddress\"");text.insert(pos,"\"password\": \"SECRET\", ");require(encode(decode(text)).find("SECRET")==std::string::npos,"no credentials");rejects([]{decode("{\"format\":\"ltd.aibit.candywake.devices\",\"version\":2,\"devices\":[]}");});rejects([]{decode("{\"format\":\"ltd.aibit.candywake.devices\",\"version\":1,\"version\":2,\"devices\":[]}");});rejects([]{decode(std::string(80,'[')+std::string(80,']'));});});
        test("ID duplicates and merge conflicts",[]{auto d=device(),e=device(2);std::vector<Device> ds{d};auto m=merge_devices(ds,{d,e});require(m.added==1&&m.skipped==1&&ds.size()==2,"add+skip");d.name="different";m=merge_devices(ds,{d});require(m.conflicts==1&&ds[0].name!="different","no overwrite");rejects([&]{encode({d,d});});});
        test("atomic local save and Unicode",[]{auto d=device();auto file=L"cw-test-"+wide(new_id())+L".json";save_file(file,encode({d}));require(decode(read_file(file))[0].name==d.name,"read");d.name="更新";save_file(file,encode({d}));require(decode(read_file(file))[0].name==d.name,"replace");DeleteFileW(file.c_str());});
        test("previous valid backup, corruption and explicit recovery",[]{
            auto file=L"cw-backup-"+wide(new_id())+L".json";Catalog c;c.devices={device()};save_catalog_file(file,c);auto before=read_file(file);
            c.devices[0].name="changed";save_catalog_file(file,c);require(read_file(file+L".bak")==before,"previous valid");
            c.selected.insert(c.devices[0].id);save_catalog_file(file,c,false);require(read_file(file+L".bak")==before,"selection does not rotate");
            save_file(file,"invalid fixture");rejects([&]{save_catalog_file(file,c);});require(read_file(file)=="invalid fixture"&&read_file(file+L".bak")==before,"bad primary cannot overwrite backup");
            auto recovered=restore_catalog_backup(file);require(recovered.devices[0].name!="changed"&&read_file(file)==before,"explicit restore");
            WIN32_FIND_DATAW data{};auto h=FindFirstFileW((file+L".recovery-*").c_str(),&data);require(h!=INVALID_HANDLE_VALUE,"original preserved");std::wstring preserved=data.cFileName;FindClose(h);require(read_file(preserved)=="invalid fixture","damaged bytes intact");DeleteFileW(preserved.c_str());DeleteFileW(file.c_str());DeleteFileW((file+L".bak").c_str());
        });
        test("missing primary never rotates orphan backup; explicit recovery only",[]{
            ScheduleFixture f{unit_store()};Catalog c;c.devices={device()};require(!missing_catalog_with_backup(f.store),"fresh start");
            save_catalog_file(f.store,c);auto old=read_file(f.store+L".bak");require(DeleteFileW(f.store.c_str())!=0,"simulate missing primary");
            require(missing_catalog_with_backup(f.store),"orphan detected");Catalog empty;
            rejects([&]{save_catalog_file(f.store,empty);});rejects([&]{save_catalog_file(f.store,empty,false);});
            require(missing_catalog_with_backup(f.store)&&read_file(f.store+L".bak")==old,"no silent creation or rotation");
            auto restored=restore_catalog_backup(f.store);require(restored.devices.size()==1&&read_file(f.store)==old&&!missing_catalog_with_backup(f.store),"explicit restore");
            require(DeleteFileW(f.store.c_str())!=0,"remove fixture primary");save_file(f.store+L".bak","broken");
            rejects([&]{restore_catalog_backup(f.store);});rejects([&]{save_catalog_file(f.store,empty);});require(read_file(f.store+L".bak")=="broken","also preserve malformed orphan");
        });
        test("import active target validation; legacy and portable unsupported data preserved",[]{
            Catalog dst,source;dst.devices={device()};auto baseline=encode_catalog(dst,true);auto d=device(2);
            for(auto value:{"224.0.0.1","0.0.0.0","255.255.255.255","1.2.3.999"}){
                d.unicast=value;source.devices={d};require(target_support(d)==TargetSupport::invalid,"invalid active unicast");
                // Existing data remains readable/editable; only new import rejects the invalid target.
                auto legacy=decode_catalog(encode_catalog(source,true),true);require(legacy.devices[0].unicast==value,"legacy untouched");
                rejects([&]{merge_catalog(dst,source);});require(encode_catalog(dst,true)==baseline,"atomic import rejection");
            }
            d.useUnicast=false;d.broadcast="224.0.0.1";source.devices={d};rejects([&]{merge_catalog(dst,source);});
            require(encode_catalog(dst,true)==baseline,"invalid broadcast atomic");
            d.broadcast="255.255.255.255";d.unicast="224.0.0.1";source.devices={d};require(target_support(d)==TargetSupport::valid&&merge_catalog(dst,source).added==1,"inactive field preserved");
            auto host=device(3);host.unicast="example.test";auto ipv6=device(4);ipv6.unicast="2001:db8::1";auto ssh=device(5);ssh.mode=3;source.devices={host,ipv6,ssh};
            require(target_support(host)==TargetSupport::unsupported&&target_support(ipv6)==TargetSupport::unsupported&&target_support(ssh)==TargetSupport::unsupported&&merge_catalog(dst,source).added==3,"unsupported portable configurations preserved");
        });
        test("duplicate MAC warning counts only newly introduced repeats",[]{
            Catalog a;a.devices={device()};auto b=a;auto d=a.devices[0];d.id=new_id();b.devices.push_back(d);require(extra_duplicate_macs(a,b)==1&&extra_duplicate_macs(b,b)==0,"duplicate warning");
            normalize(b);require(b.devices.size()==2&&b.devices[0].id!=b.devices[1].id,"separate UUIDs");
        });
        test("local-only adapter preference and bounded task log",[]{
            Catalog c;c.wakePreferences.adapterId="fixture-adapter";c.wakePreferences.sourceIp="192.168.1.12";
            auto local=decode_catalog(encode_catalog(c,true),true);require(local.wakePreferences==c.wakePreferences,"adapter roundtrip");require(decode_catalog(encode_catalog(c,true),false).wakePreferences.adapterId.empty(),"foreign preference ignored");
            auto file=L"cw-log-"+wide(new_id())+L".txt";save_file(file,std::string(static_cast<size_t>(TaskLog::cap+1),'x'));
            {TaskLog log(file);auto d=device();d.mode=3;d.sshText["routerHost"]="SECRET";log.line(wake_log_row(d,{WakeState::unsupported,0}));log.flush();require(log.good(),"bounded log");}
            auto bytes=read_file(file);require(bytes.size()<1024&&bytes.find("SECRET")==std::string::npos&&bytes.find("unsupported")!=std::string::npos,"rotated and no SSH data");DeleteFileW(file.c_str());
        });
        test("Chinese log presentation preserves raw fields and unknown records",[]{
            const std::string raw="2026-12-24T01:02:03.004Z v0.10.6 wake id=test selected=3 gap_floor=15 source=auto split=1 batch=20 wait_s=30\n"
              "device=id mac=02:01:02:03:04:05 target=192.168.1.255 port=9 result=submitted error=0\npace_ms=25 cpu=-1\n"
              "2026-12-24T01:02:04.004Z end active_ms=1000 submitted=2 state=cancelled\n"
              "2026-12-24T01:02:05.004Z v0.10.6 scan id=test range=192.168.1.1-192.168.1.254\n"
              "2026-12-24T01:02:06.004Z end elapsed_ms=1000 processed=254 found=10 state=complete\n"
              "2026-12-24T01:02:07.004Z schedule id=plan slot=2026-12-24T09:00:00 selected=2\n"
              "2026-12-24T01:02:08.004Z schedule end sent=1 failed=0 skipped=1 future=value\n"
              "2026-12-24T01:02:09.004Z schedule error id=plan slot=2026-12-24T09:00:00 sent=0 failed=1\n"
              "[older log entries removed at configured limit]\nunknown line error=0\n";
            auto shown=task_log_display(raw);auto has=[&](const wchar_t* part){return shown.find(part)!=std::wstring::npos;};
            require(has(L"批量唤醒")&&has(L"发送网卡IP：系统自动")&&has(L"分批：启用")&&has(L"目标地址：192.168.1.255")&&has(L"发送结果：已提交")&&has(L"错误码：0"),"wake translation");
            require(has(L"CPU(%)：未知")&&has(L"任务状态：已取消")&&has(L"网段扫描")&&has(L"发现设备：10")&&has(L"定时唤醒 结束")&&has(L"计划时间：2026-12-24T09:00:00")&&has(L"定时唤醒 异常")&&has(L"较旧日志已清理"),"scan, schedule and rotation translation");
            require(has(L"future=value")&&has(L"unknown line error=0")&&has(L"2026-12-24T01:02:03.004Z")&&task_log_display(raw,false)==wide(raw)&&task_log_display("").empty(),"raw fallback and timestamp unchanged");
        });
        test("configurable log capacity, rotation and bounded viewer",[]{
            Catalog c;c.wakePreferences.logLimitMiB=1;require(decode_catalog(encode_catalog(c,true),true).wakePreferences.logLimitMiB==1,"local limit");
            require(decode_catalog(encode_catalog(c,true),false).wakePreferences.logLimitMiB==8,"ignore imported limit");
            c.wakePreferences.logLimitMiB=3;rejects([&]{encode_catalog(c,true);});
            auto file=L"cw-log-limit-"+wide(new_id())+L".txt";require(preview_log(file).totalBytes==0,"empty viewer");
            {TaskLog log(file,1);for(int i=0;i<1600;++i)log.line("line "+std::to_string(i)+" "+std::string(900,'x'));log.flush();require(log.good(),"rolling writes");}
            auto p=preview_log(file);require(p.totalBytes<=1024*1024&&p.totalBytes>0&&p.text.size()<=256*1024,"bounded cap and viewer");require(p.text.find("line 1599 ")!=std::string::npos&&p.text.find("line 0 ")==std::string::npos,"newest retained");
            auto bytes=read_file(file);require(bytes.find("older log entries removed")!=std::string::npos,"rotation marker");
            std::string older;for(int i=0;i<2000;++i)older+="old "+std::to_string(i)+" "+std::string(600,'x')+"\n";save_file(file,older);
            {TaskLog trim(file,1);require(trim.good(),"smaller cap immediate");}
            p=preview_log(file);require(p.totalBytes<=1024*1024&&p.text.find("old 1999 ")!=std::string::npos,"trim keeps latest");DeleteFileW(file.c_str());
        });
        test("full log export uses bounded validated file handle",[]{
            auto file=L"cw-export-"+wide(new_id())+L".txt";auto link=file+L".link";auto content=std::string(300*1024,'x')+"\n";
            save_file(file,content);require(read_log_for_export(file)==content,"full raw log");
            {TaskLog writer(file,1);require(writer.good(),"writer open");rejects([&]{read_log_for_export(file);});}
            if(CreateHardLinkW(link.c_str(),file.c_str(),nullptr)){rejects([&]{read_log_for_export(link);});rejects([&]{read_log_for_export(file);});DeleteFileW(link.c_str());}
            DeleteFileW(file.c_str());rejects([&]{read_log_for_export(file);});
            require(CreateDirectoryW(file.c_str(),nullptr)!=FALSE,"directory fixture");rejects([&]{read_log_for_export(file);});RemoveDirectoryW(file.c_str());
        });
        test("scan cached evidence and active verification only for discovered MAC",[]{
            Adapter a{L"fixture",0xc0a80101,29};auto range=scan_range(a,"192.168.1.0/29");std::atomic_bool stop{false};std::atomic_uint checked{0};ScanOptions o;o.verifyOnline=true;o.processors=4;
            unsigned snapshots=0;
            o.cacheSnapshot=[&](const Adapter& adapter,ScanRange r){++snapshots;require(adapter.ip==a.ip&&r.first==range.first&&r.last==range.last,"snapshot scope");return ArpCache{{0xc0a80102,{2,0,0,0,0,2}},{0xc0a80104,{2,1,2,3,4,5}},{0xc0a80105,{2,0,0,0,0,5}},{0xc0a80106,{1,0,0,0,0,6}},{a.ip,{2,0,0,0,0,1}},{0xc0a80107,{2,0,0,0,0,7}}};};
            o.online=[&](uint32_t ip){++checked;return ip==0xc0a80103;};auto rows=scan(a,range,stop,{},[&](uint32_t ip,uint32_t,Mac& m){require(snapshots==1&&ip!=a.ip,"snapshot precedes probes, self excluded");if(ip>=0xc0a80102&&ip<=0xc0a80104){m={2,0,0,0,0,static_cast<uint8_t>(ip)};return true;}return false;},{},o);
            require(snapshots==1&&rows.size()==4&&checked==3,"one snapshot, only successful ARP hits actively verified");
            require(rows[0].cache==CacheEvidence::present&&!rows[0].replied&&rows[1].cache==CacheEvidence::absent&&rows[1].replied&&rows[2].cache==CacheEvidence::changed&&rows[2].mac==parse_mac("02:00:00:00:00:04"),"fresh result wins");
            require(rows[3].cache==CacheEvidence::cachedOnly&&!rows[3].replied&&rows[3].mac==parse_mac("02:00:00:00:00:05"),"unresponsive valid cache retained");
            o.cacheSnapshot=[](const Adapter&,ScanRange)->std::optional<ArpCache>{return std::nullopt;};
            rows=scan(a,range,stop,{},[](uint32_t ip,uint32_t,Mac& m){m={2,0,0,0,0,2};return ip==0xc0a80102;},{},o);
            require(rows.size()==1&&rows[0].cache==CacheEvidence::unknown,"cache API failure does not prevent active scan");
            require(echo_ipv4_from(INADDR_LOOPBACK,INADDR_LOOPBACK)==ProbeState::replied,"selected source ICMP loopback");
        });
        test("IPv6 neighbor snapshot augments scan without inventing IPv4",[]{
            Adapter a{L"fixture",0xc0a80101,29};auto range=scan_range(a,"192.168.1.0/29");std::atomic_bool stop{false};ScanOptions o;o.includeIpv6=true;
            auto shared=parse_mac("02:00:00:00:00:02"),only=parse_mac("02:00:00:00:00:03");unsigned snapshots=0,found=0;
            o.ipv6Snapshot=[&](const Adapter& selected){require(selected.ip==a.ip,"scope");++snapshots;return Ipv6Neighbors{{shared,"fe80::2%5"},{only,"fe80::3%5"},{Mac{},"fe80::4%5"}};};
            auto rows=scan(a,range,stop,{},[&](uint32_t ip,uint32_t,Mac& m){require(snapshots==1,"snapshot before probe");m=shared;return ip==0xc0a80102;},[&](const ScanHit&){++found;},o);
            require(snapshots==1&&rows.size()==2&&found==2&&rows[0].ip==0xc0a80102&&rows[0].ipv6=="fe80::2%5"&&rows[1].ip==0&&rows[1].mac==only&&!rows[1].replied,"merge by MAC, no invented address");
            snapshots=0;rows=scan(a,range,stop,{},[&](uint32_t,uint32_t,Mac&){stop=true;return false;},{},o);
            require(rows.empty()&&snapshots==1,"cancel does not append unconfirmed extras");
        });
        test("cached-only fallback is not fabricated after cancellation",[]{
            Adapter a{L"fixture",0xc0a80101,30};auto r=scan_range(a,"192.168.1.0/30");std::atomic_bool stop{false};ScanOptions o;o.verifyOnline=true;
            o.cacheSnapshot=[](const Adapter&,ScanRange){return ArpCache{{0xc0a80102,{2,1,2,3,4,5}}};};
            o.online=[](uint32_t){throw std::runtime_error("unexpected echo for cache-only entry");return false;};
            auto rows=scan(a,r,stop,{},[&](uint32_t,uint32_t,Mac&){stop=true;return false;},{},o);
            require(rows.empty(),"cancelled in-flight probe must not invent a result");
            stop=false;rows=scan(a,r,stop,{},[](uint32_t,uint32_t,Mac& m){m={0,0,0,0,0,0};return true;},{},o);
            require(rows.size()==1&&rows[0].cache==CacheEvidence::cachedOnly,"invalid active MAC falls back to valid cached MAC");
        });
        test("temporary magic packet listener validates, drops and releases",[]{
            PacketListener listener;auto port=listener.open(0,INADDR_LOOPBACK);require(port!=0,"ephemeral port");PacketListener conflicting;rejects([&]{conflicting.open(port,INADDR_LOOPBACK);});
            Socket sender;sender.h=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);require(sender.h!=INVALID_SOCKET,"sender");
            sockaddr_in target{};target.sin_family=AF_INET;target.sin_addr.s_addr=htonl(INADDR_LOOPBACK);target.sin_port=htons(port);
            auto mac=parse_mac("02:03:04:05:06:07");auto packet=magic(mac);auto invalid=packet;invalid[25]^=1;
            require(decode_magic(packet.data(),packet.size())==mac&&!decode_magic(invalid.data(),invalid.size()),"valid and invalid");
            std::array<uint8_t,108> secure{};std::copy(packet.begin(),packet.end(),secure.begin());std::fill(secure.begin()+102,secure.end(),uint8_t{42});
            std::array<uint8_t,512> oversized{};
            auto send=[&](const auto& data){require(sendto(sender.h,reinterpret_cast<const char*>(data.data()),static_cast<int>(data.size()),0,reinterpret_cast<sockaddr*>(&target),sizeof target)==static_cast<int>(data.size()),"send");};
            send(packet);send(invalid);send(secure);send(oversized);unsigned valid=0,discarded=0;std::set<unsigned> lengths;auto deadline=GetTickCount64()+2000;DetectedPacket p;
            while(valid+discarded<4&&GetTickCount64()<deadline){int r=listener.receive(p);if(r==1){++valid;require(p.source==INADDR_LOOPBACK&&p.sourcePort&&p.mac==mac,"metadata");lengths.insert(p.length);}else if(r==2)++discarded;else if(r==0)Sleep(5);else throw std::runtime_error("receive error");}
            require(valid==2&&discarded==2&&lengths==std::set<unsigned>{102,108},"filter");
            u_long pending=0;require(!ioctlsocket(sender.h,FIONREAD,&pending)&&!pending,"no reply");listener.close();require(listener.socket()==INVALID_SOCKET&&conflicting.open(port,INADDR_LOOPBACK)==port,"port released");
        });
        test("bounded scan subnet",[]{Adapter a{L"fake",0xc0a80103,24};auto r=scan_range(a,"192.168.1.0/24");require(r.first==0xc0a80101&&r.last==0xc0a801fe&&r.broadcast==0xc0a801ff,"range");rejects([&]{scan_range(a,"192.168.2.0/24");});rejects([&]{scan_range(a,"0.0.0.0/0");});rejects([&]{scan_range(a,"192.168.1.0/19");});});
        test("ARP fixture reports only replies and excludes self",[]{Adapter a{L"fake",0xc0a80103,24};auto r=scan_range(a,"192.168.1.0/29");std::atomic_bool cancel{false};std::atomic_int calls{0};auto list=scan(a,r,cancel,{},[&](uint32_t ip,uint32_t src,Mac& m){require(src==a.ip&&ip!=a.ip,"source");++calls;if(ip==0xc0a80102){m=parse_mac("02:12:34:56:78:9A");return true;}return false;});require(list.size()==1&&list[0].ip==0xc0a80102&&calls==6,"only response");cancel=true;require(scan(a,r,cancel,{},[&](uint32_t,uint32_t,Mac&){++calls;return true;}).empty()&&calls==6,"cancel before work");});
        test("UDP loopback exact 1000 payloads, no duplicates",[]{
            Socket recv;recv.h=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);require(recv.h!=INVALID_SOCKET,"socket");
            int timeout=2000;setsockopt(recv.h,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof timeout);
            int buffer=512*1024;setsockopt(recv.h,SOL_SOCKET,SO_RCVBUF,reinterpret_cast<char*>(&buffer),sizeof buffer);
            sockaddr_in endpoint{};endpoint.sin_family=AF_INET;endpoint.sin_addr.s_addr=htonl(INADDR_LOOPBACK);require(bind(recv.h,reinterpret_cast<sockaddr*>(&endpoint),sizeof endpoint)==0,"bind");
            int size=sizeof endpoint;require(getsockname(recv.h,reinterpret_cast<sockaddr*>(&endpoint),&size)==0,"port");
            std::vector<Device> ds;for(int i=0;i<1000;++i){auto d=device();Mac m{2,0,0,0,static_cast<uint8_t>(i>>8),static_cast<uint8_t>(i)};d.mac=mac_text(m);d.port=ntohs(endpoint.sin_port);ds.push_back(d);}
            std::set<int> got;bool readerOk=true;unsigned sourcePort=0;
            std::thread reader([&]{for(int i=0;i<1000;++i){std::array<uint8_t,102> p{};sockaddr_in source{};int sourceSize=sizeof source;int n=recvfrom(recv.h,reinterpret_cast<char*>(p.data()),static_cast<int>(p.size()),0,reinterpret_cast<sockaddr*>(&source),&sourceSize);if(!sourcePort)sourcePort=ntohs(source.sin_port);if(n!=102||ntohs(source.sin_port)!=sourcePort){readerOk=false;break;}Mac m{2,0,0,0,p[10],p[11]};int id=(p[10]<<8)|p[11];if(p!=magic(m)||id>=1000||!got.insert(id).second){readerOk=false;break;}}});
            std::atomic_bool stop{false};std::vector<WakeResult> results;auto start=std::chrono::steady_clock::now();try{results=wake(ds,Speed::high,stop,{});}catch(...){reader.join();throw;}reader.join();
            require(std::all_of(results.begin(),results.end(),[](auto r){return r.state==WakeState::submitted;}),"submitted");require(readerOk&&got.size()==1000&&sourcePort>0,"packet loss/wrong/duplicate/socket reuse");require(std::chrono::steady_clock::now()-start>=std::chrono::milliseconds(999*wake_gap(Speed::high)),"hard interval floor");
            std::cout<<"  UDP elapsed "<<std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count()<<" ms\n";
        });
        test("cancellation stops undispatched UDP targets",[]{
            Socket recv;recv.h=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);require(recv.h!=INVALID_SOCKET,"socket");
            sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);require(bind(recv.h,reinterpret_cast<sockaddr*>(&addr),sizeof addr)==0,"bind");int len=sizeof addr;require(getsockname(recv.h,reinterpret_cast<sockaddr*>(&addr),&len)==0,"port");
            int timeout=150;setsockopt(recv.h,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof timeout);
            std::vector<Device> ds;for(int i=0;i<80;++i){auto d=device();d.port=ntohs(addr.sin_port);d.mac=mac_text(Mac{2,1,0,0,0,static_cast<uint8_t>(i)});ds.push_back(d);}
            std::atomic_bool stop{false};auto result=wake(ds,Speed::low,stop,[&](size_t done,size_t){if(done>=16)stop=true;});
            require(std::count_if(result.begin(),result.end(),[](auto r){return r.state==WakeState::submitted;})==16,"exact admitted count");
            require(std::count_if(result.begin(),result.end(),[](auto r){return r.state==WakeState::cancelled;})==64,"remaining cancelled");
            int n=0;std::array<uint8_t,102> packet{};while(recvfrom(recv.h,reinterpret_cast<char*>(packet.data()),static_cast<int>(packet.size()),0,nullptr,nullptr)==102)++n;require(n==16,"no extra sends after cancellation");
        });
        test("wake preferences local only and strict bounds",[]{
            Catalog c;c.devices={device()};c.wakePreferences={true,true,12,55};
            auto local=decode_catalog(encode_catalog(c,true),true);require(local.wakePreferences==c.wakePreferences,"local roundtrip");
            require(decode_catalog(encode_catalog(c,true),false).wakePreferences==WakePreferences{},"ignore imported preferences");
            require(encode_catalog(c,false).find("localWakePreferences")==std::string::npos,"no export preferences");
            Catalog incoming;incoming.wakePreferences={true,true,1,1};merge_catalog(c,incoming);require(c.wakePreferences==local.wakePreferences,"merge preserves local");
            c.wakePreferences.batchSize=0;rejects([&]{encode_catalog(c,true);});require(estimated_wake_ms(100,Speed::normal,{true,false,10,30})==272250,"batch estimate");
        });
        test("adaptive UDP floors and tier CPU thresholds",[]{
            require(wake_gap(Speed::low)==50&&wake_gap(Speed::normal)==25&&wake_gap(Speed::high)==15,"gap floors");
            for(auto speed:{Speed::low,Speed::normal,Speed::high}){
                WakeControl c(speed);int threshold=speed==Speed::low?50:speed==Speed::normal?70:85;
                c.observe(threshold-1);c.observe(threshold-1);require(c.gap()==c.baseGap,"below threshold");
                c.observe(threshold);require(c.gap()==c.baseGap,"one sample");c.observe(threshold);require(c.gap()==2*c.baseGap,"throttled");
                c.observe(95);require(c.gap()==4*c.baseGap,"immediate emergency");for(int i=0;i<20;++i)c.observe(99);require(c.gap()==8*c.baseGap,"bounded slowdown");
                for(int i=0;i<30;++i)c.observe(20);require(c.gap()==c.baseGap,"recover never below floor");
            }
        });
        test("UDP split waits between batches only, exact once",[]{
            Socket recv;recv.h=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);require(recv.h!=INVALID_SOCKET,"socket");
            sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);require(bind(recv.h,reinterpret_cast<sockaddr*>(&addr),sizeof addr)==0,"bind");int len=sizeof addr;require(getsockname(recv.h,reinterpret_cast<sockaddr*>(&addr),&len)==0,"port");
            int timeout=3000;setsockopt(recv.h,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof timeout);
            std::vector<Device> ds;for(int i=0;i<6;++i){auto d=device(i+1);d.port=ntohs(addr.sin_port);d.mac=mac_text(Mac{2,1,0,0,0,static_cast<uint8_t>(i)});ds.push_back(d);}
            ds[2].enabled=false;ds[5].mode=3;WakeOptions options;options.preferences={true,false,2,1};options.sampleMillis=0;unsigned samples=0;options.cpu=[&](){return samples++<2?95:20;};
            unsigned waits=0,lastWait=0,maxGap=0;options.telemetry=[&](unsigned gap,int,unsigned wait,size_t){require(gap>=15,"floor");maxGap=std::max(maxGap,gap);if(wait&&!lastWait)++waits;lastWait=wait;};
            using Clock=std::chrono::steady_clock;std::vector<Clock::time_point> received;std::vector<int> ids;bool readerOk=true;std::thread reader([&]{for(int i=0;i<4;++i){std::array<uint8_t,102> packet{};if(recvfrom(recv.h,reinterpret_cast<char*>(packet.data()),102,0,nullptr,nullptr)!=102){readerOk=false;break;}ids.push_back(packet[11]);received.push_back(Clock::now());}});
            std::atomic_bool stop{false};std::vector<WakeResult> result;try{result=wake(ds,Speed::high,stop,{},options);}catch(...){reader.join();throw;}reader.join();
            require(readerOk&&ids==std::vector<int>{0,1,3,4},"ordered, disabled skipped");
            require(received[2]-received[1]>=std::chrono::milliseconds(950)&&waits==1&&lastWait==0&&maxGap>15,"exact interbatch wait, no trailing wait, actual CPU throttle");
            require(result[2].state==WakeState::disabled&&result[5].state==WakeState::unsupported,"nonwake results");
        });
        test("UDP cancellation interrupts 30-second batch wait",[]{
            Socket recv;recv.h=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);require(recv.h!=INVALID_SOCKET,"socket");
            sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);require(bind(recv.h,reinterpret_cast<sockaddr*>(&addr),sizeof addr)==0,"bind");int len=sizeof addr;require(getsockname(recv.h,reinterpret_cast<sockaddr*>(&addr),&len)==0,"port");
            struct Event{HANDLE h=CreateEventW(nullptr,TRUE,FALSE,nullptr);~Event(){if(h)CloseHandle(h);}} event;require(event.h!=nullptr,"event");
            auto d=device();d.port=ntohs(addr.sin_port);std::atomic_bool stop{false};WakeOptions o;o.preferences={true,false,1,30};o.cancelEvent=event.h;
            std::atomic_bool waiting{false};o.telemetry=[&](unsigned,int,unsigned wait,size_t){if(wait)waiting=true;};
            auto start=std::chrono::steady_clock::now();std::thread canceller([&]{while(!waiting&&std::chrono::steady_clock::now()-start<std::chrono::seconds(2))Sleep(5);Sleep(50);stop=true;SetEvent(event.h);});
            std::vector<WakeResult> out;try{out=wake({d,d,d},Speed::high,stop,{},o);}catch(...){stop=true;SetEvent(event.h);canceller.join();throw;}canceller.join();
            require(waiting&&std::chrono::steady_clock::now()-start<std::chrono::seconds(3),"interruptible wait");
            require(out[0].state==WakeState::submitted&&out[1].state==WakeState::cancelled&&out[2].state==WakeState::cancelled,"no later sends");
        });
        test("explicit socket binding succeeds on loopback, invalid source fails closed",[]{
            Socket recv;recv.h=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);require(recv.h!=INVALID_SOCKET,"socket");sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);require(bind(recv.h,reinterpret_cast<sockaddr*>(&addr),sizeof addr)==0,"bind");
            int len=sizeof addr;require(getsockname(recv.h,reinterpret_cast<sockaddr*>(&addr),&len)==0,"port");DWORD idx=0;require(GetBestInterface(htonl(INADDR_LOOPBACK),&idx)==NO_ERROR&&idx,"loopback interface");
            auto d=device();d.port=ntohs(addr.sin_port);WakeOptions o;o.bindIp=INADDR_LOOPBACK;o.interfaceIndex=idx;std::atomic_bool stop{false};
            auto r=wake({d},Speed::high,stop,{},o);require(r[0].state==WakeState::submitted,"explicit bind success");std::array<uint8_t,102> packet{};sockaddr_in sender{};len=sizeof sender;int timeout=500;setsockopt(recv.h,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof timeout);
            require(recvfrom(recv.h,reinterpret_cast<char*>(packet.data()),102,0,reinterpret_cast<sockaddr*>(&sender),&len)==102&&sender.sin_addr.s_addr==htonl(INADDR_LOOPBACK),"bound source");
            o.bindIp=0xc0000201; r=wake({d},Speed::high,stop,{},o);require(r[0].state==WakeState::failed,"invalid source fails");u_long pending=0;require(!ioctlsocket(recv.h,FIONREAD,&pending)&&!pending,"no fallback packet");
        });
        test("pause freezes active batch countdown and resume is exact",[]{
            Socket recv;recv.h=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);require(recv.h!=INVALID_SOCKET,"socket");sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);require(bind(recv.h,reinterpret_cast<sockaddr*>(&addr),sizeof addr)==0,"bind");int len=sizeof addr;require(getsockname(recv.h,reinterpret_cast<sockaddr*>(&addr),&len)==0,"port");
            struct Events{HANDLE cancel=CreateEventW(nullptr,TRUE,FALSE,nullptr),change=CreateEventW(nullptr,FALSE,FALSE,nullptr);~Events(){if(cancel)CloseHandle(cancel);if(change)CloseHandle(change);}} events;require(events.cancel&&events.change,"events");
            std::atomic_bool stop{false},pause{false},ack{false},waiting{false};std::atomic_uint64_t elapsed{0};std::atomic_size_t count{0};std::atomic_bool pausedOk{false};
            auto d=device();d.port=ntohs(addr.sin_port);WakeOptions o;o.preferences={true,false,1,1};o.cancelEvent=events.cancel;o.stateEvent=events.change;o.pauseRequested=&pause;
            o.telemetry=[&](unsigned,int,unsigned wait,size_t){if(wait)waiting=true;};o.clock=[&](uint64_t ms,bool paused){elapsed=ms;ack=paused;};o.result=[&](size_t,WakeResult r){if(r.state==WakeState::submitted)++count;};
            auto start=std::chrono::steady_clock::now();std::thread controller([&]{while(!waiting&&std::chrono::steady_clock::now()-start<std::chrono::seconds(2))Sleep(5);pause=true;SetEvent(events.change);while(!ack&&std::chrono::steady_clock::now()-start<std::chrono::seconds(3))Sleep(5);auto ms=elapsed.load();Sleep(250);pausedOk=ack&&count==1&&elapsed==ms;pause=false;SetEvent(events.change);if(!pausedOk){stop=true;SetEvent(events.cancel);}});
            std::vector<WakeResult> r;try{r=wake({d,d},Speed::high,stop,{},o);}catch(...){stop=true;SetEvent(events.cancel);controller.join();throw;}controller.join();
            require(pausedOk&&count==2&&r[0].state==WakeState::submitted&&r[1].state==WakeState::submitted,"pause/resume");
            auto wall=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count();require(wall-static_cast<int64_t>(elapsed.load())>=200,"pause excluded");
        });
        test("scan cancellation and worker failure",[]{Adapter a{L"fake",0xc0a80103,24};auto range=scan_range(a,"192.168.1.0/24");std::atomic_bool stop{false};std::atomic_int calls{0};
            auto result=scan(a,range,stop,{},[&](uint32_t,uint32_t,Mac&){++calls;stop=true;return false;});require(result.empty()&&calls>=1&&calls<=16,"bounded cancellation");
            stop=false;rejects([&]{scan(a,range,stop,{},[](uint32_t,uint32_t,Mac&)->bool{throw std::runtime_error("fixture failure");});});require(stop,"worker error stops siblings");
        });
        test("10000 device JSON roundtrip and merge",[]{std::vector<Device> ds;ds.reserve(10000);for(int i=0;i<10000;++i){auto d=device();d.name="PC "+std::to_string(i);d.mac=mac_text(Mac{2,0,0,0,static_cast<uint8_t>(i>>8),static_cast<uint8_t>(i)});ds.push_back(std::move(d));}auto start=std::chrono::steady_clock::now();auto payload=encode(ds);auto decoded=decode(payload);require(decoded.size()==ds.size()&&decoded.back().name==ds.back().name,"large import");auto m=merge_devices(decoded,ds);require(m.skipped==10000&&m.added==0,"idempotent");std::cout<<"  JSON bytes "<<payload.size()<<" elapsed "<<std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count()<<" ms\n";});
        test("nested scan ranges include valid subnet endpoints",[]{Adapter a{L"fake",0xC0A80105,16};auto r=scan_range(a,"192.168.1.0/24");require(r.first==0xC0A80100&&r.last==0xC0A801FF,"do not omit nested endpoints");auto large=scan_range(a,"192.168.0.0/20");require(large.last-large.first+1==4095,"larger network");});
        test("disabled unsupported and invalid target never fall back",[]{auto a=device(),b=device(2),c=device(3);a.enabled=false;b.mode=3;c.unicast="example.test";auto d=device(4);d.unicast="255.255.255.255";std::atomic_bool stop{false};auto out=wake({a,b,c,d},Speed::normal,stop,{});require(out[0].state==WakeState::disabled&&out[1].state==WakeState::unsupported&&out[2].state==WakeState::failed&&out[3].state==WakeState::failed,"no fallback");stop=true;out=wake({a,b,c,d},Speed::normal,stop,{});require(std::all_of(out.begin(),out.end(),[](auto r){return r.state==WakeState::cancelled;}),"cancel");});
        test("legacy v1 migration and empty groups persist",[]{auto d=device();d.group="Lab";d.tags={"t1"};auto c=decode_catalog(encode({d}),true);require(c.devices.size()==1&&c.groups==std::vector<std::string>{"Lab"}&&c.tags==std::vector<std::string>{"t1"},"legacy migration");add_label(c,LabelKind::group,"Empty");add_label(c,LabelKind::tag,"EmptyTag");c.selected.insert(d.id);auto local=decode_catalog(encode_catalog(c,true),true);require(local.groups==c.groups&&local.tags==c.tags&&local.selected==c.selected,"local metadata");auto transfer=decode_catalog(encode_catalog(c,false),false);require(transfer.groups==c.groups&&transfer.tags==c.tags&&transfer.selected.empty(),"portable without selection");require(decode_catalog(encode_catalog(c,true),false).selected.empty(),"ignore foreign selection");});
        test("group rename, movement and delete preserve devices",[]{Catalog c;auto a=device(),b=device(2);a.group="One";c.devices={a,b};normalize(c);add_label(c,LabelKind::group,"Two");move_group(c,{1},"Two");rename_label(c,LabelKind::group,"One","Renamed");require(c.devices[0].group=="Renamed"&&c.devices[1].group=="Two","move rename");remove_label(c,LabelKind::group,"Renamed");require(c.devices.size()==2&&c.devices[0].group.empty()&&c.devices[0].id==a.id,"no cascade");rejects([&]{add_label(c,LabelKind::group,"Two");});rejects([&]{move_group(c,{0,1},"Missing");});});
        test("tag membership, rename and deletion",[]{Catalog c;c.devices={device(),device(2)};add_label(c,LabelKind::tag,"运维");change_tag(c,{1,0},"运维",true);change_tag(c,{0},"运维",true);require(c.devices[0].tags.size()==1,"no duplicate");rename_label(c,LabelKind::tag,"运维","测试");require(c.devices[1].tags[0]=="测试","rename propagates");change_tag(c,{1},"测试",false);remove_label(c,LabelKind::tag,"测试");require(c.devices.size()==2&&c.devices[0].tags.empty()&&c.devices[1].tags.empty(),"remove relations only");});
        test("batch edit ordered numbering keep modify clear",[]{Catalog c;auto a=device(),b=device(2);a.name="A";b.name="B";a.port=7;b.port=8;a.group="X";b.group="Y";c.devices={a,b};normalize(c);BatchEdit e;e.name={Change::set,"Lab"};e.style=NameStyle::prefix;e.numbered=true;e.start=1;e.width=3;e.port={Change::clear,0};e.group={Change::set,"Z"};apply_batch(c,{1,0},e);require(c.devices[1].name=="Lab001B"&&c.devices[0].name=="Lab002A","ordered numbering");require(c.devices[0].mac==a.mac&&c.devices[1].mac==b.mac&&c.devices[0].unicast==a.unicast&&c.devices[1].broadcast==b.broadcast&&c.devices[0].port==9&&c.devices[1].group=="Z","other fields unchanged");BatchEdit clear;clear.name.mode=Change::clear;clear.group.mode=Change::clear;apply_batch(c,{0},clear);require(c.devices[0].name.empty()&&c.devices[0].group.empty()&&c.devices[1].group=="Z","clear only selected");});
        test("batch invalid field and mixed SSH rollback",[]{Catalog c;auto a=device(),b=device(2);b.mode=3;c.devices={a,b};normalize(c);auto before=encode_catalog(c,true);BatchEdit e;e.name={Change::set,"new"};e.port={Change::set,10};rejects([&]{apply_batch(c,{0,1},e);});require(encode_catalog(c,true)==before,"no partial save");e.port.mode=Change::keep;e.unicast.mode=Change::clear;rejects([&]{apply_batch(c,{0},e);});require(encode_catalog(c,true)==before,"no fallback to broadcast");e.unicast.mode=Change::keep;e.name.value=std::string(300,'x');rejects([&]{apply_batch(c,{0,1},e);});require(encode_catalog(c,true)==before,"long name rollback");e.name.value="metadata";apply_batch(c,{0,1},e);require(c.devices[1].mode==3&&c.devices[1].name=="metadata","mixed metadata only");});
        test("pin ordering and selected identity",[]{Catalog c;auto a=device(),b=device(2),d=device(3);c.devices={a,b,d};c.selected={a.id,d.id};pin(c,{2,0});require(c.devices[0].id==d.id&&c.devices[1].id==a.id&&c.devices[0].pinned&&c.selected.count(a.id)&&c.selected.count(d.id),"stable pin");pin(c,{0,1});require(!c.devices[0].pinned&&!c.devices[1].pinned,"unpin");});
        test("catalog import merges empty labels and ignores incoming selection",[]{Catalog a,b;auto d=device();a.devices={d};a.selected.insert(d.id);b.devices={d,device(2)};b.groups={"Empty"};b.tags={"Tag"};b.selected.insert(b.devices[1].id);auto m=merge_catalog(a,b);require(m.added==1&&m.skipped==1&&a.groups.size()==1&&a.tags.size()==1&&a.selected.size()==1&&a.selected.count(d.id),"additive merge");auto encoded=encode_catalog(a,true);auto re=decode_catalog(encoded,true);require(encode_catalog(re,true)==encoded,"metadata roundtrip");});
        test("unsafe imported parameters rejected before storage",[]{auto d=device();d.sshText["ethExtraArgs"]="-b;id";rejects([&]{encode({d});});d.sshText.clear();d.unicast="bad host";rejects([&]{encode({d});});d.unicast="127.0.0.1";d.name=std::string(257,'a');rejects([&]{encode({d});});rejects([]{validate_label("");});rejects([]{validate_label(" trailing ");});});
        test("CPU delta and adaptive tier hysteresis",[]{require(cpu_percent({100,200,50},{160,280,70})==40,"CPU time delta");require(cpu_percent({1,2,3},{1,2,3})==-1&&cpu_percent({4,8,2},{3,9,3})==-1,"invalid sample");ScanControl c(Speed::normal,12);require(c.limit==16&&c.ceiling==32,"default tier");c.observe(20);require(c.limit==16,"one sample not enough");c.observe(20);require(c.limit==20,"increase");c.observe(75);c.observe(60);c.observe(75);require(c.limit==20,"hysteresis");c.observe(75);require(c.limit==15&&c.launch_gap()>c.gapMs,"decrease and pace");for(int i=0;i<40;++i)c.observe(1);require(c.limit==32&&c.launch_gap()==c.gapMs,"ceiling and network rate cap");for(int i=0;i<40;++i)c.observe(99);require(c.limit==c.floor,"floor");ScanControl old(Speed::high,1);require(old.ceiling==8&&old.limit<=8,"old CPU cap");ScanControl low(Speed::low,12);require(low.ceiling==8,"low cap");});
        test("adaptive scan uses injected load and real result count",[]{Adapter a{L"fixture",0xc0a80103,24};auto range=scan_range(a,"192.168.1.0/26");std::atomic_bool stop{false};std::atomic_int active{0},peak{0},samples{0};std::vector<unsigned> limits;ScanOptions o;o.speed=Speed::high;o.processors=4;o.sampleMillis=0;o.cpu=[&]{return samples.fetch_add(1)<4?15:95;};o.telemetry=[&](unsigned limit,unsigned ceiling,int){require(limit<=ceiling&&ceiling==32,"cap");limits.push_back(limit);};std::atomic_size_t calls{0},foundCount{0},progressCount{0};auto list=scan(a,range,stop,[&](size_t,size_t){++progressCount;},[&](uint32_t ip,uint32_t,Mac& m){int running=++active;int prev=peak.load();while(prev<running&&!peak.compare_exchange_weak(prev,running)){};std::this_thread::sleep_for(std::chrono::milliseconds(8));--active;++calls;if((ip&3)==0){m={2,1,2,3,4,static_cast<uint8_t>(ip)};return true;}return false;},[&](const ScanHit&){++foundCount;},o);require(calls==62&&progressCount==63&&foundCount==15&&list.size()==15&&active==0,"exact task completion");require(peak<=32&&limits.size()>4&&*std::max_element(limits.begin(),limits.end())>limits.front()&&limits.back()<limits.front(),"dynamic throttle");});
        test("scan tier fixture speed and bounded resources",[]{Adapter a{L"fixture",0xc0a80103,24};auto range=scan_range(a,"192.168.1.0/27");std::vector<long long> times;for(auto tier:{Speed::low,Speed::normal,Speed::high}){ScanOptions o;o.speed=tier;o.processors=12;o.cpu=[](){return 25;};std::atomic_bool stop{false};auto start=std::chrono::steady_clock::now();auto list=scan(a,range,stop,{},[](uint32_t,uint32_t,Mac&){std::this_thread::sleep_for(std::chrono::milliseconds(20));return false;},{},o);require(list.empty(),"unresponsive fixture");times.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count());}require(times[1]<times[0]&&times[2]<times[0],"faster tiers");std::cout<<"  ARP fixture low/normal/high "<<times[0]<<"/"<<times[1]<<"/"<<times[2]<<" ms\n";});
        test("actual Windows CPU sampling during scan fixture",[]{Adapter a{L"fixture",0xc0a80103,24};auto range=scan_range(a,"192.168.1.0/27");ScanOptions o;o.speed=Speed::normal;o.sampleMillis=50;std::atomic_bool stop{false};int validSamples=0;o.telemetry=[&](unsigned limit,unsigned ceiling,int percent){require(limit<=ceiling,"actual CPU cap");if(percent>=0&&percent<=100)++validSamples;};auto list=scan(a,range,stop,{},[](uint32_t,uint32_t,Mac&){std::this_thread::sleep_for(std::chrono::milliseconds(10));return false;},{},o);require(list.empty()&&validSamples>=1,"real CPU sampler");});
        test("scan cancellation signal stops paced starts and preserves completed results",[]{
            Adapter a{L"fixture",0xc0a801fe,24};auto range=scan_range(a,"192.168.1.0/24");
            std::atomic_bool stop{false};std::atomic_int calls{0},reports{0};
            struct Event{HANDLE h=CreateEventW(nullptr,TRUE,FALSE,nullptr);~Event(){if(h)CloseHandle(h);}} event;
            require(event.h!=nullptr,"event");ScanOptions o;o.speed=Speed::low;o.processors=12;o.cancelEvent=event.h;
            auto result=scan(a,range,stop,[&](size_t,size_t){++reports;},[&](uint32_t,uint32_t,Mac& mac){
                ++calls;mac={2,1,2,3,4,5};stop=true;SetEvent(event.h);return true;
            },{},o);
            require(calls==1&&reports==1&&result.size()==1&&stop,"only admitted probe completed");
        });
        test("independent device IP roundtrip and legacy fallback",[]{auto d=device();d.unicast="192.168.1.8";d.useUnicast=true;d.deviceIp="192.168.1.20";auto restored=decode(encode({d})).at(0);require(restored.deviceIp==d.deviceIp&&restored.address()==d.unicast&&probe_target(restored)==0xc0a80114,"independent IP");d.deviceIp="";restored=decode(encode({d})).at(0);require(restored.deviceIp&&restored.deviceIp->empty()&&!probe_target(restored),"explicit unknown");d.deviceIp.reset();restored=decode(encode({d})).at(0);require(!restored.deviceIp&&probe_target(restored)==0xc0a80108,"legacy fallback");d.deviceIp="255.255.255.255";bool rejected=false;try{validate(d);}catch(...){rejected=true;}require(rejected,"reject invalid endpoint");});
        test("probe uses only device IPv4, not broadcast or SSH relay",[]{auto d=device();d.useUnicast=false;d.unicast="192.168.1.8";require(probe_target(d).value_or(0)==0xc0a80108,"inactive unicast is the endpoint");d.unicast=d.broadcast;require(!probe_target(d),"no broadcast");d.unicast="192.168.1.8";d.mode=3;d.sshText["routerHost"]="192.168.1.1";require(!probe_target(d),"no SSH relay or dormant target");d.mode=1;for(auto v:{"", "255.255.255.255","224.0.0.1","0.0.0.0","example.test"}){d.unicast=v;require(!probe_target(d),"non IPv4 unicast");}});
        test("duplicate target probes once and no reply is not offline",[]{std::atomic_bool stop{false};std::atomic_int calls{0};auto results=probe_addresses({0x7f000001,0x7f000001,0x7f000002,0,0xffffffffu,0xe0000001u},stop,[&](uint32_t ip){++calls;return ip==0x7f000001?ProbeState::replied:ProbeState::noReply;});require(calls==2&&results.size()==2&&results[0].state==ProbeState::replied&&results[1].state==ProbeState::noReply,"deduplicate and states");});
        test("probe expiry and changed address invalidates previous status",[]{ProbeReport r;r.ip=0x7f000001;r.state=ProbeState::replied;r.at=1000;require(current_probe_state(&r,r.ip,61000)==ProbeState::replied,"fresh one minute");require(current_probe_state(&r,r.ip,121000)==ProbeState::unknown,"expired");require(current_probe_state(&r,0x7f000002,1001)==ProbeState::unknown&&current_probe_state(&r,r.ip,999)==ProbeState::unknown,"different target or invalid clock");});
        test("probe cancellation, cap and no speculative work",[]{std::vector<uint32_t> ips;for(unsigned i=1;i<=40;++i)ips.push_back(0x7f000000u+i);std::atomic_bool stop{true};std::atomic_int calls{0};require(probe_addresses(ips,stop,[&](uint32_t){++calls;return ProbeState::replied;}).empty()&&calls==0,"cancel beforehand");stop=false;auto out=probe_addresses(ips,stop,[&](uint32_t){++calls;stop=true;return ProbeState::noReply;});require(calls>=1&&calls<=4&&out.size()==static_cast<size_t>(calls.load()),"bounded in flight and actual results");stop=false;rejects([&]{probe_addresses(std::vector<uint32_t>(maxVisibleProbe+1,0x7f000001),stop,[&](uint32_t){++calls;return ProbeState::replied;});});});
        test("real Windows ICMP loopback only",[]{std::atomic_bool stop{false};auto result=probe_addresses({0x7f000001,0x7f000001},stop);require(result.size()==1&&result[0].ip==0x7f000001&&result[0].state==ProbeState::replied,"local ICMP echo response");});
        std::cout<<count<<" cases passed\n";WSACleanup();return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL: "<<e.what()<<"\n";WSACleanup();return 1;}
}
