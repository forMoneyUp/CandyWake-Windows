#include "catalog.hpp"
#include "json.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <limits>
#include <set>
#include <stdexcept>
#include <objbase.h>

namespace cw {
using J=nlohmann::json;
namespace {
const char* format="ltd.aibit.candywake.devices";
const std::map<std::string,std::string> safeText={
 {"routerHost",""},{"sshUsername","root"},{"ethInterface","br-lan"},{"ethExtraArgs","-b"},
 {"merlinInterface","br0"},{"merlinExtraArgs","-b"},{"vyosInterface","eth0"},{"vyosExtraArgs",""},
 {"wolTargetBroadcast","192.168.1.255"},{"wolExtraArgs",""},{"ubuntuTargetBroadcast","192.168.1.255"},{"ubuntuExtraArgs",""}
};
const std::map<std::string,int> safeInt={{"sshPort",22},{"sshAuthMethod",1},{"sshWakeMethod",1},{"wolUdpPort",9},{"ubuntuUdpPort",9}};
void require(bool good,const char* why){if(!good) throw std::runtime_error(why);}
void text_check(const std::string& s,size_t max=1024){
    require(s.size()<=max,"Text exceeds limit");
    require(std::none_of(s.begin(),s.end(),[](unsigned char c){return c<32||c==127;}),"Control characters are not allowed");
    (void)wide(s);
}
bool valid_id(const std::string& s){
    if(s.size()!=36)return false;
    for(size_t i=0;i<s.size();++i){
        if(i==8||i==13||i==18||i==23){if(s[i]!='-')return false;}
        else if(!std::isxdigit(static_cast<unsigned char>(s[i])))return false;
    } return true;
}
int integer(const J& j,const char* key,int def){
    if(!j.contains(key))return def;
    const auto& v=j.at(key);
    require(v.is_number_integer(),"Integer field required");
    if(v.is_number_unsigned()){auto n=v.get<uint64_t>();require(n<=INT_MAX,"Integer out of range");return static_cast<int>(n);}
    auto n=v.get<int64_t>();require(n>=INT_MIN&&n<=INT_MAX,"Integer out of range");return static_cast<int>(n);
}
std::string str(const J& j,const char* key,const std::string& def={}){
    if(!j.contains(key))return def;
    require(j.at(key).is_string(),"String field required");
    return j.at(key).get<std::string>();
}
bool flag(const J& j,const char* key,bool def){
    if(!j.contains(key))return def;
    require(j.at(key).is_boolean(),"Boolean field required");
    return j.at(key).get<bool>();
}
std::vector<std::string> strings(const J& j,const char* key,size_t limit){
    if(!j.contains(key))return {};
    require(j.at(key).is_array()&&j.at(key).size()<=limit,"Invalid list size");
    std::vector<std::string> result;
    for(const auto& e:j.at(key)){require(e.is_string(),"List value must be text");result.push_back(e.get<std::string>());}
    return result;
}
J one(const Device& d){
    J j={{"id",d.id},{"name",d.name},{"macAddress",d.mac},{"wolMode",d.mode},{"broadcastAddress",d.broadcast},
      {"unicastAddress",d.unicast},{"useUnicast",d.useUnicast},{"udpPort",d.port},{"enabled",d.enabled},
      {"groupName",d.group},{"tags",d.tags},{"alternateHosts",d.alternateHosts},{"pinned",d.pinned}};
    if(d.deviceIp)j["deviceIp"]=*d.deviceIp;
    for(const auto& [k,v]:d.sshText) if(safeText.count(k)) j[k]=v;
    for(const auto& [k,v]:d.sshInt) if(safeInt.count(k)) j[k]=v;
    return j;
}
Device from(const J& j){
    require(j.is_object(),"Device must be object");
    Device d;d.id=str(j,"id");d.name=str(j,"name");d.mac=str(j,"macAddress");
    d.mode=integer(j,"wolMode",1);d.broadcast=str(j,"broadcastAddress");d.unicast=str(j,"unicastAddress");
    if(j.contains("deviceIp"))d.deviceIp=str(j,"deviceIp");
    d.port=integer(j,"udpPort",9);d.useUnicast=flag(j,"useUnicast",false);d.enabled=flag(j,"enabled",true);
    d.pinned=flag(j,"pinned",false);d.group=str(j,"groupName");d.tags=strings(j,"tags",256);d.alternateHosts=strings(j,"alternateHosts",5);
    for(const auto& [k,v]:safeText)if(j.contains(k))d.sshText[k]=str(j,k.c_str(),v);
    for(const auto& [k,v]:safeInt)if(j.contains(k))d.sshInt[k]=integer(j,k.c_str(),v);
    return d;
}
struct File { HANDLE h=INVALID_HANDLE_VALUE; ~File(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);} };
}
std::wstring wide(const std::string& s){
    if(s.empty())return {};
    if(s.size()>INT_MAX)throw std::runtime_error("Text too large");
    int count=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0);
    if(!count)throw std::runtime_error("Invalid UTF-8");
    std::wstring result(count,L'\0');
    if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),result.data(),count)!=count)
        throw std::runtime_error("Invalid UTF-8");
    return result;
}
std::string utf8(const std::wstring& w){
    if(w.empty())return {};
    if(w.size()>INT_MAX)throw std::runtime_error("Text too large");
    int count=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,w.data(),static_cast<int>(w.size()),nullptr,0,nullptr,nullptr);
    if(!count)throw std::runtime_error("Invalid UTF-16");
    std::string result(count,'\0');
    if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,w.data(),static_cast<int>(w.size()),result.data(),count,nullptr,nullptr)!=count)
        throw std::runtime_error("Invalid UTF-16");
    return result;
}
std::string new_id(){
    GUID g{}; if(FAILED(CoCreateGuid(&g)))throw std::runtime_error("Could not create ID");
    wchar_t s[40]{};if(!StringFromGUID2(g,s,40))throw std::runtime_error("Could not format ID");
    auto result=utf8(std::wstring(s+1,36));std::transform(result.begin(),result.end(),result.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});return result;
}
Mac parse_mac(const std::string& s){
    require(s.size()==12||s.size()==17,"Invalid MAC");
    auto digit=[](unsigned char c)->int{if(c>='0'&&c<='9')return c-'0';c=static_cast<unsigned char>(std::tolower(c));if(c>='a'&&c<='f')return c-'a'+10;return -1;};
    Mac mac{};size_t step=s.size()==12?2:3;
    for(size_t i=0;i<6;++i){
        size_t p=i*step;int a=digit(s[p]),b=digit(s[p+1]);require(a>=0&&b>=0,"Invalid MAC");
        if(step==3&&i<5)require((s[2]==':'||s[2]=='-')&&s[p+2]==s[2],"Invalid MAC separator");
        mac[i]=static_cast<uint8_t>((a<<4)|b);
    }
    require((mac[0]&1)==0 && std::any_of(mac.begin(),mac.end(),[](uint8_t v){return v!=0;}),"MAC must be a nonzero unicast address");
    return mac;
}
std::string mac_text(const Mac& mac){
    char s[18];std::snprintf(s,sizeof s,"%02X:%02X:%02X:%02X:%02X:%02X",mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);return s;
}
std::array<uint8_t,102> magic(const Mac& mac){
    std::array<uint8_t,102> p{};std::fill_n(p.begin(),6,uint8_t{255});
    for(size_t i=0;i<16;++i)std::copy(mac.begin(),mac.end(),p.begin()+6+i*6);
    return p;
}
bool parse_ipv4(const std::string& s,uint32_t& ip){
    uint32_t result=0;size_t pos=0;
    for(int i=0;i<4;++i){
        size_t start=pos;unsigned n=0;
        while(pos<s.size()&&s[pos]>='0'&&s[pos]<='9'){
            if(pos-start==3)return false;n=n*10+static_cast<unsigned>(s[pos++]-'0');
        }
        if(pos==start||n>255||(pos-start>1&&s[start]=='0'))return false;
        result=(result<<8)|n;
        if(i!=3){if(pos==s.size()||s[pos++]!='.')return false;}
    }
    if(pos!=s.size())return false;ip=result;return true;
}
std::string ipv4_text(uint32_t v){
    return std::to_string(v>>24)+"."+std::to_string((v>>16)&255)+"."+std::to_string((v>>8)&255)+"."+std::to_string(v&255);
}
bool active_ipv4(const std::string& address,bool unicast,uint32_t& ip){
    return parse_ipv4(address,ip)&&ip&&((ip>>24)<224||ip==0xffffffffu)&&!(unicast&&ip==0xffffffffu);
}
TargetSupport target_support(const Device& d){
    if(d.mode!=1)return TargetSupport::unsupported;
    auto address=d.address();uint32_t ip=0;
    if(active_ipv4(address,d.useUnicast,ip))return TargetSupport::valid;
    // Preserve foreign hostnames/IPv6 in portable data; never execute or fall back.
    if(d.useUnicast&&!address.empty()&&!parse_ipv4(address,ip)&&address.find_first_not_of("0123456789.")!=std::string::npos)return TargetSupport::unsupported;
    return TargetSupport::invalid;
}
void validate(Device& d){
    require(valid_id(d.id),"Invalid device UUID");
    std::transform(d.id.begin(),d.id.end(),d.id.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
    d.mac=mac_text(parse_mac(d.mac));
    text_check(d.name);require(wide(d.name).size()<=256,"设备备注不能超过256字符");text_check(d.broadcast,255);text_check(d.unicast,255);text_check(d.group);
    require(d.mode==1||d.mode==3,"Unknown wake mode");
    require(d.port>=1&&d.port<=65535,"Invalid UDP port");
    uint32_t ip;
    if(d.deviceIp&&!d.deviceIp->empty()){require(parse_ipv4(*d.deviceIp,ip)&&ip&&(ip>>24)<224,"设备 IP 必须为有效单播 IPv4 地址");*d.deviceIp=ipv4_text(ip);}
    if(!d.broadcast.empty())require(parse_ipv4(d.broadcast,ip),"Invalid broadcast IPv4");
    if(d.mode==1)require(!d.address().empty(),"Wake address is missing");
    require(d.tags.size()<=256&&d.alternateHosts.size()<=5,"Too many tags or addresses");
    for(auto& t:d.tags)text_check(t);
    auto hostSafe=[](const std::string& v){return v.empty()||(v.front()!='-'&&v.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:%[]-")==std::string::npos);};
    require(hostSafe(d.unicast),"单播地址包含无效字符");
    for(auto& t:d.alternateHosts){text_check(t,255);require(!t.empty()&&hostSafe(t),"备用主机地址无效");}
    for(const auto& [k,v]:d.sshText){require(safeText.count(k)!=0,"Unknown SSH field");text_check(v,1024);
        if(k.find("Interface")!=std::string::npos)require(v.size()<=15&&v.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:@-")==std::string::npos&& (v.empty()||v.front()!='-'),"网卡接口名称无效");
        else if(k.find("ExtraArgs")!=std::string::npos)require(v.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:@%=+, /-")==std::string::npos,"远程参数包含无效字符");
        else if(k=="routerHost"||k.find("TargetBroadcast")!=std::string::npos)require(v.size()<=255&&hostSafe(v),"主机地址无效");
        else if(k=="sshUsername")require(v.size()<=256&&v.find_first_of(";&|`$><") ==std::string::npos,"SSH用户名包含无效字符");
    }
    for(const auto& [k,v]:d.sshInt){require(safeInt.count(k)!=0,"Unknown SSH field");
        if(k=="sshAuthMethod")require(v>=0&&v<=7,"Invalid authentication mask");
        else if(k=="sshWakeMethod")require(v>=1&&v<=5,"Invalid SSH wake method");
        else require(v>=1&&v<=65535,"Invalid SSH port");
    }
}
namespace {
J encode_root(const std::vector<Device>& ds){
    require(ds.size()<=maxDevices,"Too many devices");
    J root={{"format",format},{"version",1},{"devices",J::array()}};
    std::set<std::string> ids;
    for(auto d:ds){validate(d);require(ids.insert(d.id).second,"Duplicate device ID");root["devices"].push_back(one(d));}
    return root;
}
std::string stringify(const J& root){auto s=root.dump(2)+"\n";require(s.size()<=maxFile,"File exceeds limit");return s;}
J parse_root(const std::string& s){
    require(s.size()<=maxFile,"File exceeds limit");
    std::vector<std::set<std::string>> keys;
    const auto callback=[&](int depth,J::parse_event_t event,J& parsed){
        require(depth<=24,"JSON nesting limit exceeded");
        if(event==J::parse_event_t::object_start){keys.emplace_back();}
        else if(event==J::parse_event_t::key){require(!keys.empty()&&keys.back().insert(parsed.get<std::string>()).second,"Duplicate JSON key");}
        else if(event==J::parse_event_t::object_end){keys.pop_back();}
        return true;
    };
    J root=J::parse(s,callback);
    require(root.is_object()&&str(root,"format")==format&&integer(root,"version",0)==1,"Unsupported CandyWake file format/version");
    require(root.contains("devices")&&root["devices"].is_array()&&root["devices"].size()<=maxDevices,"Invalid device list");
    return root;
}
std::vector<Device> decode_rows(const J& root,bool deferValidation=false){
    std::vector<Device> result;result.reserve(root["devices"].size());std::set<std::string> ids;
    for(const auto& item:root["devices"]){auto d=from(item);if(!deferValidation){validate(d);require(ids.insert(d.id).second,"Duplicate device ID");}result.push_back(std::move(d));}
    return result;
}
}
std::string encode(const std::vector<Device>& ds){return stringify(encode_root(ds));}
std::vector<Device> decode(const std::string& s){return decode_rows(parse_root(s));}
std::string encode_catalog(const Catalog& c,bool includeSelection){
    Catalog copy=c;normalize(copy);auto root=encode_root(copy.devices);root["groups"]=copy.groups;root["tagNames"]=copy.tags;
    if(includeSelection){
        root["selectedIds"]=copy.selected;const auto& p=copy.wakePreferences;
        require(p.valid(),"Invalid wake preferences");
        root["localWakePreferences"]={{"split",p.split},{"batchSize",p.batchSize},{"pauseSeconds",p.pauseSeconds},{"suppressPowerWarning",p.suppressPowerWarning},{"adapterId",p.adapterId},{"sourceIp",p.sourceIp},{"logLimitMiB",p.logLimitMiB}};
    }return stringify(root);
}
Catalog decode_catalog(const std::string& s,bool includeSelection){
    auto root=parse_root(s);Catalog c;c.devices=decode_rows(root,true);c.groups=strings(root,"groups",maxLabels);c.tags=strings(root,"tagNames",maxLabels);
    if(includeSelection){for(auto id:strings(root,"selectedIds",maxDevices)){require(valid_id(id),"Invalid selection UUID");std::transform(id.begin(),id.end(),id.begin(),[](unsigned char ch){return static_cast<char>(std::tolower(ch));});c.selected.insert(id);}}
    if(includeSelection&&root.contains("localWakePreferences")){
        const auto& j=root.at("localWakePreferences");require(j.is_object(),"Invalid wake preferences");
        auto& p=c.wakePreferences;p.split=flag(j,"split",false);p.suppressPowerWarning=flag(j,"suppressPowerWarning",false);
        p.batchSize=static_cast<unsigned>(integer(j,"batchSize",20));p.pauseSeconds=static_cast<unsigned>(integer(j,"pauseSeconds",30));p.adapterId=str(j,"adapterId");p.sourceIp=str(j,"sourceIp");p.logLimitMiB=static_cast<unsigned>(integer(j,"logLimitMiB",8));text_check(p.adapterId,256);require(p.valid(),"Invalid wake preferences");
    }
    normalize(c);return c;
}
std::string read_file(const std::wstring& path){
    File f;f.h=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(f.h==INVALID_HANDLE_VALUE)throw std::runtime_error("Cannot open file");
    LARGE_INTEGER size{};require(GetFileSizeEx(f.h,&size)&&size.QuadPart>=0&&size.QuadPart<=static_cast<LONGLONG>(maxFile),"Cannot read file size or file too large");
    std::string s(static_cast<size_t>(size.QuadPart),'\0');DWORD n=0;
    require(ReadFile(f.h,s.data(),static_cast<DWORD>(s.size()),&n,nullptr)&&n==s.size(),"Cannot read entire file");return s;
}
void save_file(const std::wstring& path,const std::string& content){
    require(content.size()<=maxFile,"File exceeds limit");
    std::wstring temp=path+L".tmp-"+wide(new_id());
    File f;f.h=CreateFileW(temp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(f.h==INVALID_HANDLE_VALUE)throw std::runtime_error("Cannot create temporary file");
    DWORD n=0;bool ok=WriteFile(f.h,content.data(),static_cast<DWORD>(content.size()),&n,nullptr)&&n==content.size()&&FlushFileBuffers(f.h);
    CloseHandle(f.h);f.h=INVALID_HANDLE_VALUE;
    if(!ok||!MoveFileExW(temp.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)){
        DeleteFileW(temp.c_str());throw std::runtime_error("Save failed; existing data not replaced");
    }
}
namespace {
bool exists_checked(const std::wstring& path){
    DWORD attrs=GetFileAttributesW(path.c_str());if(attrs!=INVALID_FILE_ATTRIBUTES){require(!(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)),"Unexpected configuration path");return true;}
    auto e=GetLastError();require(e==ERROR_FILE_NOT_FOUND||e==ERROR_PATH_NOT_FOUND,"Cannot check configuration path");return false;
}
}
bool missing_catalog_with_backup(const std::wstring& path){return !exists_checked(path)&&exists_checked(path+L".bak");}
void ensure_catalog_backup(const std::wstring& path,const std::string& verified){
    if(!exists_checked(path+L".bak")){(void)decode_catalog(verified,true);save_file(path+L".bak",verified);}
}
void save_catalog_file(const std::wstring& path,const Catalog& next,bool rotate){
    auto encoded=encode_catalog(next,true);
    if(exists_checked(path)){
        auto previous=read_file(path);(void)decode_catalog(previous,true);
        if(previous==encoded){ensure_catalog_backup(path,previous);return;}
        if(rotate){(void)exists_checked(path+L".bak");save_file(path+L".bak",previous);}else ensure_catalog_backup(path,previous);
    }else{require(!exists_checked(path+L".bak"),"主配置缺失，须先恢复现有备份；未覆盖任何数据");ensure_catalog_backup(path,encoded);}
    save_file(path,encoded);
}
Catalog restore_catalog_backup(const std::wstring& path){
    require(exists_checked(path+L".bak"),"No valid backup");auto data=read_file(path+L".bak");auto restored=decode_catalog(data,true);
    if(exists_checked(path)){
        auto original=read_file(path);save_file(path+L".recovery-"+wide(new_id()),original); // preserve original, even if malformed
    }
    save_file(path,data);return restored; // never rotate malformed data into the good backup
}
Merge merge_devices(std::vector<Device>& dst,const std::vector<Device>& src){
    std::map<std::string,size_t> ids;for(size_t i=0;i<dst.size();++i)ids.emplace(dst[i].id,i);
    auto result=dst;Merge count;
    for(auto d:src){validate(d);auto it=ids.find(d.id);
        if(it!=ids.end()){if(one(result[it->second])==one(d))++count.skipped;else ++count.conflicts;continue;}
        require(result.size()<maxDevices,"Device limit exceeded");ids[d.id]=result.size();result.push_back(std::move(d));++count.added;
    }
    dst.swap(result);return count;
}
}
