#include "task_log.hpp"
#include "locale.hpp"
#include <cstdio>
#include <stdexcept>
#include <string_view>
namespace cw {
namespace {
bool safe_file(HANDLE h,uint64_t& bytes){
    BY_HANDLE_FILE_INFORMATION info{};LARGE_INTEGER size{};
    if(!GetFileInformationByHandle(h,&info)||info.nNumberOfLinks!=1||(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))||!GetFileSizeEx(h,&size)||size.QuadPart<0)return false;
    bytes=static_cast<uint64_t>(size.QuadPart);return true;
}
bool seek(HANDLE h,uint64_t offset){LARGE_INTEGER pos{};pos.QuadPart=static_cast<LONGLONG>(offset);return SetFilePointerEx(h,pos,nullptr,FILE_BEGIN)!=FALSE;}
std::string tail(HANDLE h,uint64_t size,size_t maxBytes){
    auto count=static_cast<DWORD>(std::min<uint64_t>(size,maxBytes));auto offset=size-count;
    if(!seek(h,offset))throw std::runtime_error("无法定位日志");
    std::string data(count,'\0');DWORD got=0;
    if(count&&(!ReadFile(h,data.data(),count,&got,nullptr)||got!=count))throw std::runtime_error("无法读取日志");
    if(offset){auto first=data.find('\n');if(first==std::string::npos)return {};data.erase(0,first+1);}
    return data;
}
}
LogPreview preview_log(const std::wstring& path,size_t maxBytes){
    HANDLE h=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if(h==INVALID_HANDLE_VALUE){if(GetLastError()==ERROR_FILE_NOT_FOUND||GetLastError()==ERROR_PATH_NOT_FOUND)return {};throw std::runtime_error("无法打开日志");}
    struct Close {HANDLE h;~Close(){CloseHandle(h);}} close{h};
    LogPreview result;if(!safe_file(h,result.totalBytes))throw std::runtime_error("日志文件异常");
    result.text=tail(h,result.totalBytes,std::min<size_t>(maxBytes,256*1024));return result;
}
std::string read_log_for_export(const std::wstring& path){
    HANDLE h=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if(h==INVALID_HANDLE_VALUE)throw std::runtime_error("无法打开日志");
    struct Close{HANDLE h;~Close(){CloseHandle(h);}} close{h};
    uint64_t bytes=0;if(!safe_file(h,bytes)||bytes>maxFile)throw std::runtime_error("日志文件异常");
    std::string data(static_cast<size_t>(bytes),'\0');DWORD got=0;
    if(bytes&&(!ReadFile(h,data.data(),static_cast<DWORD>(bytes),&got,nullptr)||got!=bytes))throw std::runtime_error("无法读取日志");
    return data;
}
TaskLog::TaskLog(const std::wstring& path,unsigned limitMiB) noexcept{
    if(limitMiB!=1&&limitMiB!=2&&limitMiB!=4&&limitMiB!=8&&limitMiB!=16){failed_=true;return;}
    limit_=static_cast<uint64_t>(limitMiB)*1024*1024;
    file_=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if(file_==INVALID_HANDLE_VALUE||!safe_file(file_,size_)){failed_=true;return;}
    if(size_>limit_&&!compact()){failed_=true;return;}
    if(!seek(file_,size_))failed_=true;
}
bool TaskLog::compact() noexcept{
    try{
        // Keep the most recent complete lines; no permanent extra file.
        std::string data="[older log entries removed at configured limit]\n"+tail(file_,size_,static_cast<size_t>(limit_/2));
        DWORD written=0;
        if(!seek(file_,0)||!WriteFile(file_,data.data(),static_cast<DWORD>(data.size()),&written,nullptr)||written!=data.size()||!SetEndOfFile(file_)||!FlushFileBuffers(file_))return false;
        size_=written;return true;
    }catch(...){return false;}
}
TaskLog::~TaskLog(){flush();if(file_!=INVALID_HANDLE_VALUE)CloseHandle(file_);}
void TaskLog::line(const std::string& text) noexcept{
    if(failed_)return;
    try{
        if(text.size()>1024||text.find_first_of("\r\n")!=std::string::npos){failed_=true;return;}
        pending_+=text;pending_+='\n';if(++rows_>=128)flush();
    }catch(...){failed_=true;}
}
void TaskLog::flush() noexcept{
    if(failed_||pending_.empty())return;
    if(size_+pending_.size()>limit_&&!compact()){failed_=true;return;}
    if(size_+pending_.size()>limit_){failed_=true;return;}
    DWORD written=0;if(!WriteFile(file_,pending_.data(),static_cast<DWORD>(pending_.size()),&written,nullptr)||written!=pending_.size()||!FlushFileBuffers(file_)){failed_=true;return;}
    size_+=written;pending_.clear();rows_=0;
}
std::wstring task_log_display(const std::string& raw,bool chinese){
    auto text=wide(raw);if(!chinese)return text;
    using View=std::wstring_view;using Words=std::pair<View,View>;
    static constexpr Words labels[]={
        {L"id",L"任务ID"},{L"selected",L"已选"},{L"gap_floor",L"基础间隔(ms)"},{L"source",L"发送网卡IP"},
        {L"split",L"分批"},{L"batch",L"每批数量"},{L"wait_s",L"批间等待(秒)"},{L"device",L"设备ID"},
        {L"mac",L"MAC"},{L"target",L"目标地址"},{L"port",L"端口"},{L"result",L"发送结果"},{L"error",L"错误码"},
        {L"pace_ms",L"当前间隔(ms)"},{L"cpu",L"CPU(%)"},{L"active_ms",L"有效耗时(ms)"},
        {L"submitted",L"已提交"},{L"state",L"任务状态"},{L"range",L"扫描范围"},{L"elapsed_ms",L"耗时(ms)"},
        {L"processed",L"已探测"},{L"found",L"发现设备"},{L"slot",L"计划时间"},{L"sent",L"已提交"},{L"failed",L"失败"},{L"skipped",L"跳过"}};
    static constexpr Words events[]={{L"wake",L"批量唤醒"},{L"scan",L"网段扫描"},{L"schedule",L"定时唤醒"},{L"end",L"结束"},{L"error",L"异常"}};
    static constexpr Words states[]={{L"pending",L"等待"},{L"submitted",L"已提交"},{L"failed",L"失败"},{L"unsupported",L"不支持"},
        {L"cancelled",L"已取消"},{L"disabled",L"已停用"},{L"complete",L"已完成"},{L"claim_failed",L"认领未持久化"},{L"result_not_saved",L"结果未保存"},{L"error",L"异常"}};
    auto lookup=[](View value,const auto& table){for(auto& word:table)if(value==word.first)return View(tr(word.second.data()));return value;};
    std::wstring out;out.reserve(text.size());View rest=text;
    while(!rest.empty()){
        auto end=rest.find(L'\n');auto line=rest.substr(0,end);
        if(line==L"[older log entries removed at configured limit]")out+=tr(L"[已达到容量上限，较旧日志已清理]");
        else if(line.substr(0,7)==L"device="||line.substr(0,8)==L"pace_ms="||(line.size()>24&&line[4]==L'-'&&line[10]==L'T'&&line[23]==L'Z'&&line[24]==L' ')){
            while(!line.empty()){
                auto separator=line.find(L' ');auto token=line.substr(0,separator);auto equals=token.find(L'=');
                if(equals==View::npos)out+=lookup(token,events);
                else{auto key=token.substr(0,equals),value=token.substr(equals+1),label=lookup(key,labels);
                    if(label==key)out+=token;else{
                        if(key==L"state"||key==L"result")value=lookup(value,states);
                        else if(key==L"source"&&value==L"auto")value=tr(L"系统自动");
                        else if(key==L"split"&&(value==L"0"||value==L"1"))value=value==L"1"?tr(L"启用"):tr(L"关闭");
                        else if(key==L"cpu"&&value==L"-1")value=tr(L"未知");
                        out+=label;out+=L'：';out+=value;
                    }
                }
                if(separator==View::npos)break;out+=L' ';line.remove_prefix(separator+1);
            }
        }else out+=line; // Future or unrecognized records are displayed verbatim.
        if(end==View::npos)break;out+=L'\n';rest.remove_prefix(end+1);
    }
    return out;
}
std::string task_time(){
    SYSTEMTIME t{};GetSystemTime(&t);char s[40]{};
    std::snprintf(s,sizeof s,"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,t.wMilliseconds);return s;
}
std::string wake_log_row(const Device& d,WakeResult r){
    const char* status="pending";
    switch(r.state){case WakeState::submitted:status="submitted";break;case WakeState::failed:status="failed";break;case WakeState::unsupported:status="unsupported";break;case WakeState::cancelled:status="cancelled";break;case WakeState::disabled:status="disabled";break;default:break;}
    // No names, credentials, private keys or SSH parameters.
    return "device="+d.id+" mac="+d.mac+" target="+(d.mode==1?d.address():"-")+" port="+std::to_string(d.mode==1?d.port:0)+" result="+status+" error="+std::to_string(r.error);
}
}
