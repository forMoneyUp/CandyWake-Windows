#pragma once
#include "core.hpp"
namespace cw {
// One bounded local log, owned by the running task, never a background service.
class TaskLog {
    HANDLE file_=INVALID_HANDLE_VALUE;
    std::string pending_;size_t rows_=0;uint64_t size_=0,limit_=8ull*1024*1024;bool failed_=false;
    bool compact() noexcept;
public:
    static constexpr uint64_t cap=8ull*1024*1024;
    explicit TaskLog(const std::wstring& path,unsigned limitMiB=8) noexcept;
    ~TaskLog();
    TaskLog(const TaskLog&)=delete;TaskLog& operator=(const TaskLog&)=delete;
    void line(const std::string&) noexcept;
    void flush() noexcept;
    bool good() const{return !failed_;}
};
struct LogPreview {uint64_t totalBytes=0;std::string text;};
LogPreview preview_log(const std::wstring& path,size_t maxBytes=256*1024);
std::string read_log_for_export(const std::wstring& path);
// Presentation only; the original UTF-8 log is unchanged.
std::wstring task_log_display(const std::string& raw,bool chinese=true);
std::string task_time();
std::string wake_log_row(const Device&,WakeResult);
}
