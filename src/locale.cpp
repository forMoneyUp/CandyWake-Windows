#include "core.hpp"
#include "locale.hpp"
#include <algorithm>
#include <sstream>

namespace cw {
namespace {
struct Entry {const wchar_t* source;const wchar_t* traditional;const wchar_t* english;};
constexpr Entry entries[]={
#include "locale_strings.inc"
};
constexpr bool sorted_entries(){for(size_t i=1;i<std::size(entries);++i)if(!(std::wstring_view(entries[i-1].source)<std::wstring_view(entries[i].source)))return false;return true;}
static_assert(sorted_entries(), "Locale source keys must be strictly sorted");
Language language=Language::simplified;
const Entry* find(std::wstring_view key) noexcept {
    auto i=std::lower_bound(std::begin(entries),std::end(entries),key,[](const Entry& e,std::wstring_view k){return std::wstring_view(e.source)<k;});
    return i!=std::end(entries)&&key==i->source?i:nullptr;
}
const wchar_t* target(const Entry& e) noexcept {return language==Language::traditional?e.traditional:language==Language::english?e.english:e.source;}
}
DisplayPreferences decode_display(const std::string& raw){
    if(raw.size()>128)return {};
    std::istringstream in(raw);std::string version,extra;int lang=-1,theme=-1;
    if(!(in>>version>>lang>>theme)||version!="CandyWake-display-v1"||lang<0||lang>3||theme<0||theme>2||(in>>extra))return {};
    return {static_cast<Language>(lang),static_cast<Theme>(theme)};
}
std::string encode_display(DisplayPreferences p){return "CandyWake-display-v1\n"+std::to_string(static_cast<int>(p.language))+" "+std::to_string(static_cast<int>(p.theme))+"\n";}
std::wstring display_path(const std::wstring& path){return path+L".display";}
DisplayPreferences load_display(const std::wstring& store) noexcept {
    try{
        auto path=display_path(store);WIN32_FILE_ATTRIBUTE_DATA info{};
        if(!GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||info.nFileSizeHigh||info.nFileSizeLow>128)return {};
        return decode_display(read_file(path));
    }catch(...){return {};}
}
void save_display(const std::wstring& store,DisplayPreferences prefs){
    auto path=display_path(store);DWORD attrs=GetFileAttributesW(path.c_str());
    if(attrs!=INVALID_FILE_ATTRIBUTES){if(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))throw std::runtime_error("Unexpected configuration path");}
    else{auto err=GetLastError();if(err!=ERROR_FILE_NOT_FOUND&&err!=ERROR_PATH_NOT_FOUND)throw std::runtime_error("Cannot check configuration path");}
    save_file(path,encode_display(prefs));
}
Language system_language(LANGID id) noexcept{
    if(PRIMARYLANGID(id)!=LANG_CHINESE)return Language::english;
    auto sub=SUBLANGID(id);return sub==SUBLANG_CHINESE_SIMPLIFIED||sub==SUBLANG_CHINESE_SINGAPORE?Language::simplified:Language::traditional;
}
void set_language(Language choice) noexcept {language=choice==Language::automatic?system_language(GetUserDefaultUILanguage()):choice;}
Language current_language() noexcept{return language;}
const wchar_t* tr(const wchar_t* text) noexcept{
    if(!text||language==Language::simplified)return text;
    if(auto e=find(text))return target(*e);
    return text;
}
std::wstring translate_error(const std::wstring& text){
    // System/persistence diagnostics are kept exact in English; translate known application errors only.
    struct Error {const wchar_t* english;const wchar_t* simplified;const wchar_t* traditional;};
    static constexpr Error errors[]={
        {L"Boolean field required",L"字段必须为布尔值",L"欄位必須為布林值"},
        {L"Cannot read entire file",L"无法完整读取文件",L"無法完整讀取檔案"},
        {L"Cannot read file size or file too large",L"无法读取文件大小或文件过大",L"無法讀取檔案大小或檔案過大"},
        {L"Control characters are not allowed",L"不允许控制字符",L"不允許控制字元"},
        {L"Device limit exceeded",L"设备数量超出上限",L"裝置數量超出上限"},
        {L"Device must be object",L"设备记录必须是对象",L"裝置記錄必須是物件"},
        {L"Duplicate device ID",L"设备 ID 重复",L"裝置 ID 重複"},
        {L"Duplicate JSON key",L"JSON 字段重复",L"JSON 欄位重複"},
        {L"File exceeds limit",L"文件大小超出上限",L"檔案大小超出上限"},
        {L"Integer field required",L"字段必须为整数",L"欄位必須為整數"},
        {L"Integer out of range",L"整数超出范围",L"整數超出範圍"},
        {L"Invalid authentication mask",L"无效的认证方式",L"無效的驗證方式"},
        {L"Invalid broadcast IPv4",L"无效的 IPv4 广播地址",L"無效的 IPv4 廣播位址"},
        {L"Invalid device list",L"无效的设备列表",L"無效的裝置清單"},
        {L"Invalid device UUID",L"无效的设备 UUID",L"無效的裝置 UUID"},
        {L"Invalid list size",L"无效的列表大小",L"無效的清單大小"},
        {L"Invalid MAC",L"无效的 MAC 地址",L"無效的 MAC 位址"},
        {L"Invalid MAC separator",L"MAC 地址分隔符无效",L"MAC 位址分隔符號無效"},
        {L"Invalid selection UUID",L"无效的选择 UUID",L"無效的選取 UUID"},
        {L"Invalid SSH port",L"无效的 SSH 端口",L"無效的 SSH 連接埠"},
        {L"Invalid SSH wake method",L"无效的 SSH 唤醒方式",L"無效的 SSH 喚醒方式"},
        {L"Invalid UDP port",L"无效的 UDP 端口",L"無效的 UDP 連接埠"},
        {L"JSON nesting limit exceeded",L"JSON 嵌套深度超出上限",L"JSON 巢狀深度超出上限"},
        {L"List value must be text",L"列表值必须是文本",L"清單值必須是文字"},
        {L"MAC must be a nonzero unicast address",L"MAC 必须是非零单播地址",L"MAC 必須是非零單播位址"},
        {L"No valid backup",L"没有有效备份",L"沒有有效備份"},
        {L"String field required",L"字段必须为字符串",L"欄位必須為字串"},
        {L"Text exceeds limit",L"文本超出长度上限",L"文字超出長度上限"},
        {L"Too many devices",L"设备数量过多",L"裝置數量過多"},
        {L"Too many tags or addresses",L"标签或地址数量过多",L"標籤或位址數量過多"},
        {L"Unknown SSH field",L"未知的 SSH 字段",L"未知的 SSH 欄位"},
        {L"Unknown wake mode",L"未知唤醒方式",L"未知喚醒方式"},
        {L"Unsupported CandyWake file format/version",L"不支持的 CandyWake 文件格式或版本",L"不支援的 CandyWake 檔案格式或版本"},
        {L"Wake address is missing",L"缺少唤醒目标地址",L"缺少喚醒目標位址"},
        {L"Unexpected configuration path",L"配置文件路径异常",L"設定檔路徑異常"},
        {L"Cannot check configuration path",L"无法检查配置文件路径",L"無法檢查設定檔路徑"},
        {L"Cannot create temporary file",L"无法创建临时文件",L"無法建立暫存檔案"},
        {L"Cannot enumerate IPv4 interfaces",L"无法枚举 IPv4 网卡",L"無法列舉 IPv4 網路介面"},
        {L"Cannot open file",L"无法打开文件",L"無法開啟檔案"},
        {L"Could not create ID",L"无法创建设备标识",L"無法建立裝置識別碼"},
        {L"Could not format ID",L"无法格式化标识",L"無法格式化識別碼"},
        {L"Invalid prefix",L"无效的网络前缀",L"無效的網路前綴"},
        {L"Invalid scan IPv4 address",L"无效的扫描 IPv4 地址",L"無效的掃描 IPv4 位址"},
        {L"Invalid scan range",L"无效的扫描范围",L"無效的掃描範圍"},
        {L"Invalid source interface",L"无效的源网卡",L"無效的來源網路介面"},
        {L"Invalid UTF-16",L"无效的 UTF-16 编码",L"無效的 UTF-16 編碼"},
        {L"Invalid UTF-8",L"无效的 UTF-8 编码",L"無效的 UTF-8 編碼"},
        {L"Invalid wake preferences",L"无效的唤醒设置",L"無效的喚醒設定"},
        {L"Pause needs task events",L"暂停所需任务事件不可用",L"暫停所需工作事件無法使用"},
        {L"Pause wait failed",L"暂停等待失败",L"暫停等待失敗"},
        {L"Save failed; existing data not replaced",L"保存失败，原有数据未覆盖",L"儲存失敗，原有資料未覆蓋"},
        {L"Scan /20 to /30 only, within the selected local subnet",L"仅支持所选本地网段内的 /20 至 /30 扫描",L"僅支援所選本機網段內的 /20 至 /30 掃描"},
        {L"Scan range outside selected interface",L"扫描范围超出所选网卡网段",L"掃描範圍超出所選介面網段"},
        {L"Text too large",L"文本过长",L"文字過長"},
        {L"Use an IPv4 CIDR (e.g. 192.168.1.0/24)",L"请输入 IPv4 CIDR（例如 192.168.1.0/24）",L"請輸入 IPv4 CIDR（例如 192.168.1.0/24）"},
        {L"Wake wait failed",L"唤醒等待失败",L"喚醒等待失敗"}
    };
    if(language!=Language::english)for(auto& e:errors)if(text==e.english)return language==Language::traditional?e.traditional:e.simplified;
    if(auto e=find(text))return target(*e);
    // Preserve numeric system details; translate only known, application-authored prefix.
    auto at=text.find(L" (HRESULT ");
    if(at!=std::wstring::npos)if(auto e=find(std::wstring_view(text).substr(0,at)))return std::wstring(target(*e))+text.substr(at);
    constexpr std::wstring_view listen=L"监听失败，请检查端口是否占用或权限限制：";
    if(text.compare(0,listen.size(),listen)==0)return std::wstring(tr(listen.data()))+text.substr(listen.size());
    return text;
}
}
