#include "core.hpp"
#include "probe.hpp"
#include "catalog.hpp"
#include "ui_support.hpp"
#include "task_log.hpp"
#include <commctrl.h>
#include <windowsx.h>
#include <shellapi.h>
#include <cstring>
#include <cmath>
#include <algorithm>
#include <cwctype>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <vector>

using namespace cw;
using namespace cwui;
namespace {
constexpr UINT progressMsg=WM_APP+1, completeMsg=WM_APP+2, probeCompleteMsg=WM_APP+3, columnWidthMsg=WM_APP+4;
constexpr UINT_PTR probeTimerId=0xC4A;
constexpr wchar_t classPrefix[]=L"CandyWake.Window.";
enum ContextId { ctxWake=700,ctxEdit,ctxCopyMac,ctxCopyIp,ctxCopyTarget,ctxProbe,ctxMove,ctxTagAdd,ctxTagRemove,ctxPin,ctxDelete,ctxToggle,ctxScanAdd,ctxAbout,ctxColumns,ctxAdapter,ctxRetry,ctxRestore,ctxExportLog,ctxClearLog,ctxViewLog,ctxDetector,ctxColumnBase=800,ctxColumnsReset=820,ctxTargetAuto=821,ctxScanSortBase=840,ctxScanSortPopup=846,ctxDeviceSortAsc=847,ctxDeviceSortDesc=848,ctxScanIpv6=849,ctxCopyIpv6=850,ctxLangMenu=851,ctxLangAuto=852,ctxLangSimplified=853,ctxLangTraditional=854,ctxLangEnglish=855,ctxThemeMenu=856,ctxThemeAuto=857,ctxThemeLight=858,ctxThemeDark=859,ctxPrivacy=860,ctxWebsite=861,ctxGithub=862 };
struct Menu { HMENU h=CreatePopupMenu(); ~Menu(){if(h)DestroyMenu(h);} };
void large_menu_item(HMENU menu,int id,const wchar_t* text,bool enabled=true,bool checked=false,HMENU submenu=nullptr){
    MENUITEMINFOW item{sizeof item};item.fMask=MIIM_ID|MIIM_FTYPE|MIIM_STATE|MIIM_DATA|MIIM_STRING;
    item.wID=id;item.fType=MFT_OWNERDRAW;item.fState=(enabled?MFS_ENABLED:MFS_DISABLED)|(checked?MFS_CHECKED:MFS_UNCHECKED);
    if(submenu){item.fMask|=MIIM_SUBMENU;item.hSubMenu=submenu;}
    item.dwItemData=reinterpret_cast<ULONG_PTR>(tr(text));item.dwTypeData=const_cast<wchar_t*>(tr(text));
    if(!InsertMenuItemW(menu,static_cast<UINT>(GetMenuItemCount(menu)),TRUE,&item))throw std::runtime_error("无法创建菜单项");
}
constexpr std::array<const wchar_t*,4> scanColumnNames{L"IPv4 地址",L"MAC 地址",L"探测结果",L"IPv6 地址（缓存）"};
constexpr std::array<const wchar_t*,6> scanSortNames{L"IP 地址升序",L"IP 地址降序",L"MAC 地址升序",L"MAC 地址降序",L"有回应优先",L"仅缓存优先"};
bool is_scan_sort(int id){return id>=ctxScanSortBase&&id<ctxScanSortBase+static_cast<int>(scanSortNames.size());}
std::string scan_key(const ScanHit& h){return h.ip?ipv4_text(h.ip):mac_text(h.mac);}
int evidence_rank(const ScanHit& h){
    if(!h.ip)return 9;
    if(h.cache==CacheEvidence::cachedOnly)return 8;
    int cache=h.cache==CacheEvidence::present?0:h.cache==CacheEvidence::changed?1:h.cache==CacheEvidence::absent?2:3;
    return (h.replied?0:4)+cache;
}
void clipboard_text(HWND owner,const std::wstring& text){
    if(!OpenClipboard(owner))throw std::runtime_error("暂时无法打开剪贴板");
    struct Close{~Close(){CloseClipboard();}} close;
    HGLOBAL memory=GlobalAlloc(GMEM_MOVEABLE,(text.size()+1)*sizeof(wchar_t));if(!memory)throw std::runtime_error("无法分配剪贴板");
    void* p=GlobalLock(memory);if(!p){GlobalFree(memory);throw std::runtime_error("无法写入剪贴板");}
    memcpy(p,text.c_str(),(text.size()+1)*sizeof(wchar_t));GlobalUnlock(memory);
    if(!EmptyClipboard()||!SetClipboardData(CF_UNICODETEXT,memory)){GlobalFree(memory);throw std::runtime_error("无法写入剪贴板");}
}

struct ProbeTask{
    std::atomic_bool cancel{false};std::thread thread;bool discard=false,manual=false;
    std::vector<std::pair<std::string,uint32_t>> subjects;std::vector<ProbeReport> reports;std::wstring error;
    ~ProbeTask(){cancel=true;if(thread.joinable())thread.join();}
};
struct Task {
    TaskGate gate;
    std::atomic_bool cancel{false},noticePending{false},smokeContinue{false},pauseRequested{false},pausedAck{false};std::thread thread;bool isScan=false;
    std::vector<size_t> targets;std::vector<WakeResult> wakeResults;std::vector<ScanHit> hits;
    std::mutex pendingMutex;std::vector<ScanHit> pendingHits;std::atomic_size_t done{0},total{0};std::atomic_uint parallelLimit{0},parallelCeiling{0};std::atomic_int cpu{-1};std::atomic_uint wakeGap{0},waitSeconds{0};std::atomic_size_t submitted{0};
    uint32_t broadcast=0;std::wstring error;std::atomic_uint64_t activeMs{0};bool logFailed=false;
    HANDLE cancelEvent=nullptr,stateEvent=nullptr;
    void request_cancel(){cancel=true;if(cancelEvent)SetEvent(cancelEvent);}
    ~Task(){request_cancel();if(thread.joinable())thread.join();if(cancelEvent)CloseHandle(cancelEvent);if(stateEvent)CloseHandle(stateEvent);}
    void signal(HWND w){if(!noticePending.exchange(true))PostMessageW(w,progressMsg,0,0);}
    void progress(HWND w,size_t d,size_t n){size_t prev=done.load();while(prev<d&&!done.compare_exchange_weak(prev,d)){}total=n;signal(w);}
    void discovered(HWND w,const ScanHit& h){{std::lock_guard<std::mutex> lock(pendingMutex);pendingHits.push_back(h);}signal(w);}
};
std::wstring result_text(const WakeResult& r){
    switch(r.state){
    case WakeState::submitted:return tr(L"已提交");
    case WakeState::failed:return tr(L"失败 (")+std::to_wstring(r.error)+L")";
    case WakeState::unsupported:return tr(L"SSH 暂未实现");
    case WakeState::cancelled:return tr(L"已取消");
    case WakeState::disabled:return tr(L"已停用");
    default:return L"";
    }
}
std::wstring lower(std::wstring t){std::transform(t.begin(),t.end(),t.begin(),::towlower);return t;}
std::wstring device_ip(const Device& d){auto ip=probe_target(d);return d.deviceIp?wide(*d.deviceIp):ip?wide(ipv4_text(*ip)):L"";}
std::wstring address(const Device& d){if(d.mode==3){auto it=d.sshText.find("routerHost");return it==d.sshText.end()?L"":wide(it->second);}return wide(d.address());}
std::wstring copy_address(const Device& d,int command){return command==ctxCopyIp?device_ip(d):address(d);}
bool same_address(const std::wstring& first,const std::wstring& second){
    uint32_t a=0,b=0;return first==second||(parse_ipv4(utf8(first),a)&&parse_ipv4(utf8(second),b)&&a==b);
}
std::wstring tags_text(const Device& d){std::wstring t;for(const auto& label:d.tags){if(!t.empty())t+=L" · ";t+=wide(label);}return t;}
HIMAGELIST check_images(int size,bool statusDots=false){
    const int extra=statusDots?std::max(22,size*3/4):0,width=size+extra,states=statusDots?3:1;
    HIMAGELIST image=ImageList_Create(width,size,ILC_COLOR32|ILC_MASK,states*2,0);if(!image)throw std::runtime_error("无法创建触屏勾选组件");
    HDC screen=GetDC(nullptr),dc=CreateCompatibleDC(screen);if(!screen||!dc){if(dc)DeleteDC(dc);if(screen)ReleaseDC(nullptr,screen);ImageList_Destroy(image);throw std::runtime_error("无法创建触屏图像");}
    const COLORREF mask=RGB(255,0,255);HBRUSH bg=CreateSolidBrush(mask);
    for(int state=0;state<states;++state)for(int checked=0;checked<=1;++checked){
        HBITMAP bmp=CreateCompatibleBitmap(screen,width,size);if(!bmp)continue;auto old=SelectObject(dc,bmp);RECT rect{0,0,width,size};FillRect(dc,&rect,bg);
        if(statusDots){
            const COLORREF color=state==1?RGB(0,183,72):state==2?RGB(218,141,15):RGB(155,155,155);
            HBRUSH dot=CreateSolidBrush(color);auto previousBrush=SelectObject(dc,dot);auto previousPen=SelectObject(dc,GetStockObject(NULL_PEN));
            int diameter=std::max(8,size*2/5),left=(extra-diameter)/2,top=(size-diameter)/2;Ellipse(dc,left,top,left+diameter,top+diameter);
            SelectObject(dc,previousPen);SelectObject(dc,previousBrush);DeleteObject(dot);
        }
        const int margin=std::max(3,size/6);RECT box{extra+margin,margin,width-margin,size-margin};DrawFrameControl(dc,&box,DFC_BUTTON,DFCS_BUTTONCHECK|(checked?DFCS_CHECKED:0));
        SelectObject(dc,old);ImageList_AddMasked(image,bmp,mask);DeleteObject(bmp);
    }
    DeleteObject(bg);DeleteDC(dc);ReleaseDC(nullptr,screen);
    if(ImageList_GetImageCount(image)!=states*2){ImageList_Destroy(image);throw std::runtime_error("无法生成勾选图像");}
    return image;
}
// Small antipodal sync glyph: two smooth arcs and arrowheads, no icon font or new DLL.
// Cache only coverage for the current size; blend against the existing header colors on paint.
void refresh_icon(HDC dc,const RECT& bounds,int dpi){
    const int size=std::min({dpi_scale(18,dpi),static_cast<int>(bounds.right-bounds.left)-2,static_cast<int>(bounds.bottom-bounds.top)-2});
    if(size<6)return;
    static int cachedSize=0;static std::vector<uint8_t> mask;static std::vector<uint32_t> pixels;
    const size_t count=static_cast<size_t>(size)*size;
    if(size!=cachedSize){
        mask.assign(count,0);pixels.resize(count);
        auto upper=[](double x,double y){
            const double rsq=x*x+y*y;
            const bool arc=rsq>=5.15*5.15&&rsq<=6.65*6.65&&y<-.36*std::abs(x);
            const bool arrow=y>=-3.3&&y<=0&&std::abs(x-5.9)<=(-y/3.3)*2.2;
            return arc||arrow;
        };
        for(size_t i=0;i<(count+1)/2;++i){
            unsigned covered=0;int x=static_cast<int>(i%size),y=static_cast<int>(i/size);
            for(int sy=0;sy<4;++sy)for(int sx=0;sx<4;++sx){
                double px=(x+(sx+.5)/4)*18/size-9,py=(y+(sy+.5)/4)*18/size-9;
                if(upper(px,py)||upper(-px,-py))++covered;
            }
            mask[i]=mask[count-1-i]=static_cast<uint8_t>(covered);
        }
        cachedSize=size;
    }
    const int left=(bounds.left+bounds.right-size)/2,top=(bounds.top+bounds.bottom-size)/2;
    const COLORREF fg=GetTextColor(dc);COLORREF bg=GetPixel(dc,left+size/2,top+size/2);if(bg==CLR_INVALID)bg=ui_color(COLOR_WINDOW);
    for(size_t i=0;i<count;++i){
        unsigned a=mask[i];auto blend=[&](unsigned f,unsigned b){return (f*a+b*(16-a)+8)/16;};
        pixels[i]=(blend(GetRValue(fg),GetRValue(bg))<<16)|(blend(GetGValue(fg),GetGValue(bg))<<8)|blend(GetBValue(fg),GetBValue(bg));
    }
    BITMAPINFO info{};info.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);info.bmiHeader.biWidth=size;info.bmiHeader.biHeight=-size;info.bmiHeader.biPlanes=1;info.bmiHeader.biBitCount=32;info.bmiHeader.biCompression=BI_RGB;
    StretchDIBits(dc,left,top,size,size,0,0,size,size,pixels.data(),&info,DIB_RGB_COLORS,SRCCOPY);
}
// The same three native header images are shared by the scan and device lists.
HIMAGELIST sort_images(int w,int h){
    // Odd width gives a single exact center pixel; even height permits mirrored rows.
    w=std::max(5,w|1);h=std::max(6,h+(h%2));
    HIMAGELIST images=ImageList_Create(w,h,ILC_COLOR24|ILC_MASK,3,0);if(!images)return nullptr;
    HDC screen=GetDC(nullptr),dc=screen?CreateCompatibleDC(screen):nullptr;
    if(!dc){if(screen)ReleaseDC(nullptr,screen);ImageList_Destroy(images);return nullptr;}
    constexpr COLORREF mask=RGB(255,0,255);HBRUSH bg=CreateSolidBrush(mask),light=CreateSolidBrush(ui_color(COLOR_GRAYTEXT)),dark=CreateSolidBrush(ui_color(COLOR_WINDOWTEXT));
    if(bg&&light&&dark)for(int state=0;state<3;++state){
        HBITMAP bitmap=CreateCompatibleBitmap(screen,w,h);if(!bitmap)break;
        auto old=SelectObject(dc,bitmap);RECT r{0,0,w,h};FillRect(dc,&r,bg);
        const int mid=w/2,radius=std::max(1,mid-w/6),rows=h/2-2;
        for(int y=0;y<rows;++y){
            const int half=rows>1?(y*radius+(rows-1)/2)/(rows-1):0;
            RECT up{mid-half,y+1,mid+half+1,y+2},down{mid-half,h-y-2,mid+half+1,h-y-1};
            FillRect(dc,&up,state==1?dark:light);FillRect(dc,&down,state==2?dark:light);
        }
        SelectObject(dc,old);ImageList_AddMasked(images,bitmap,mask);DeleteObject(bitmap);
    }
    if(bg)DeleteObject(bg);if(light)DeleteObject(light);if(dark)DeleteObject(dark);DeleteDC(dc);ReleaseDC(nullptr,screen);
    if(ImageList_GetImageCount(images)!=3){ImageList_Destroy(images);return nullptr;}return images;
}
constexpr int columnCount=10;
constexpr std::array<const wchar_t*,columnCount> columnNames{L"↻ 状态",L"设备备注",L"MAC 地址",L"唤醒目标地址",L"端口",L"分组",L"标签",L"方式",L"结果",L"设备 IP"};
// Preserve the existing dropdown indices for name, MAC, target address and group.
constexpr std::array<int,columnCount> deviceSortModes{9,1,2,3,5,4,6,7,8,10};
constexpr std::array<const wchar_t*,columnCount+1> deviceSortNames{L"默认顺序",L"备注",L"MAC",L"唤醒目标地址",L"分组",L"端口",L"标签",L"方式",L"结果",L"状态",L"设备 IP"};
struct ColumnLayout{
    std::array<int,columnCount> order{0,1,2,3,4,5,6,7,8,9};
    std::array<int,columnCount> widths{100,148,160,134,76,82,90,94,108,142};
    std::array<int,columnCount> visible{1,1,1,0,1,1,1,1,1,1};
    bool autoTarget=true;
    bool update_target(const Catalog& catalog){
        if(!autoTarget)return false;
        const int next=std::any_of(catalog.devices.begin(),catalog.devices.end(),[](const Device& d){return d.mode==1&&d.useUnicast;})?1:0;
        if(visible[3]==next)return false;visible[3]=next;return true;
    }
    static int minimum(int col){return col==0?90:40;}
    bool valid()const{
        if(order[0]!=0||visible[0]!=1||visible[1]!=1)return false;
        unsigned used=0;for(int i=0;i<columnCount;++i){
            if(order[i]<0||order[i]>=columnCount||(used&(1u<<order[i]))||widths[i]<minimum(i)||widths[i]>1600||(visible[i]!=0&&visible[i]!=1))return false;
            used|=1u<<order[i];
        }return true;
    }
    std::string encode()const{
        std::ostringstream out;out<<"CandyWake-columns-v3\n";
        for(auto* values:{&order,&widths,&visible}){for(int value:*values)out<<value<<" ";out<<"\n";}out<<static_cast<int>(autoTarget)<<"\n";return out.str();
    }
    static std::optional<ColumnLayout> decode(const std::string& value){
        if(value.size()>1024)return {};std::istringstream in(value);std::string version,extra;
        if(!(in>>version)||(version!="CandyWake-columns-v1"&&version!="CandyWake-columns-v2"&&version!="CandyWake-columns-v3"))return {};ColumnLayout result;
        int count=version=="CandyWake-columns-v1"?columnCount-1:columnCount;
        for(auto* values:{&result.order,&result.widths,&result.visible})for(int i=0;i<count;++i)if(!(in>>(*values)[i]))return {};
        // Earlier layouts cannot distinguish default visibility from a manual choice.
        // Preserve their stored preference rather than silently replacing it.
        if(version=="CandyWake-columns-v3"){int mode=0;if(!(in>>mode)||(mode!=0&&mode!=1))return {};result.autoTarget=mode==1;}
        else result.autoTarget=false;
        if(in>>extra||!result.valid())return {};return result;
    }
};
struct App {
    HWND w=nullptr,device=nullptr,scanView=nullptr,status=nullptr,scope=nullptr,progressBar=nullptr,search=nullptr,speed=nullptr,adapterControl=nullptr,cidr=nullptr,groupControl=nullptr,sortControl=nullptr;
    HFONT font=nullptr,wakeFont=nullptr,adapterFont=nullptr;HIMAGELIST checks=nullptr,deviceChecks=nullptr,sortImages=nullptr;HWND headerTip=nullptr,dotTip=nullptr;int dpi=96,dotRow=-1;std::wstring dotText;
    std::map<int,HWND> controls;Catalog catalog;std::vector<WakeResult> states;std::vector<size_t> ordered,shown,retryTargets;
    std::optional<std::string> groupFilter;std::vector<Adapter> nic;std::vector<ScanHit> hits;std::vector<bool> scanChecked;size_t scanSelected=0,scanDone=0,scanTotal=0;uint32_t scanBroadcast=0;int scanSortColumn=-1;bool scanSortDescending=false,scanIpv6Visible=false;std::optional<Device> smokeScanEdit;std::optional<std::string> smokeDeviceEdit;
    struct RowClick{HWND list=nullptr;std::string key;ULONGLONG at=0;POINT point{};};
    std::optional<RowClick> lastClick,pendingDouble;
    std::unique_ptr<Task> task;std::unique_ptr<ProbeTask> probeTask;std::map<std::string,ProbeReport> probeCache;ULONGLONG lastProbe=0,probeDue=0;bool active=false,minimized=false,timerArmed=false;
    std::wstring storePath;HANDLE dataLock=INVALID_HANDLE_VALUE;
    bool scanMode=false,readOnly=false,closing=false,populating=false,smoke=false,selectionDirty=false,restartRequested=false;
    HWND dragHeader=nullptr;int dragStart=0,dragLast=0,dragColumn=-1;bool headerDragging=false,applyingColumns=false,headerRefreshPress=false;int statusHeaderHot=0;
    ColumnLayout columns;
    DisplayPreferences displayPrefs;
    int s(int n)const{return dpi_scale(n,dpi);}
    HWND button(int id,const wchar_t* title,DWORD style=BS_PUSHBUTTON){auto h=control(w,L"BUTTON",title,style|WS_TABSTOP,id,font);controls[id]=h;return h;}
    HWND box(int id,const wchar_t* cls,DWORD style,DWORD ex=0){auto h=control(w,cls,L"",style|WS_TABSTOP,id,font,ex);controls[id]=h;return h;}
    void message(const std::wstring& m){set(status,m);}
    void load(){
        dataLock=CreateFileW((storePath+L".lock").c_str(),GENERIC_READ|GENERIC_WRITE|DELETE,0,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_DELETE_ON_CLOSE,nullptr);
        if(dataLock==INVALID_HANDLE_VALUE){readOnly=true;message(tr(L"数据目录不可写或另一实例正在使用，已进入只读模式。"));}
        DWORD attrs=GetFileAttributesW(storePath.c_str());
        if(attrs==INVALID_FILE_ATTRIBUTES){DWORD err=GetLastError();if(err==ERROR_FILE_NOT_FOUND||err==ERROR_PATH_NOT_FOUND){
            try{if(missing_catalog_with_backup(storePath)){readOnly=true;message(tr(L"主配置缺失，已保护原备份。请在选项中恢复有效备份。"));}}catch(...){readOnly=true;message(tr(L"无法检查配置备份，已禁止写入。"));}return;
        }readOnly=true;message(tr(L"无法读取配置文件，已禁止写入。"));return;}
        try{auto bytes=read_file(storePath);catalog=decode_catalog(bytes,true);states.resize(catalog.devices.size());
            if(!readOnly)try{ensure_catalog_backup(storePath,bytes);}catch(...){readOnly=true;message(tr(L"配置备份不可写，已禁止修改原数据。"));}
        }catch(...){readOnly=true;message(tr(L"配置异常，已进入只读模式。可在选项中恢复有效备份，原文件不会自动覆盖。"));}
    }
    void persist(Catalog next){
        clear_click();
        if(readOnly)throw std::runtime_error("配置只读，未修改原数据");
        normalize(next);save_catalog_file(storePath,next);catalog=std::move(next);selectionDirty=false;retryTargets.clear();states.assign(catalog.devices.size(),{});prune_probes();
        refresh_groups();rebuild_order();populate();if(columns.update_target(catalog))apply_columns();update_scope();
    }
    bool flush_selection(){
        if(!selectionDirty||readOnly)return true;
        try{save_catalog_file(storePath,catalog,false);selectionDirty=false;return true;}
        catch(...){return MessageBoxW(w,tr(L"无法保存最新选择状态，已有设备文件未覆盖。仍然退出？"),tr(L"糖心唤醒"),MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)==IDYES;}
    }
    std::wstring column_path()const{return storePath+L".columns";}
    std::wstring log_path()const{return storePath+L".tasks.log";}
    bool protected_path(const std::wstring& path)const{
        for(auto own:{storePath,storePath+L".bak",storePath+L".lock",column_path(),display_path(storePath),log_path(),schedule_path(storePath),schedule_lock_path(storePath),task_gate_path(storePath)})if(same_file(path,own))return true;
        auto exe=executable_path();auto dir=exe.substr(0,exe.find_last_of(L"\\/" )+1);if(same_file(path,exe)||same_file(path,dir+L"CandyWake-x86.exe")||same_file(path,dir+L"CandyWake-x64.exe"))return true;
        auto leaf=lower(path.substr(path.find_last_of(L"\\/")+1)),storeLeaf=lower(storePath.substr(storePath.find_last_of(L"\\/")+1));
        if(leaf.size()>=4&&leaf.compare(leaf.size()-4,4,L".exe")==0)return true;
        if(leaf.rfind(storeLeaf+L".recovery-",0)==0||leaf.rfind(storeLeaf+L".tmp-",0)==0)return true;
        return false;
    }
    void restore_backup(){
        if(dataLock==INVALID_HANDLE_VALUE)return;
        if(MessageBoxW(w,tr(L"恢复上次有效备份？如果当前配置存在，将另存为恢复前副本，不会直接删除。"),tr(L"恢复备份"),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)!=IDYES)return;
        if(TaskGate gate(task_gate_path(storePath));gate){
        auto next=restore_catalog_backup(storePath);catalog=std::move(next);readOnly=false;selectionDirty=false;retryTargets.clear();states.assign(catalog.devices.size(),{});probeCache.clear();groupFilter.reset();
        update_wake_settings_label();refresh_groups();rebuild_order();populate();if(columns.update_target(catalog))apply_columns();enable();update_scope();message(tr(L"已恢复有效备份；存在原配置时已保留副本。"));
        }else message(tr(L"有任务正在执行，请完成后再恢复备份。"));
    }
    bool confirm_duplicate_macs(const Catalog& next){
        auto n=extra_duplicate_macs(catalog,next);
        return !n||MessageBoxW(w,(tr(L"新增 ")+number(n)+tr(L" 条重复MAC记录。设备仍以独立ID保存，是否保留？")).c_str(),tr(L"重复MAC"),MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)==IDYES;
    }
    int column_slot(int col)const{return static_cast<int>(std::find(columns.order.begin(),columns.order.end(),col)-columns.order.begin());}
    void apply_columns(){
        // Keep native owner-data subitems in physical order. Both header text and row
        // data use the same slot -> field map; never reorder only the native header.
        applyingColumns=true;
        for(int slot=0;slot<columnCount;++slot){
            int col=columns.order[slot];LVCOLUMNW item{};item.mask=LVCF_TEXT;item.pszText=const_cast<wchar_t*>(tr(columnNames[col]));
            ListView_SetColumn(device,slot,&item);
            ListView_SetColumnWidth(device,slot,columns.visible[col]?s(columns.widths[col]):0);
        }
        applyingColumns=false;update_device_headers();clear_dot_tip();update_header_tip();update_scroll_arrows();
        RedrawWindow(device,nullptr,nullptr,RDW_INVALIDATE|RDW_ERASE|RDW_ALLCHILDREN|RDW_UPDATENOW);
    }
    void restore_short_headers(){
        // Only once on layout load, using actual header font/image sizes; manual resize remains unrestricted in-session.
        HWND header=ListView_GetHeader(device);HDC dc=GetDC(header);if(!dc)return;
        auto hf=reinterpret_cast<HFONT>(SendMessageW(header,WM_GETFONT,0,0));auto previous=hf?SelectObject(dc,hf):nullptr;
        int iw=0,ih=0;if(sortImages)ImageList_GetIconSize(sortImages,&iw,&ih);
        const int margin=std::max(0,static_cast<int>(SendMessageW(header,HDM_GETBITMAPMARGIN,0,0)));
        for(int col=1;col<columnCount;++col){
            int length=lstrlenW(columnNames[col]);if(length>3&&current_language()!=Language::english)continue;
            SIZE caption{};if(!GetTextExtentPoint32W(dc,tr(columnNames[col]),lstrlenW(tr(columnNames[col])),&caption))continue;
            int needed=caption.cx+iw+2*margin+s(6);
            if(s(columns.widths[col])<needed)columns.widths[col]=std::min(1600,std::max(76,((needed+s(4))*96+dpi-1)/dpi));
        }
        if(previous)SelectObject(dc,previous);ReleaseDC(header,dc);
    }
    void load_columns(){
        try{
            WIN32_FILE_ATTRIBUTE_DATA info{};auto path=column_path();
            if(GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&info)&&!info.nFileSizeHigh&&info.nFileSizeLow<=1024){
                if(auto loaded=ColumnLayout::decode(read_file(path)))columns=*loaded;else columns=ColumnLayout{};
            }else columns=ColumnLayout{};
        }catch(...){columns=ColumnLayout{};}columns.update_target(catalog);restore_short_headers();apply_columns();
    }
    bool capture_widths(){
        auto old=columns.widths;
        for(int i=0;i<columnCount;++i)if(columns.visible[i]){
            int width=ListView_GetColumnWidth(device,column_slot(i));
            columns.widths[i]=std::clamp(MulDiv(width,96,dpi),ColumnLayout::minimum(i),1600);
        }return old!=columns.widths;
    }
    void save_columns(){
        if(readOnly)return;
        try{save_file(column_path(),columns.encode());}
        catch(...){message(tr(L"列布局仅本次生效，无法保存到磁盘。"));}
    }
    void width_changed(){
        if(applyingColumns||closing)return;
        if(capture_widths())save_columns();update_header_tip();update_scroll_arrows();
    }
    int column_before(HWND header,int x,int moving)const{
        // Compare the visible column centres; hidden columns keep their logical identity.
        for(int col:columns.order)if(col!=0&&col!=moving&&columns.visible[col]){
            RECT r{};if(Header_GetItemRect(header,column_slot(col),&r)&&x<(r.left+r.right)/2)return col;
        }return -1;
    }
    void reorder_column(HWND header,int col,int x){
        if(col<=0||col>=columnCount||!columns.visible[col]||task||closing)return;
        int before=column_before(header,x,col);auto next=columns.order;
        std::vector<int> order(next.begin(),next.end());order.erase(std::find(order.begin(),order.end(),col));
        auto position=before<0?order.end():std::find(order.begin(),order.end(),before);order.insert(position,col);
        std::copy(order.begin(),order.end(),next.begin());if(next==columns.order)return;
        capture_widths();columns.order=next;apply_columns();save_columns();
    }
    void column_action(int cmd){
        if(task||closing)return;
        if(cmd==ctxColumnsReset){columns=ColumnLayout{};columns.update_target(catalog);apply_columns();save_columns();return;}
        if(cmd==ctxTargetAuto){capture_widths();columns.autoTarget=true;if(columns.update_target(catalog))apply_columns();save_columns();return;}
        int col=cmd-ctxColumnBase;if(col<2||col>=columnCount)return;
        capture_widths();if(col==3)columns.autoTarget=false;columns.visible[col]=!columns.visible[col];apply_columns();save_columns();
    }
    void column_items(HMENU menu){
        for(int col=0;col<columnCount;++col)large_menu_item(menu,ctxColumnBase+col,columnNames[col],col>=2,columns.visible[col]!=0);
        large_menu_item(menu,ctxTargetAuto,tr(L"唤醒目标地址（自动）"),true,columns.autoTarget);
        AppendMenuW(menu,MF_SEPARATOR,0,nullptr);large_menu_item(menu,ctxColumnsReset,tr(L"恢复默认列布局"));
    }
    void column_menu(POINT screen,int slot=-1){
        if(task||closing||scanMode)return;
        Menu m;if(!m.h)return;
        if(slot>=0&&slot<columnCount&&!shown.empty()){
            large_menu_item(m.h,ctxDeviceSortAsc,tr(L"按此列升序"));large_menu_item(m.h,ctxDeviceSortDesc,tr(L"按此列降序"));AppendMenuW(m.h,MF_SEPARATOR,0,nullptr);
        }
        column_items(m.h);
        int cmd=TrackPopupMenuEx(m.h,TPM_RETURNCMD|TPM_NONOTIFY|TPM_RIGHTBUTTON,screen.x,screen.y,w,nullptr);
        if(cmd==ctxDeviceSortAsc||cmd==ctxDeviceSortDesc)sort_device_column(slot,cmd==ctxDeviceSortDesc);
        else if(cmd)column_action(cmd);
    }
    int device_sort_mode()const{return static_cast<int>(SendMessageW(sortControl,CB_GETCURSEL,0,0));}
    bool device_sort_descending()const{return SendMessageW(controls.at(descending),BM_GETCHECK,0,0)==BST_CHECKED;}
    void header_indicator(HWND header,int slot,int image){
        HDITEMW item{};item.mask=HDI_FORMAT|HDI_IMAGE;
        if(!Header_GetItem(header,slot,&item))return;
        int fmt=item.fmt&~(HDF_IMAGE|HDF_BITMAP_ON_RIGHT|HDF_SORTUP|HDF_SORTDOWN);
        if(image>=0&&sortImages)fmt|=HDF_IMAGE|HDF_BITMAP_ON_RIGHT;
        if(item.fmt==fmt&&(image<0||item.iImage==image))return;
        item.fmt=fmt;item.iImage=image;Header_SetItem(header,slot,&item);
    }
    void update_device_headers(){
        if(!device||!sortControl)return;
        auto header=ListView_GetHeader(device);int mode=device_sort_mode();bool desc=device_sort_descending();
        for(int slot=0;slot<columnCount;++slot){int col=columns.order[slot];header_indicator(header,slot,!columns.visible[col]?-1:deviceSortModes[col]==mode?(desc?2:1):0);}
    }
    void update_scan_headers(){
        if(!scanView)return;auto header=ListView_GetHeader(scanView);
        for(int i=0;i<static_cast<int>(scanColumnNames.size());++i)header_indicator(header,i,i==3&&!scanIpv6Visible?-1:i!=scanSortColumn?0:scanSortDescending?2:1);
    }
    void sort_scan(int column,bool descending){
        clear_click();
        if(task||closing||column<0||column>=static_cast<int>(scanColumnNames.size())||hits.empty())return;
        // Pair each row with its check state before sorting. Native focus/selection follow IP identity.
        auto oldFocus=ListView_GetNextItem(scanView,-1,LVNI_FOCUSED),oldSelect=ListView_GetNextItem(scanView,-1,LVNI_SELECTED);
        const auto focus=row_key(true,oldFocus),selected=row_key(true,oldSelect);
        std::vector<std::pair<ScanHit,bool>> rows;rows.reserve(hits.size());
        for(size_t i=0;i<hits.size();++i)rows.emplace_back(hits[i],scanChecked.at(i));
        auto less=[&](const ScanHit& a,const ScanHit& b){
            if(column==1&&a.mac!=b.mac)return a.mac<b.mac;
            if(column==2&&evidence_rank(a)!=evidence_rank(b))return evidence_rank(a)<evidence_rank(b);
            if(column==3&&a.ipv6!=b.ipv6)return a.ipv6<b.ipv6;
            if(a.ip!=b.ip)return a.ip<b.ip;
            return a.mac<b.mac;
        };
        std::sort(rows.begin(),rows.end(),[&](const auto& a,const auto& b){return descending?less(b.first,a.first):less(a.first,b.first);});
        ListView_SetItemState(scanView,-1,0,LVIS_SELECTED|LVIS_FOCUSED);
        for(size_t i=0;i<rows.size();++i){hits[i]=rows[i].first;scanChecked[i]=rows[i].second;}
        for(size_t i=0;i<hits.size();++i){UINT state=(focus==scan_key(hits[i])?LVIS_FOCUSED:0)|(selected==scan_key(hits[i])?LVIS_SELECTED:0);if(state)ListView_SetItemState(scanView,static_cast<int>(i),state,LVIS_SELECTED|LVIS_FOCUSED);}
        clear_click();scanSortColumn=column;scanSortDescending=descending;update_scan_headers();
        ListView_EnsureVisible(scanView,0,FALSE);InvalidateRect(scanView,nullptr,FALSE);scan_status();
    }
    void scan_sort_action(int cmd){if(is_scan_sort(cmd))sort_scan((cmd-ctxScanSortBase)/2,(cmd-ctxScanSortBase)%2!=0);}
    void scan_sort_items(HMENU menu){
        for(int i=0;i<static_cast<int>(scanSortNames.size());++i)large_menu_item(menu,ctxScanSortBase+i,scanSortNames[i],!task&&!closing&&!hits.empty());
    }
    void toggle_scan_ipv6(){scanIpv6Visible=!scanIpv6Visible;ListView_SetColumnWidth(scanView,3,scanIpv6Visible?s(390):0);update_scan_headers();update_scroll_arrows();}
    void scan_sort_menu(POINT screen){
        if(closing)return;Menu m;if(!m.h)return;scan_sort_items(m.h);large_menu_item(m.h,ctxScanIpv6,tr(L"显示 IPv6 地址"),true,scanIpv6Visible);
        int selected=TrackPopupMenuEx(m.h,TPM_RETURNCMD|TPM_NONOTIFY|TPM_RIGHTBUTTON,screen.x,screen.y,w,nullptr);
        if(selected==ctxScanIpv6)toggle_scan_ipv6();else scan_sort_action(selected);
    }
    static bool scroll_room(HWND list,bool right){
        SCROLLINFO info{sizeof info,SIF_RANGE|SIF_PAGE|SIF_POS};
        if(!GetScrollInfo(list,SB_HORZ,&info))return false;
        return right?info.nPos<info.nMax-std::max(0,static_cast<int>(info.nPage)-1):info.nPos>info.nMin;
    }
    void update_scroll_arrows(){
        auto left=controls.find(listLeft),right=controls.find(listRight);
        if(left==controls.end()||right==controls.end())return;
        HWND list=scanMode?scanView:device;
        if(!list)return;
        HWND header=ListView_GetHeader(list);RECT r{},h{};GetClientRect(list,&r);GetWindowRect(header,&h);
        MapWindowPoints(list,w,reinterpret_cast<POINT*>(&r),2);MapWindowPoints(nullptr,w,reinterpret_cast<POINT*>(&h),2);
        auto place=[&](HWND button,bool forward){
            bool visible=(!task||scanMode)&&!closing&&scroll_room(list,forward)&&r.right-r.left>=s(80);
            if(!visible){ShowWindow(button,SW_HIDE);return;}
            SetWindowPos(button,HWND_TOP,forward?r.right-s(34):r.left,h.top,s(34),std::max(s(25),static_cast<int>(h.bottom-h.top)),SWP_NOACTIVATE|SWP_SHOWWINDOW);
        };
        place(left->second,false);place(right->second,true);
    }
    void scroll_page(bool right){
        HWND list=scanMode?scanView:device;RECT r{};GetClientRect(list,&r);
        ListView_Scroll(list,(right?1:-1)*std::max(s(40),static_cast<int>(r.right*3/4)),0);update_scroll_arrows();
    }
    std::string row_key(bool scanning,int row)const{
        if(!valid_row(scanning,row))return {};
        return scanning?scan_key(hits[static_cast<size_t>(row)]):catalog.devices[shown[static_cast<size_t>(row)]].id;
    }
    static int row_at(HWND list,POINT point){
        LVHITTESTINFO hit{};hit.pt=point;return ListView_SubItemHitTest(list,&hit);
    }
    static bool checkbox_hit(HWND list,POINT point){LVHITTESTINFO hit{};hit.pt=point;ListView_SubItemHitTest(list,&hit);return (hit.flags&LVHT_ONITEMSTATEICON)!=0;}
    void clear_click(){lastClick.reset();}
    void edit_double(HWND list,int row,const RowClick& click){
        bool scanning=list==scanView;auto key=row_key(scanning,row);
        clear_click();
        if(key.empty()||key!=click.key||closing)return;
        if(task){if(scanning)message(tr(L"请等待扫描结束或取消后编辑。"));return;}
        if(readOnly){message(tr(L"当前为只读模式，无法编辑设备。"));return;}
        if(scanning)edit_scanned(static_cast<size_t>(row));
        else{auto index=shown.at(static_cast<size_t>(row));if(smoke)smokeDeviceEdit=catalog.devices[index].id;else edit({index});}
    }
    static LRESULT CALLBACK list_proc(HWND h,UINT msg,WPARAM wp,LPARAM lp,UINT_PTR id,DWORD_PTR data){
        auto* a=reinterpret_cast<App*>(data);bool scanning=h==a->scanView;
        if(msg==WM_LBUTTONDBLCLK){
            POINT point{GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};int row=row_at(h,point);auto key=a->row_key(scanning,row);
            if(!key.empty()&&!a->closing){
                a->clear_click();
                if(checkbox_hit(h,point))key.clear(); // explicit checkbox already handled on the first click
                a->pendingDouble=RowClick{h,std::move(key),GetTickCount64(),point};SetCapture(h);return 0;
            }
        }
        if(msg==WM_LBUTTONUP&&a->pendingDouble&&a->pendingDouble->list==h){
            auto click=std::move(*a->pendingDouble);a->pendingDouble.reset();if(GetCapture()==h)ReleaseCapture();
            a->edit_double(h,row_at(h,{GET_X_LPARAM(lp),GET_Y_LPARAM(lp)}),click);return 0;
        }
        if((msg==WM_CAPTURECHANGED||msg==WM_CANCELMODE||msg==WM_NCDESTROY)&&a->pendingDouble&&a->pendingDouble->list==h)a->pendingDouble.reset();
        NMHDR* notice=msg==WM_NOTIFY?reinterpret_cast<NMHDR*>(lp):nullptr;
        if(notice&&a->dotTip&&notice->hwndFrom==a->dotTip)return a->notify(notice);
        bool headerNotice=notice&&h==a->device&&notice->hwndFrom==ListView_GetHeader(h)&&!a->applyingColumns;
        if(notice&&notice->hwndFrom==ListView_GetHeader(h)&&notice->code==NM_CUSTOMDRAW&&(headerNotice||dark_palette())){
            const auto* draw=reinterpret_cast<NMCUSTOMDRAW*>(notice);
            if(draw->dwDrawStage==CDDS_PREPAINT)return CDRF_NOTIFYITEMDRAW;
            if(draw->dwDrawStage==CDDS_ITEMPREPAINT&&draw->dwItemSpec==0&&!scanning){a->draw_status_header(*draw);return CDRF_SKIPDEFAULT;}
            if(paint_dark_header(*draw))return CDRF_SKIPDEFAULT;
        }
        if(headerNotice&&(notice->code==HDN_BEGINTRACKW||notice->code==HDN_BEGINTRACKA||notice->code==HDN_ITEMCHANGINGW||notice->code==HDN_ITEMCHANGINGA)){
            auto* event=reinterpret_cast<NMHEADERW*>(notice);int slot=event->iItem;
            if(slot>=0&&slot<columnCount){
                int col=a->columns.order[slot];
                bool begin=notice->code==HDN_BEGINTRACKW||notice->code==HDN_BEGINTRACKA;
                bool changingWidth=event->pitem&&(event->pitem->mask&HDI_WIDTH);
                if(!a->columns.visible[col]&&(begin||changingWidth))return TRUE;
                if(changingWidth)event->pitem->cxy=std::clamp(event->pitem->cxy,a->s(ColumnLayout::minimum(col)),a->s(1600));
            }
        }
        LRESULT result=DefSubclassProc(h,msg,wp,lp);
        if(headerNotice&&(notice->code==HDN_ENDTRACKW||notice->code==HDN_ENDTRACKA||notice->code==HDN_DIVIDERDBLCLICKW||notice->code==HDN_DIVIDERDBLCLICKA))PostMessageW(a->w,columnWidthMsg,0,0);
        if(h==a->device){
            if(msg==WM_MOUSEMOVE)a->dot_hover(wp,lp);
            else if(msg==WM_MOUSELEAVE||msg==WM_LBUTTONDOWN||msg==WM_RBUTTONDOWN||msg==WM_HSCROLL||msg==WM_VSCROLL||msg==LVM_SCROLL||msg==LVM_SETITEMCOUNT||msg==WM_MOUSEWHEEL||msg==WM_KEYDOWN||msg==WM_SIZE||msg==WM_ENABLE||msg==WM_SHOWWINDOW)a->clear_dot_tip();
        }
        if(msg==WM_HSCROLL||msg==LVM_SCROLL||msg==WM_SIZE||msg==LVM_SETCOLUMNWIDTH||msg==LVM_SETITEMCOUNT||msg==WM_KEYDOWN||msg==WM_MOUSEWHEEL)a->update_scroll_arrows();
        if(msg==WM_NCDESTROY)RemoveWindowSubclass(h,list_proc,id);
        return result;
    }
    RECT refresh_rect(RECT cell)const{cell.right=std::min(cell.right,cell.left+s(28));return cell;}
    bool refresh_hit(HWND header,POINT point)const{
        RECT cell{};if(!Header_GetItemRect(header,0,&cell))return false;cell=refresh_rect(cell);return PtInRect(&cell,point)!=FALSE;
    }
    void invalidate_status_header(HWND header)const{RECT r{};if(Header_GetItemRect(header,0,&r))InvalidateRect(header,&r,FALSE);}
    void status_header_hover(HWND header,POINT point){
        HDHITTESTINFO hit{};hit.pt=point;
        const int part=!task&&!closing&&SendMessageW(header,HDM_HITTEST,0,reinterpret_cast<LPARAM>(&hit))==0&&(hit.flags&HHT_ONHEADER)&&!(hit.flags&(HHT_ONDIVIDER|HHT_ONDIVOPEN))?(refresh_hit(header,point)?1:2):0;
        if(part==statusHeaderHot)return;statusHeaderHot=part;invalidate_status_header(header);
        if(part){TRACKMOUSEEVENT track{sizeof track,TME_LEAVE,header,0};TrackMouseEvent(&track);}
    }
    void draw_status_header(const NMCUSTOMDRAW& draw)const{
        // Only this split cell overrides native header painting. Both hit testing and painting share its bounds.
        const auto header=draw.hdr.hwndFrom;const auto dc=draw.hdc;
        RECT cell=draw.rc,left=refresh_rect(cell),right=cell;right.left=left.right;
        const int saved=SaveDC(dc);if(!saved)return;
        HIGHCONTRASTW contrast{sizeof contrast};SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof contrast,&contrast,0);
        const bool highContrast=(contrast.dwFlags&HCF_HIGHCONTRASTON)!=0;
        const auto base=ui_color(COLOR_WINDOW),accent=ui_color(COLOR_HIGHLIGHT);
        auto mix=[&](int weight){return RGB((GetRValue(base)*(4-weight)+GetRValue(accent)*weight)/4,(GetGValue(base)*(4-weight)+GetGValue(accent)*weight)/4,(GetBValue(base)*(4-weight)+GetBValue(accent)*weight)/4);};
        auto paint=[&](RECT r,int part){
            const bool hot=!task&&!closing&&statusHeaderHot==part;
            const bool pressed=hot&&dragHeader==header&&dragColumn==0&&!headerDragging&&headerRefreshPress==(part==1);
            if(hot&&!highContrast){auto brush=CreateSolidBrush(mix(pressed?2:1));if(brush){FillRect(dc,&r,brush);DeleteObject(brush);}else FillRect(dc,&r,ui_brush(COLOR_WINDOW));}
            else FillRect(dc,&r,ui_brush(hot?COLOR_HIGHLIGHT:COLOR_WINDOW));
            SetTextColor(dc,hot&&highContrast?ui_color(COLOR_HIGHLIGHTTEXT):ui_color(COLOR_WINDOWTEXT));
        };
        if(auto hf=SendMessageW(header,WM_GETFONT,0,0))SelectObject(dc,reinterpret_cast<HFONT>(hf));
        SetBkMode(dc,TRANSPARENT);
        paint(left,1);refresh_icon(dc,left,dpi);
        paint(right,2);RECT text=right;text.left+=s(4);
        int iw=0,ih=0;if(sortImages&&ImageList_GetIconSize(sortImages,&iw,&ih)){
            int x=right.right-s(4)-iw,y=(right.top+right.bottom-ih)/2;
            text.right=x-s(3);ImageList_Draw(sortImages,device_sort_mode()==9?(device_sort_descending()?2:1):0,dc,x,y,ILD_TRANSPARENT);
        }
        DrawTextW(dc,tr(L"状态"),-1,&text,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);
        RECT divider{left.right-1,cell.top,left.right,cell.bottom};FillRect(dc,&divider,ui_brush(COLOR_3DFACE));
        divider={cell.right-1,cell.top,cell.right,cell.bottom};FillRect(dc,&divider,ui_brush(COLOR_3DFACE));
        divider={cell.left,cell.bottom-1,cell.right,cell.bottom};FillRect(dc,&divider,ui_brush(COLOR_3DFACE));
        RestoreDC(dc,saved);
    }
    static LRESULT CALLBACK header_proc(HWND h,UINT msg,WPARAM wp,LPARAM lp,UINT_PTR id,DWORD_PTR data){
        auto* a=reinterpret_cast<App*>(data);HWND list=GetParent(h);
        auto screen_x=[&]{POINT p{GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};ClientToScreen(h,&p);return static_cast<int>(p.x);};
        if(list==a->device){
            if(msg==WM_MOUSEMOVE||msg==WM_LBUTTONDOWN||msg==WM_LBUTTONDBLCLK||msg==WM_LBUTTONUP)a->status_header_hover(h,{GET_X_LPARAM(lp),GET_Y_LPARAM(lp)});
            else if(msg==WM_MOUSELEAVE||msg==WM_CANCELMODE||msg==WM_CAPTURECHANGED||msg==WM_SHOWWINDOW){
                if(a->statusHeaderHot){a->statusHeaderHot=0;a->invalidate_status_header(h);}
            }
        }
        if(msg==WM_RBUTTONUP){POINT p{GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};HDHITTESTINFO hit{};hit.pt=p;int slot=static_cast<int>(SendMessageW(h,HDM_HITTEST,0,reinterpret_cast<LPARAM>(&hit)));ClientToScreen(h,&p);if(list==a->device)a->column_menu(p,slot);else if(list==a->scanView)a->scan_sort_menu(p);return 0;}
        if((msg==WM_LBUTTONDOWN||(msg==WM_LBUTTONDBLCLK&&list==a->device))&&!a->closing&&(!a->task||list==a->scanView)){
            HDHITTESTINFO hit{};hit.pt={GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};int column=static_cast<int>(SendMessageW(h,HDM_HITTEST,0,reinterpret_cast<LPARAM>(&hit)));
            // Keep the native column-width divider and all keyboard handling.
            if(column>=0&&(msg==WM_LBUTTONDOWN||column==0)&&(hit.flags&HHT_ONHEADER)&&!(hit.flags&(HHT_ONDIVIDER|HHT_ONDIVOPEN))){
                a->dragHeader=h;a->dragStart=a->dragLast=screen_x();a->dragColumn=column;a->headerDragging=false;a->headerRefreshPress=list==a->device&&column==0&&a->refresh_hit(h,hit.pt);SetCapture(h);if(list==a->device&&column==0)a->invalidate_status_header(h);return 0;
            }
        }
        if(a->dragHeader==h){
            if(msg==WM_MOUSEMOVE){
                int x=screen_x();if(!a->headerDragging&&abs(x-a->dragStart)>=std::max(4,GetSystemMetrics(SM_CXDRAG))){a->headerDragging=true;if(list==a->device&&a->dragColumn==0)a->invalidate_status_header(h);}
                if(a->headerDragging){
                    if(list==a->device){
                        if(a->dragColumn>0)SendMessageW(h,HDM_SETHOTDIVIDER,TRUE,lp);
                    }else{ListView_Scroll(list,a->dragLast-x,0);a->dragLast=x;a->update_scroll_arrows();}
                }return 0;
            }
            if(msg==WM_LBUTTONUP){
                bool click=!a->headerDragging;int column=a->dragColumn;a->dragHeader=nullptr;
                if(list==a->device)SendMessageW(h,HDM_SETHOTDIVIDER,FALSE,-1);
                if(GetCapture()==h)ReleaseCapture();
                if(list==a->device&&column==0){a->status_header_hover(h,{GET_X_LPARAM(lp),GET_Y_LPARAM(lp)});a->invalidate_status_header(h);}
                if(!click&&list==a->device){if(column>=0&&column<columnCount)a->reorder_column(h,a->columns.order[column],GET_X_LPARAM(lp));return 0;}
                HDHITTESTINFO hit{};hit.pt={GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};
                if(click&&SendMessageW(h,HDM_HITTEST,0,reinterpret_cast<LPARAM>(&hit))==column&&(hit.flags&HHT_ONHEADER)){
                    if(list==a->device&&column==0){
                        const bool refresh=a->refresh_hit(h,hit.pt);
                        if(refresh!=a->headerRefreshPress)return 0;
                        if(refresh){a->start_probe(a->visible_probe_targets(),true);return 0;}
                    }
                    NMLISTVIEW event{};event.hdr.hwndFrom=list;event.hdr.idFrom=GetDlgCtrlID(list);event.hdr.code=LVN_COLUMNCLICK;event.iSubItem=column;
                    SendMessageW(a->w,WM_NOTIFY,event.hdr.idFrom,reinterpret_cast<LPARAM>(&event));
                }return 0;
            }
            if(msg==WM_CAPTURECHANGED||msg==WM_CANCELMODE||msg==WM_NCDESTROY){a->dragHeader=nullptr;if(list==a->device&&msg!=WM_NCDESTROY)SendMessageW(h,HDM_SETHOTDIVIDER,FALSE,-1);if(GetCapture()==h)ReleaseCapture();}
        }
        if(msg==WM_NCDESTROY)RemoveWindowSubclass(h,header_proc,id);
        return DefSubclassProc(h,msg,wp,lp);
    }
    void style_combo(HWND combo,HFONT selectedFont,int rowHeight,int selectionHeight){
        SendMessageW(combo,WM_SETFONT,reinterpret_cast<WPARAM>(selectedFont),TRUE);
        SendMessageW(combo,CB_SETITEMHEIGHT,0,s(rowHeight));
        SendMessageW(combo,CB_SETITEMHEIGHT,static_cast<WPARAM>(-1),s(selectionHeight));
    }
    void paint_reverse(HWND h,HDC dc){
        RECT r{};GetClientRect(h,&r);FillRect(dc,&r,ui_brush(COLOR_BTNFACE));
        int width=0,height=0;ImageList_GetIconSize(checks,&width,&height);
        bool enabled=IsWindowEnabled(h)!=FALSE;
        int index=SendMessageW(h,BM_GETCHECK,0,0)==BST_CHECKED?1:0;
        ImageList_Draw(checks,index,dc,r.left,r.top+(r.bottom-r.top-height)/2,enabled?ILD_NORMAL:ILD_BLEND50);
        r.left+=width;SetTextColor(dc,ui_color(enabled?COLOR_BTNTEXT:COLOR_GRAYTEXT));SetBkMode(dc,TRANSPARENT);
        auto old=SelectObject(dc,font);DrawTextW(dc,tr(L"逆序"),-1,&r,DT_SINGLELINE|DT_VCENTER|DT_NOPREFIX);SelectObject(dc,old);
        if(GetFocus()==h&&!(SendMessageW(h,WM_QUERYUISTATE,0,0)&UISF_HIDEFOCUS)){RECT focus=r;InflateRect(&focus,-1,-s(7));DrawFocusRect(dc,&focus);}
    }
    static LRESULT CALLBACK reverse_proc(HWND h,UINT msg,WPARAM wp,LPARAM lp,UINT_PTR id,DWORD_PTR data){
        auto* a=reinterpret_cast<App*>(data);
        if(msg==WM_PAINT){PAINTSTRUCT ps{};HDC dc=BeginPaint(h,&ps);if(dc)a->paint_reverse(h,dc);EndPaint(h,&ps);return 0;}
        if(msg==WM_PRINTCLIENT){a->paint_reverse(h,reinterpret_cast<HDC>(wp));return 0;}
        if(msg==WM_ERASEBKGND)return 1;
        LRESULT result=DefSubclassProc(h,msg,wp,lp);
        if(msg==BM_SETCHECK||msg==BM_CLICK||msg==WM_LBUTTONUP||msg==WM_KEYUP||msg==WM_ENABLE||msg==WM_SETFOCUS||msg==WM_KILLFOCUS||msg==WM_UPDATEUISTATE)InvalidateRect(h,nullptr,FALSE);
        if(msg==WM_NCDESTROY)RemoveWindowSubclass(h,reverse_proc,id);
        return result;
    }
    void restyle(){
        const bool before=dark_palette();refresh_palette(displayPrefs.theme);
        if(before!=dark_palette()&&device&&scanView){auto replacement=sort_images(s(12),s(14));if(replacement){auto old=sortImages;sortImages=replacement;Header_SetImageList(ListView_GetHeader(device),sortImages);Header_SetImageList(ListView_GetHeader(scanView),sortImages);if(old)ImageList_Destroy(old);update_device_headers();update_scan_headers();}}
        apply_palette(w);refresh_detector_palette();HWND popup=GetLastActivePopup(w);if(popup!=w&&IsWindow(popup))apply_palette(popup);
    }
    void init_list(HWND list){
        ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_LABELTIP);
        ListView_SetImageList(list,list==device?deviceChecks:checks,LVSIL_STATE);ListView_SetCallbackMask(list,LVIS_STATEIMAGEMASK);
        if(sortImages)Header_SetImageList(ListView_GetHeader(list),sortImages);
        if(list==device)ListView_SetExtendedListViewStyleEx(list,LVS_EX_INFOTIP,LVS_EX_INFOTIP);
        if(!SetWindowSubclass(list,list_proc,1,reinterpret_cast<DWORD_PTR>(this))||
           !SetWindowSubclass(ListView_GetHeader(list),header_proc,1,reinterpret_cast<DWORD_PTR>(this)))throw std::runtime_error("无法初始化横向列表操作");
    }
    void create(){
        HDC dc=GetDC(w);dpi=dc?GetDeviceCaps(dc,LOGPIXELSX):96;if(dc)ReleaseDC(w,dc);
        font=CreateFontW(-MulDiv(current_language()==Language::english?10:12,dpi,72),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Microsoft YaHei UI");
        if(!font)font=static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));checks=check_images(s(34));deviceChecks=check_images(s(34),true);sortImages=sort_images(s(12),s(14));
        scope=control(w,L"STATIC",L"",SS_RIGHT|SS_CENTERIMAGE,0,font);
        button(manage,tr(L"设备管理"));button(scanPage,tr(L"网段扫描"));button(optionsMenu,tr(L"选项"));button(toolsMenu,tr(L"工具"));button(addDevice,tr(L"新增设备"));button(editDevice,tr(L"编辑选中"));button(delDevice,tr(L"删除选中"));
        button(selectAll,tr(L"全选当前"));button(clearAll,tr(L"取消全选"));button(invertSelection,tr(L"反选当前"));button(importFile,tr(L"导入"));button(exportFile,tr(L"导出"));
        button(wakeSelected,tr(L"唤醒选中"));wakeFont=CreateFontW(-MulDiv(14,dpi,72),0,0,0,FW_SEMIBOLD,0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Microsoft YaHei UI");if(wakeFont)SendMessageW(controls[wakeSelected],WM_SETFONT,reinterpret_cast<WPARAM>(wakeFont),TRUE);button(scheduleWake,tr(L"定时唤醒"));set_button_role(controls[wakeSelected],1);set_button_role(controls[scheduleWake],2);button(wakeSettings,tr(L"分批设置"));button(cancelTask,tr(L"取消任务"));button(moveGroup,tr(L"移至分组"));button(tagsManage,tr(L"标签管理"));button(pinSelected,tr(L"置顶/取消"));
        groupControl=box(groupList,L"LISTBOX",LBS_NOTIFY|LBS_OWNERDRAWFIXED|LBS_HASSTRINGS|LBS_NOINTEGRALHEIGHT|WS_VSCROLL,WS_EX_CLIENTEDGE);
        button(newGroup,tr(L"新建"));button(renameGroup,tr(L"重命名"));button(delGroup,tr(L"删除分组"));
        search=box(searchEdit,L"EDIT",ES_AUTOHSCROLL,WS_EX_CLIENTEDGE);limit(search,256);SendMessageW(search,EM_SETCUEBANNER,TRUE,reinterpret_cast<LPARAM>(tr(L"搜索备注 / MAC / IP / 分组 / 标签")));
        speed=box(speedBox,L"COMBOBOX",CBS_DROPDOWNLIST|WS_VSCROLL);for(const wchar_t* t:{tr(L"低性能"),tr(L"默认（自动）"),tr(L"高性能")})SendMessageW(speed,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(tr(t)));SendMessageW(speed,CB_SETCURSEL,1,0);
        sortControl=box(sortBox,L"COMBOBOX",CBS_DROPDOWNLIST|WS_VSCROLL);for(const wchar_t* t:deviceSortNames)SendMessageW(sortControl,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(tr(t)));SendMessageW(sortControl,CB_SETCURSEL,0,0);
        button(descending,tr(L"逆序"),BS_AUTOCHECKBOX);
        if(!SetWindowSubclass(controls[descending],reverse_proc,1,reinterpret_cast<DWORD_PTR>(this)))throw std::runtime_error("无法初始化逆序复选框");
        for(HWND combo:{sortControl,speed})style_combo(combo,font,32,29);
        device=box(deviceList,WC_LISTVIEWW,LVS_REPORT|LVS_SHOWSELALWAYS|LVS_OWNERDATA|LVS_SHAREIMAGELISTS|LVS_SINGLESEL,WS_EX_CLIENTEDGE);init_list(device);
        for(int i=0;i<columnCount;++i)add_column(device,i,columnNames[i],s(columns.widths[i]));
        make_header_tip();make_dot_tip();
        adapterControl=box(adaptersBox,L"COMBOBOX",CBS_DROPDOWNLIST|WS_VSCROLL);adapterFont=CreateFontW(-MulDiv(14,dpi,72),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Microsoft YaHei UI");style_combo(adapterControl,adapterFont?adapterFont:font,38,32);cidr=box(cidrEdit,L"EDIT",ES_AUTOHSCROLL,WS_EX_CLIENTEDGE);limit(cidr,32);
        button(scanRefresh,tr(L"刷新网卡"));button(scanStart,tr(L"开始扫描"));button(scanAdd,tr(L"添加选中"));button(scanSelect,tr(L"全选"));button(scanClear,tr(L"取消全选"));
        progressBar=control(w,PROGRESS_CLASSW,L"",PBS_SMOOTH,scanProgress,font);controls[scanProgress]=progressBar;SendMessageW(progressBar,PBM_SETRANGE32,0,1);
        scanView=box(scanList,WC_LISTVIEWW,LVS_REPORT|LVS_SHOWSELALWAYS|LVS_OWNERDATA|LVS_SHAREIMAGELISTS|LVS_SINGLESEL,WS_EX_CLIENTEDGE);init_list(scanView);
        add_column(scanView,0,scanColumnNames[0],s(230));add_column(scanView,1,scanColumnNames[1],s(250));add_column(scanView,2,scanColumnNames[2],s(220));add_column(scanView,3,scanColumnNames[3],0);update_scan_headers();
        button(listLeft,L"‹");button(listRight,L"›");ShowWindow(controls[listLeft],SW_HIDE);ShowWindow(controls[listRight],SW_HIDE);
        status=control(w,L"STATIC",tr(L"就绪 · 执行完即停"),SS_LEFT|SS_CENTERIMAGE,0,font);
        load();update_wake_settings_label();load_columns();refresh_groups();rebuild_order();populate();view(false);if(!readOnly)selection_status();apply_palette(w);
    }
    int icon_button_width(int id,int minimum)const{
        HDC dc=GetDC(w);if(!dc)return s(minimum);
        auto old=SelectObject(dc,reinterpret_cast<HFONT>(SendMessageW(controls.at(id),WM_GETFONT,0,0)));
        int required=0;
        auto measure=[&](const wchar_t* text){SIZE extent{};if(GetTextExtentPoint32W(dc,text,lstrlenW(text),&extent))required=std::max(required,static_cast<int>(extent.cx));};
        if(id==wakeSelected){measure(tr(L"唤醒选中"));measure(tr(L"暂停唤醒"));measure(tr(L"继续唤醒"));}
        else measure(tr(L"定时唤醒"));
        SelectObject(dc,old);ReleaseDC(w,dc);
        return std::max(s(minimum),required+s(44));
    }
    void layout(){
        if(!status)return;
        RECT r{};GetClientRect(w,&r);int width=r.right,height=r.bottom,margin=s(12),gap=s(6),bh=s(40),y=margin;
        int x=margin;
        auto buttonWidth=[&](int id,int size){if(id==wakeSelected||id==scheduleWake)return icon_button_width(id,size);if(current_language()!=Language::english)return s(size);auto caption=input(controls[id]);SIZE extent{};HDC dc=GetDC(w);if(dc){auto f=SendMessageW(controls[id],WM_GETFONT,0,0);auto old=SelectObject(dc,reinterpret_cast<HFONT>(f));GetTextExtentPoint32W(dc,caption.c_str(),static_cast<int>(caption.size()),&extent);SelectObject(dc,old);ReleaseDC(w,dc);}return std::max(s(size),static_cast<int>(extent.cx)+s(id==wakeSelected||id==scheduleWake?38:22));};
        auto place=[&](int id,int size){int actual=buttonWidth(id,size);move(controls[id],x,y,actual,bh);x+=actual+gap;};
        place(manage,104);place(scanPage,104);place(optionsMenu,80);place(toolsMenu,80);
        if(!scanMode){place(importFile,68);place(exportFile,68);}
        if(width-x-margin<s(260)){x=margin;y+=bh+gap;}
        move(scope,x,y,std::max(0,width-x-margin),bh);
        y+=bh+gap;
        if(scanMode){
            move(adapterControl,margin,y+s(2),std::max(s(190),width-2*margin-s(110)),s(275));move(controls[scanRefresh],width-margin-s(102),y,s(102),bh);
            y+=bh+gap;x=margin;move(cidr,x,y,s(152),bh);x+=s(152)+gap;
            move(speed,x,y,s(144),s(180));SendMessageW(speed,CB_SETITEMHEIGHT,static_cast<WPARAM>(-1),s(34));x+=s(144)+gap;for(auto p:std::array<std::pair<int,int>,5>{{{scanStart,90},{cancelTask,90},{scanAdd,90},{scanSelect,66},{scanClear,96}}}){if(x+buttonWidth(p.first,p.second)>width-margin){x=margin;y+=bh+gap;}place(p.first,p.second);}
            y+=bh+gap;move(progressBar,margin,y,width-2*margin,s(12));y+=s(12)+gap;move(scanView,margin,y,width-2*margin,height-y-s(45));
        }else{
            int side=s(176),right=margin+side+gap;
            move(groupControl,margin,y,side,height-y-s(130));
            move(controls[newGroup],margin,height-s(124),s(84),bh);move(controls[renameGroup],margin+s(90),height-s(124),s(86),bh);
            move(controls[delGroup],margin,height-s(82),side,bh);
            x=right;
            auto wrap=[&](int id,int size){if(x+buttonWidth(id,size)>width-margin&&x>right){x=right;y+=bh+gap;}place(id,size);};
            for(auto p:std::vector<std::pair<int,int>>{{addDevice,92},{editDevice,94},{delDevice,94},{moveGroup,94},{tagsManage,94},{pinSelected,94}})wrap(p.first,p.second);
            y+=bh+gap;x=right;for(auto p:std::vector<std::pair<int,int>>{{selectAll,94},{invertSelection,94},{clearAll,94},{wakeSelected,114},{scheduleWake,102},{wakeSettings,102},{cancelTask,94}})wrap(p.first,p.second);
            y+=bh+gap;
            int available=width-right-margin;
            int searchWidth=std::max(s(160),available-s(340));move(search,right,y,searchWidth,bh);
            x=right+searchWidth+gap;move(sortControl,x,y+s(3),s(102),s(180));x+=s(102)+gap;place(descending,70);move(speed,x,y+s(3),s(144),s(180));SendMessageW(speed,CB_SETITEMHEIGHT,static_cast<WPARAM>(-1),s(29));
            y+=bh+gap;move(device,right,y,width-right-margin,height-y-s(45));
        }
        move(status,margin,height-s(40),width-2*margin,s(34));update_header_tip();update_scroll_arrows();
    }
    void view(bool scanning){
        clear_click();if(scanning)pause_probe();scanMode=scanning;style_combo(speed,scanning&&adapterFont?adapterFont:font,scanning?38:32,scanning?34:29);int normal=scanning?SW_HIDE:SW_SHOW,other=scanning?SW_SHOW:SW_HIDE;
        for(int id:{deviceList,addDevice,editDevice,delDevice,importFile,exportFile,selectAll,clearAll,invertSelection,searchEdit,wakeSelected,scheduleWake,wakeSettings,groupList,newGroup,renameGroup,delGroup,moveGroup,tagsManage,pinSelected,sortBox,descending})ShowWindow(controls[id],normal);
        for(int id:{scanList,adaptersBox,cidrEdit,scanStart,scanAdd,scanSelect,scanClear,scanRefresh})ShowWindow(controls[id],other);
        show_scan_progress();
        layout();enable();update_scope();if(scanning&&nic.empty()&&!task&&!smoke)refresh_adapters();if(!scanning)arm_probe();
    }
    void enable(){
        const bool idle=!task,write=idle&&!readOnly,scanning=task&&task->isScan&&!closing;
        for(int id:{manage,scanPage,optionsMenu,toolsMenu,deviceList,searchEdit,speedBox,selectAll,clearAll,invertSelection,groupList,sortBox,descending,adaptersBox,cidrEdit,scanRefresh})EnableWindow(controls[id],idle);
        for(int id:{addDevice,editDevice,delDevice,importFile,scanAdd,exportFile,newGroup,renameGroup,delGroup,moveGroup,tagsManage,pinSelected})EnableWindow(controls[id],write);
        for(int id:{scanList,scanSelect,scanClear})EnableWindow(controls[id],idle||scanning);
        EnableWindow(controls[wakeSettings],write);EnableWindow(controls[scheduleWake],write);
        bool waking=task&&!task->isScan&&!closing&&!task->cancel;
        EnableWindow(controls[wakeSelected],write||waking);set(controls[wakeSelected],waking?(task->pauseRequested?tr(L"继续唤醒"):tr(L"暂停唤醒")):tr(L"唤醒选中"));EnableWindow(controls[scanStart],idle&&!nic.empty());EnableWindow(controls[cancelTask],!idle&&!task->cancel);update_scroll_arrows();
    }
    void refresh_groups(){
        populating=true;SendMessageW(groupControl,LB_RESETCONTENT,0,0);
        std::map<std::string,size_t> totals;for(auto& d:catalog.devices)++totals[d.group];
        auto add=[&](const std::wstring& title,size_t count){auto t=title+L" ("+number(count)+L")";SendMessageW(groupControl,LB_ADDSTRING,0,reinterpret_cast<LPARAM>(t.c_str()));};
        add(tr(L"全部设备"),catalog.devices.size());add(tr(L"默认分组"),totals[""]);
        int index=groupFilter?1:0;bool found=!groupFilter||groupFilter->empty();
        for(size_t i=0;i<catalog.groups.size();++i){const auto& name=catalog.groups[i];add(wide(name),totals[name]);if(groupFilter&&*groupFilter==name){index=static_cast<int>(i)+2;found=true;}}
        if(!found){groupFilter.reset();index=0;}SendMessageW(groupControl,LB_SETCURSEL,index,0);populating=false;
    }
    void rebuild_order(){
        ordered.resize(catalog.devices.size());for(size_t i=0;i<ordered.size();++i)ordered[i]=i;
        int mode=device_sort_mode();bool reverse=device_sort_descending();const auto now=GetTickCount64();
        std::vector<std::wstring> keys;
        if(mode>0){keys.reserve(ordered.size());for(size_t i=0;i<catalog.devices.size();++i){const auto& d=catalog.devices[i];
            switch(mode){
            case 1:keys.push_back(lower(wide(d.name)));break;
            case 2:keys.push_back(wide(d.mac));break;
            case 3:{auto v=address(d);uint32_t ip=0;if(parse_ipv4(utf8(v),ip)){auto num=std::to_wstring(ip);keys.push_back(std::wstring(10-num.size(),L'0')+num);}else keys.push_back(L"~"+lower(v));break;}
            case 4:keys.push_back(lower(wide(d.group)));break;
            case 5:{auto num=std::to_wstring(d.port);keys.push_back(d.mode==1?std::wstring(5-num.size(),L'0')+num:L"~");break;}
            case 6:keys.push_back(lower(tags_text(d)));break;
            case 7:keys.push_back(!d.enabled?L"3":d.mode==3?L"2":d.useUnicast?L"1":L"0");break;
            case 8:{auto state=i<states.size()?states[i].state:WakeState::pending;keys.push_back(state==WakeState::pending?L"9":std::to_wstring(static_cast<int>(state)));break;}
            case 10:{uint32_t ip=0;if(parse_ipv4(utf8(device_ip(d)),ip)){auto n=std::to_wstring(ip);keys.push_back(std::wstring(10-n.size(),L'0')+n);}else keys.push_back(L"~");break;}
            case 9:{auto state=state_of(d,now);keys.push_back(state==ProbeState::replied?L"0":state==ProbeState::noReply?L"1":L"2");break;}
            default:keys.emplace_back();break;
            }
        }}
        if(mode<=0){if(reverse)std::reverse(ordered.begin(),ordered.end());std::stable_partition(ordered.begin(),ordered.end(),[&](size_t i){return catalog.devices[i].pinned;});update_device_headers();return;}
        std::stable_sort(ordered.begin(),ordered.end(),[&](size_t a,size_t b){
            if(catalog.devices[a].pinned!=catalog.devices[b].pinned)return catalog.devices[a].pinned;
            if(keys[a]==keys[b])return false;
            return reverse?keys[a]>keys[b]:keys[a]<keys[b];
        });update_device_headers();
    }
    void apply_device_sort(bool announce=true){
        clear_click();
        if(task||closing)return;
        auto focused=row_key(false,ListView_GetNextItem(device,-1,LVNI_FOCUSED)),selected=row_key(false,ListView_GetNextItem(device,-1,LVNI_SELECTED));
        ListView_SetItemState(device,-1,0,LVIS_SELECTED|LVIS_FOCUSED);
        rebuild_order();populate();
        for(size_t i=0;i<shown.size();++i){const auto& id=catalog.devices[shown[i]].id;UINT state=(id==focused?LVIS_FOCUSED:0)|(id==selected?LVIS_SELECTED:0);if(state)ListView_SetItemState(device,static_cast<int>(i),state,LVIS_SELECTED|LVIS_FOCUSED);}
        if(announce){if(!shown.empty())ListView_EnsureVisible(device,0,FALSE);selection_status();}
    }
    void sort_device_column(int slot,std::optional<bool> direction={}){
        if(task||closing||slot<0||slot>=columnCount)return;
        int column=columns.order[slot];if(!columns.visible[column])return;
        int mode=deviceSortModes[column];bool desc=direction.value_or(device_sort_mode()==mode&&!device_sort_descending());
        SendMessageW(sortControl,CB_SETCURSEL,mode,0);SendMessageW(controls[descending],BM_SETCHECK,desc?BST_CHECKED:BST_UNCHECKED,0);apply_device_sort();
    }
    void populate(){
        clear_click();
        populating=true;shown.clear();auto query=lower(input(search));
        if(!groupFilter&&query.empty())shown=ordered;
        else for(size_t i:ordered){auto& d=catalog.devices[i];if(groupFilter&&d.group!=*groupFilter)continue;
            if(!query.empty()){
                auto text=wide(d.name+" "+d.mac+" "+d.broadcast+" "+d.unicast+" "+d.group)+L" "+address(d)+L" "+device_ip(d)+L" "+tags_text(d);
                if(lower(std::move(text)).find(query)==std::wstring::npos)continue;
            }shown.push_back(i);}
        ListView_SetItemCountEx(device,static_cast<int>(shown.size()),0);InvalidateRect(device,nullptr,FALSE);populating=false;if(shown.empty())pause_probe();else arm_probe();
    }
    bool valid_row(bool scanList,int row)const{return row>=0&&static_cast<size_t>(row)<(scanList?hits.size():shown.size());}
    bool is_checked(bool scanList,int row)const{
        if(!valid_row(scanList,row))return false;
        return scanList?scanChecked[static_cast<size_t>(row)]:catalog.selected.count(catalog.devices[shown[static_cast<size_t>(row)]].id)!=0;
    }
    void display(bool scanList,NMLVDISPINFOW* info){
        LVITEMW& item=info->item;if(!valid_row(scanList,item.iItem))return;
        const size_t row=static_cast<size_t>(item.iItem);
        if(item.mask&LVIF_STATE){item.stateMask=LVIS_STATEIMAGEMASK;unsigned check=is_checked(scanList,item.iItem)?2u:1u;
            unsigned dot=scanList?0u:static_cast<unsigned>(state_of(catalog.devices[shown[row]]));item.state=INDEXTOSTATEIMAGEMASK(dot*2+check);}
        if(item.mask&LVIF_IMAGE)item.iImage=-1;
        if(!(item.mask&LVIF_TEXT)||!item.pszText||item.cchTextMax<=0)return;
        std::wstring text;
        if(scanList){
            auto& h=hits[row];if(item.iSubItem==0)text=h.ip?wide(ipv4_text(h.ip)):L"";else if(item.iSubItem==1)text=wide(mac_text(h.mac));else if(item.iSubItem==3)text=wide(h.ipv6);else if(!h.ip)text=tr(L"IPv6 邻居缓存 · 未确认");else text=h.cache==CacheEvidence::cachedOnly?tr(L"仅缓存 · 未确认"):h.cache==CacheEvidence::changed?(h.replied?tr(L"MAC已更新 · IP有回应"):tr(L"MAC已更新 · 未确认")):h.cache==CacheEvidence::present?(h.replied?tr(L"有缓存 · IP有回应"):tr(L"有缓存 · 未确认")):h.cache==CacheEvidence::absent?(h.replied?tr(L"ARP · IP有回应"):tr(L"ARP · 未确认")):(h.replied?tr(L"IP有回应 · 缓存未知"):tr(L"ARP · 缓存未知"));
        }else{
            auto& d=catalog.devices[shown[row]];
            if(item.iSubItem<0||item.iSubItem>=columnCount)return;
            switch(columns.order[item.iSubItem]){
            case 0:break;
            case 1:text=(d.pinned?L"★ ":L"")+wide(d.name.empty()?d.mac:d.name);break;
            case 2:text=wide(d.mac);break;
            case 3:text=address(d);break;
            case 4:if(d.mode==1)text=std::to_wstring(d.port);break;
            case 5:text=d.group.empty()?tr(L"默认分组"):wide(d.group);break;
            case 6:text=tags_text(d);break;
            case 7:text=!d.enabled?tr(L"停用"):d.mode==3?tr(L"SSH（预留）"):d.useUnicast?tr(L"UDP 单播"):tr(L"UDP 广播");break;
            case 8:if(shown[row]<states.size())text=result_text(states[shown[row]]);break;
            case 9:text=device_ip(d);break;
            }
        }
        lstrcpynW(item.pszText,text.c_str(),item.cchTextMax);
    }
    void update_scope(){
        const std::wstring prefix=readOnly?tr(L"【只读】 "):L"";
        if(scanMode){std::wstring p=task&&task->isScan?tr(L"扫描 ")+number(task->done.load())+L"/"+number(task->total.load())+L" · ":L"";
            set(scope,prefix+p+tr(L"发现 ")+number(hits.size())+tr(L" 台 · 已选 ")+number(scanSelected)+tr(L" 台"));}
        else set(scope,prefix+tr(L"已选 ")+number(catalog.selected.size())+tr(L" 台 / 共 ")+number(catalog.devices.size())+tr(L" 台（含筛选外）"));
    }
    void selection_status(){update_scope();if(!task&&!readOnly)message(tr(L"当前显示 ")+number(shown.size())+tr(L" 台 · 点击复选框勾选，双击行编辑，操作含所有已选设备。 "));}
    void show_scan_progress(){
        ShowWindow(progressBar,scanMode&&task&&task->isScan&&!task->cancel&&!closing?SW_SHOW:SW_HIDE);
    }
    void scan_status(){
        if(task&&task->isScan){scanDone=task->done.load();scanTotal=task->total.load();}
        SendMessageW(progressBar,PBM_SETPOS,scanDone,0);show_scan_progress();update_scope();
        if(task&&task->isScan){
            if(task->cancel)message(tr(L"正在取消 · 等待在途 ARP 完成"));
            else {auto limit=task->parallelLimit.load(),ceiling=task->parallelCeiling.load();int cpu=task->cpu.load();
                std::wstring detail=ceiling?tr(L"扫描中 · 并发上限 ")+number(limit)+L"/"+number(ceiling)+L" · CPU "+(cpu<0?tr(L"采样中"):number(static_cast<size_t>(cpu))+L"%")+tr(L" · 可提前勾选"):tr(L"正在准备扫描……");
                message(detail);}
        }
        else message(tr(L"已发现 ")+number(hits.size())+tr(L" 台 · 已选 ")+number(scanSelected)+tr(L" 台；有缓存不代表在线；IP无回应不代表离线"));
    }
    void toggle(bool scanList,int row){
        if(populating||!valid_row(scanList,row)||closing)return;
        if(task&&(!scanList||!task->isScan))return;
        if(scanList){size_t i=static_cast<size_t>(row);if(scanChecked[i]){scanChecked[i]=false;--scanSelected;}else{scanChecked[i]=true;++scanSelected;}ListView_RedrawItems(scanView,row,row);scan_status();}
        else{const auto& id=catalog.devices[shown[static_cast<size_t>(row)]].id;if(!catalog.selected.erase(id))catalog.selected.insert(id);selectionDirty=true;ListView_RedrawItems(device,row,row);selection_status();}
    }
    void all(bool scanList,int mode){
        if(scanList){scanSelected=0;for(size_t i=0;i<scanChecked.size();++i){scanChecked[i]=mode==2?!scanChecked[i]:mode==1;if(scanChecked[i])++scanSelected;}InvalidateRect(scanView,nullptr,FALSE);scan_status();return;}
        if(mode==0)catalog.selected.clear();
        else for(auto i:shown){auto& id=catalog.devices[i].id;if(mode==2&&catalog.selected.erase(id))continue;catalog.selected.insert(id);}
        selectionDirty=true;InvalidateRect(device,nullptr,FALSE);selection_status();
    }
    std::vector<size_t> targets()const{std::vector<size_t> ids;ids.reserve(catalog.selected.size());for(size_t i:ordered)if(catalog.selected.count(catalog.devices[i].id))ids.push_back(i);return ids;}
    void add(){
        Device d;d.id=new_id();d.broadcast="255.255.255.255";d.group=groupFilter.value_or("");
        if(!edit_form(w,font,dpi,d,false))return;auto next=catalog;if(next.devices.size()>=maxDevices)throw std::runtime_error("设备数量已达上限");next.devices.push_back(d);
        if(!confirm_duplicate_macs(next))return;persist(std::move(next));message(tr(L"已新增设备"));
    }
    void edit(const std::vector<size_t>& ts){
        if(ts.empty()){alert(w,tr(L"请先勾选设备。"));return;}
        auto next=catalog;if(ts.size()==1){auto d=next.devices[ts.front()];if(!edit_form(w,font,dpi,d,true))return;
            if(encode({next.devices[ts.front()]})==encode({d})){selection_status();return;}next.devices[ts.front()]=std::move(d);
        }else{bool changed=false;if(!bulk_form(w,font,dpi,next,ts,changed)||!changed)return;}
        if(!confirm_duplicate_macs(next))return;persist(std::move(next));message(tr(L"已保存 ")+number(ts.size())+tr(L" 台设备"));
    }
    void remove(const std::vector<size_t>& ts,bool rowOnly=false){
        if(ts.empty())return;
        auto prompt=rowOnly?tr(L"仅删除此设备：")+wide(catalog.devices.at(ts.front()).name)+L"（"+wide(catalog.devices.at(ts.front()).mac)+L"）？":tr(L"确认删除所有已选 ")+number(ts.size())+tr(L" 台设备（含筛选外）？");
        if(MessageBoxW(w,prompt.c_str(),tr(L"糖心唤醒"),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES)return;
        auto next=catalog;std::set<size_t> ids(ts.begin(),ts.end());std::vector<Device> remaining;
        for(size_t i=0;i<next.devices.size();++i)if(!ids.count(i))remaining.push_back(std::move(next.devices[i]));
        next.devices.swap(remaining);persist(std::move(next));message(tr(L"已删除 ")+number(ts.size())+tr(L" 台设备"));
    }
    void group_action(int command){
        auto next=catalog;std::wstring value;
        if(command==newGroup){if(!text_form(w,font,dpi,tr(L"新建分组"),tr(L"请输入新分组名称"),value))return;add_label(next,LabelKind::group,utf8(value));persist(std::move(next));groupFilter=utf8(value);refresh_groups();populate();selection_status();return;}
        if(!groupFilter||groupFilter->empty()){alert(w,tr(L"请选择自建分组。"));return;}
        auto old=*groupFilter;
        if(command==renameGroup){value=wide(old);if(!text_form(w,font,dpi,tr(L"重命名分组"),tr(L"修改分组名称（设备不变）"),value))return;if(utf8(value)==old)return;
            rename_label(next,LabelKind::group,old,utf8(value));persist(std::move(next));groupFilter=utf8(value);refresh_groups();populate();selection_status();}
        else if(MessageBoxW(w,tr(L"删除分组只会将所属设备移到默认分组，不删除设备。是否继续？"),tr(L"糖心唤醒"),MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)==IDYES){
            remove_label(next,LabelKind::group,old);persist(std::move(next));message(tr(L"已删除分组，设备全部保留"));}
    }
    void move_devices(const std::vector<size_t>& ts,bool rowOnly=false){
        if(ts.empty()){alert(w,tr(L"请先勾选设备。"));return;}
        auto next=catalog;std::wstring name;auto choices=next.groups;
        if(!text_form(w,font,dpi,tr(L"移至分组"),(rowOnly?tr(L"仅移动此设备；留空=默认分组"):tr(L"操作范围：")+number(ts.size())+tr(L" 台（含筛选外）；留空=默认分组")),name,choices,true))return;
        std::string group=utf8(name);if(!group.empty()&&std::find(next.groups.begin(),next.groups.end(),group)==next.groups.end())add_label(next,LabelKind::group,group);
        move_group(next,ts,group);persist(std::move(next));message(tr(L"已移动 ")+number(ts.size())+tr(L" 台设备"));
    }
    void manage_tags(){auto next=catalog;if(!tags_form(w,font,dpi,next,targets()))return;persist(std::move(next));message(tr(L"标签修改已保存"));}
    void pin_devices(const std::vector<size_t>& ts){if(ts.empty())return;auto next=catalog;pin(next,ts);persist(std::move(next));selection_status();}
    void import_devices(){
        auto path=path_for(w,false);if(path.empty())return;
        Catalog incoming;try{incoming=decode_catalog(read_file(path),false);}catch(const std::exception& e){alert(w,tr(L"导入校验失败，未写入任何设备：")+ws(e));return;}
        auto unsupported=std::count_if(incoming.devices.begin(),incoming.devices.end(),[](const Device& d){return target_support(d)==TargetSupport::unsupported;});
        auto next=catalog;Merge m;try{m=merge_catalog(next,incoming);}catch(const std::exception& e){alert(w,tr(L"导入校验失败，未写入任何设备：")+ws(e));return;}auto duplicates=extra_duplicate_macs(catalog,next);
        auto preview=tr(L"新增 ")+number(m.added)+tr(L" 台 · 相同跳过 ")+number(m.skipped)+tr(L" 台\nID冲突跳过 ")+number(m.conflicts)+tr(L" 台 · 新增重复MAC ")+number(duplicates)+tr(L" 条\n文件整体校验通过，无效记录 0；暂不支持唤醒的配置 ")+number(unsupported)+tr(L" 台（保留原参数）。\n分组 ")+number(next.groups.size()-catalog.groups.size())+tr(L" 个新增 · 标签 ")+number(next.tags.size()-catalog.tags.size())+tr(L" 个新增。\n不覆盖现有设备、不导入本地设置或凭据，是否导入？");
        if(MessageBoxW(w,preview.c_str(),tr(L"导入预览"),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES)return;
        if(m.added||next.groups!=catalog.groups||next.tags!=catalog.tags)persist(std::move(next));
        message(tr(L"导入 ")+number(m.added)+tr(L" 台，已有 ")+number(m.skipped)+tr(L" 台，冲突跳过 ")+number(m.conflicts)+tr(L" 台；不覆盖、不自动唤醒。"));
    }
    void export_devices(){
        auto path=path_for(w,true);if(path.empty())return;if(protected_path(path))throw std::runtime_error("不能覆盖程序自身的配置、备份或日志");
        auto ts=targets();Catalog out;if(ts.empty()){out=catalog;out.selected.clear();}else for(auto i:ts)out.devices.push_back(catalog.devices[i]);
        save_file(path,encode_catalog(out,false));message(tr(L"已导出 ")+number(out.devices.size())+tr(L" 台（不含凭据及选择状态）"));
    }
    void refresh_adapters(){
        nic=adapters();SendMessageW(adapterControl,CB_RESETCONTENT,0,0);
        for(const auto& a:nic){auto text=a.name+L"  "+wide(ipv4_text(a.ip))+L"/"+number(a.prefix);SendMessageW(adapterControl,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(text.c_str()));}
        if(!nic.empty()){SendMessageW(adapterControl,CB_SETCURSEL,0,0);sync_cidr();}else set(cidr,L"");
        enable();message(nic.empty()?tr(L"没有可扫描的 IPv4 网卡"):tr(L"请选择网卡和本网段 CIDR，只扫描已选择网段。"));
    }
    void sync_cidr(){
        int index=static_cast<int>(SendMessageW(adapterControl,CB_GETCURSEL,0,0));if(index<0)return;
        auto a=nic.at(static_cast<size_t>(index));unsigned p=std::max(24u,a.prefix);uint32_t net=a.ip&(0xffffffffu<<(32-p));set(cidr,wide(ipv4_text(net)+"/"+std::to_string(p)));
    }
    void make_header_tip(){
        HWND header=ListView_GetHeader(device);headerTip=CreateWindowExW(WS_EX_TOPMOST,TOOLTIPS_CLASSW,nullptr,WS_POPUP|TTS_ALWAYSTIP|TTS_NOPREFIX,CW_USEDEFAULT,CW_USEDEFAULT,CW_USEDEFAULT,CW_USEDEFAULT,w,nullptr,GetModuleHandleW(nullptr),nullptr);
        if(!headerTip||!header)return;
        TOOLINFOW tool{};tool.cbSize=sizeof tool;tool.uFlags=TTF_SUBCLASS;tool.hwnd=header;tool.uId=1;
        Header_GetItemRect(header,0,&tool.rect);tool.lpszText=const_cast<wchar_t*>(tr(L"每60秒探测当前可见设备；点击 ↻ 立即刷新，点击状态排序。悬停圆点查看结果。"));
        SendMessageW(headerTip,TTM_ADDTOOLW,0,reinterpret_cast<LPARAM>(&tool));SendMessageW(headerTip,TTM_SETMAXTIPWIDTH,0,s(380));
    }
    TOOLINFOW dot_tool()const{TOOLINFOW tool{};tool.cbSize=sizeof tool;tool.hwnd=device;tool.uId=2;return tool;}
    void make_dot_tip(){
        dotTip=CreateWindowExW(WS_EX_TOPMOST,TOOLTIPS_CLASSW,nullptr,WS_POPUP|TTS_ALWAYSTIP|TTS_NOPREFIX,CW_USEDEFAULT,CW_USEDEFAULT,CW_USEDEFAULT,CW_USEDEFAULT,w,nullptr,GetModuleHandleW(nullptr),nullptr);
        if(!dotTip)return;
        auto tool=dot_tool();tool.lpszText=LPSTR_TEXTCALLBACKW;SendMessageW(dotTip,TTM_ADDTOOLW,0,reinterpret_cast<LPARAM>(&tool));SendMessageW(dotTip,TTM_SETMAXTIPWIDTH,0,s(380));
    }
    void clear_dot_tip(){
        if(dotRow<0||!dotTip)return;
        dotRow=-1;SendMessageW(dotTip,TTM_POP,0,0);auto tool=dot_tool();SendMessageW(dotTip,TTM_NEWTOOLRECTW,0,reinterpret_cast<LPARAM>(&tool));
    }
    void dot_hover(WPARAM wp,LPARAM lp){
        if(!dotTip||scanMode||task||closing){clear_dot_tip();return;}
        LVHITTESTINFO hit{};hit.pt={GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};int row=ListView_HitTest(device,&hit);
        if(!valid_row(false,row)||!(hit.flags&LVHT_ONITEMSTATEICON)){clear_dot_tip();return;}
        if(dotRow!=row){
            clear_dot_tip();dotRow=row;auto tool=dot_tool();RECT col{};
            if(!ListView_GetItemRect(device,row,&tool.rect,LVIR_BOUNDS)||!Header_GetItemRect(ListView_GetHeader(device),0,&col)){clear_dot_tip();return;}
            MapWindowPoints(ListView_GetHeader(device),device,reinterpret_cast<POINT*>(&col),2);
            tool.rect.left=col.left;tool.rect.right=std::min(col.right,col.left+s(64));
            SendMessageW(dotTip,TTM_NEWTOOLRECTW,0,reinterpret_cast<LPARAM>(&tool));
            TRACKMOUSEEVENT track{sizeof track,TME_LEAVE,device,0};TrackMouseEvent(&track);
        }
        MSG event{};event.hwnd=device;event.message=WM_MOUSEMOVE;event.wParam=wp;event.lParam=lp;event.time=GetMessageTime();event.pt=hit.pt;ClientToScreen(device,&event.pt);
        SendMessageW(dotTip,TTM_RELAYEVENT,0,reinterpret_cast<LPARAM>(&event));
    }
    void update_header_tip(){
        HWND header=device?ListView_GetHeader(device):nullptr;if(!headerTip||!header)return;
        TOOLINFOW tool{};tool.cbSize=sizeof tool;tool.hwnd=header;tool.uId=1;if(Header_GetItemRect(header,0,&tool.rect))SendMessageW(headerTip,TTM_NEWTOOLRECTW,0,reinterpret_cast<LPARAM>(&tool));
    }
    const ProbeReport* cached_probe(const Device& d)const{
        auto ip=probe_target(d);if(!ip)return nullptr;auto it=probeCache.find(d.id);return it!=probeCache.end()&&it->second.ip==*ip?&it->second:nullptr;
    }
    ProbeState state_of(const Device& d,ULONGLONG now=GetTickCount64())const{
        auto ip=probe_target(d);return ip?current_probe_state(cached_probe(d),*ip,now):ProbeState::unknown;
    }
    void prune_probes(){
        if(probeCache.empty())return;
        std::map<std::string,ProbeReport> retained;for(const auto& d:catalog.devices)if(auto r=cached_probe(d))retained.emplace(d.id,*r);
        probeCache.swap(retained);
    }
    std::wstring probe_tip(const Device& d)const{
        auto ip=probe_target(d);if(!ip)return d.mode==3?tr(L"灰色：SSH 尚无独立设备探测地址。不会把路由器当设备探测。"):tr(L"灰色：未填写有效的设备 IPv4 地址。");
        std::wstring text=tr(L"探测地址：")+wide(ipv4_text(*ip))+L"\n";
        auto r=cached_probe(d);auto state=state_of(d);
        if(!r)text+=tr(L"灰色：尚未探测");
        else{
            wchar_t time[32]{};swprintf_s(time,L"%02u:%02u:%02u",r->local.wHour,r->local.wMinute,r->local.wSecond);
            text+=tr(L"上次探测：")+std::wstring(time)+L"\n";
            if(state==ProbeState::replied)text+=tr(L"绿色：目标 IP 有 ICMP 回应");
            else if(state==ProbeState::noReply)text+=tr(L"橙色：本次无回应，不代表关机");
            else text+=tr(L"灰色：结果未知或超过2分钟");
        }
        text+=tr(L"\n每60秒刷新可见设备；点击 ↻ 可立即刷新。");return text;
    }
    bool probe_eligible()const{
        return status&&device&&active&&!minimized&&!scanMode&&!closing&&!task&&!readOnly&&!shown.empty()&&(smoke||(IsWindowVisible(w)&&IsWindowVisible(device)&&!IsIconic(w)));
    }
    void disarm_probe(){if(timerArmed){KillTimer(w,probeTimerId);timerArmed=false;probeDue=0;}}
    void pause_probe(){disarm_probe();if(probeTask){probeTask->discard=true;probeTask->cancel=true;}}
    void arm_probe(){
        if(!probe_eligible()){disarm_probe();return;}if(probeTask||timerArmed)return;
        auto now=GetTickCount64();ULONGLONG wait=lastProbe&&now-lastProbe<probeIntervalMs?probeIntervalMs-(now-lastProbe):1;
        probeDue=now+wait;timerArmed=SetTimer(w,probeTimerId,static_cast<UINT>(std::max<ULONGLONG>(10,wait)),nullptr)!=0;
    }
    void visibility_changed(){
        if(!probe_eligible())pause_probe();else{InvalidateRect(device,nullptr,FALSE);arm_probe();}
    }
    std::vector<size_t> visible_probe_targets()const{
        std::vector<size_t> rows;int first=ListView_GetTopIndex(device),count=ListView_GetCountPerPage(device);
        if(first<0||count<=0)return rows;
        size_t begin=static_cast<size_t>(first),end=std::min(shown.size(),begin+std::min(maxVisibleProbe,static_cast<size_t>(count)+1));
        for(size_t i=begin;i<end;++i)rows.push_back(shown[i]);return rows;
    }
    void start_probe(const std::vector<size_t>& rows,bool manual){
        if(!probe_eligible()){if(manual&&!task)message(tr(L"设备列表可见且处于空闲时才能刷新状态。"));return;}
        if(probeTask){if(manual)message(tr(L"正在刷新设备状态，未重复启动任务。"));return;}
        disarm_probe();lastProbe=GetTickCount64();
        auto candidate=std::make_unique<ProbeTask>();candidate->manual=manual;std::vector<uint32_t> addresses;
        for(auto i:rows){if(i>=catalog.devices.size())continue;const auto& d=catalog.devices[i];if(auto ip=probe_target(d)){candidate->subjects.emplace_back(d.id,*ip);addresses.push_back(*ip);}}
        if(addresses.empty()){if(manual)message(tr(L"当前范围没有可探测的单播 IPv4 地址。"));arm_probe();return;}
        probeTask=std::move(candidate);ProbeTask* t=probeTask.get();
        try{t->thread=std::thread([this,t,addresses=std::move(addresses)]{
            try{EchoProbe echo;if(smoke)echo=[&](uint32_t){Sleep(10);return ProbeState::replied;};t->reports=probe_addresses(addresses,t->cancel,echo);}
            catch(const std::exception& e){t->error=ws(e);}catch(...){t->error=tr(L"在线探测异常");}
            PostMessageW(w,probeCompleteMsg,0,0);
        });}catch(...){probeTask.reset();arm_probe();throw;}
        if(manual)message(tr(L"正在探测设备状态（不发送唤醒包）……"));
    }
    void probe_timer(){
        if(!timerArmed)return;
        if(!probe_eligible()){pause_probe();return;}
        if(GetTickCount64()<probeDue)return;
        disarm_probe();start_probe(visible_probe_targets(),false);
    }
    void probe_complete(){
        if(!probeTask)return;probeTask->thread.join();auto t=std::move(probeTask);
        if(closing){finish_close();return;}
        if(!t->discard&&probe_eligible()){
            if(t->error.empty()){
                std::map<uint32_t,ProbeReport> results;for(auto r:t->reports)results[r.ip]=r;
                std::map<std::string,uint32_t> wanted(t->subjects.begin(),t->subjects.end());size_t replied=0,attempted=0;
                for(const auto& d:catalog.devices){auto it=wanted.find(d.id);if(it==wanted.end())continue;auto ip=probe_target(d);if(!ip||*ip!=it->second)continue;
                    auto r=results.find(*ip);if(r!=results.end()){probeCache[d.id]=r->second;++attempted;if(r->second.state==ProbeState::replied)++replied;}
                    else probeCache.erase(d.id); // filtered broadcast or unusable target must not retain an old green dot
                }
                InvalidateRect(device,nullptr,FALSE);if(t->manual)message(tr(L"状态已刷新 · ")+number(attempted)+tr(L" 台已探测 · ")+number(replied)+tr(L" 台有回应"));
            }else if(t->manual)message(tr(L"状态探测未完成：")+t->error);
            lastProbe=GetTickCount64();
        }
        arm_probe();
    }
    Speed wake_tier()const{int i=static_cast<int>(SendMessageW(speed,CB_GETCURSEL,0,0));return i==0?Speed::low:i==2?Speed::high:Speed::normal;}
    size_t eligible_count(const std::vector<size_t>& ts)const{
        return std::count_if(ts.begin(),ts.end(),[&](size_t i){const auto& d=catalog.devices.at(i);return d.enabled&&d.mode==1;});
    }
    void update_wake_settings_label(){set(controls[wakeSettings],catalog.wakePreferences.split?tr(L"分批：已开"):tr(L"分批设置"));}
    void save_wake_preferences(const WakePreferences& p){
        if(p==catalog.wakePreferences)return;
        if(readOnly||!p.valid())throw std::runtime_error("无法保存分批设置");
        auto previous=catalog.wakePreferences;catalog.wakePreferences=p;
        try{save_catalog_file(storePath,catalog,false);selectionDirty=false;}
        catch(...){catalog.wakePreferences=previous;throw;}
        update_wake_settings_label();
    }
    void edit_wake_preferences(){
        auto p=catalog.wakePreferences;auto ts=targets();
        if(wake_preferences_form(w,font,dpi,p,wake_tier(),ts.size(),eligible_count(ts),false)){
            save_wake_preferences(p);message(p.split?tr(L"分批设置已保存"):tr(L"已关闭分批唤醒"));
        }
    }
    void edit_send_adapter(){
        auto p=catalog.wakePreferences;auto nics=adapters();
        if(adapter_form(w,font,dpi,p,nics)){save_wake_preferences(p);message(p.sourceIp.empty()?tr(L"发送网卡：系统自动"):tr(L"发送网卡： ")+wide(p.sourceIp));}
    }
    void show_task_log(){
        auto preview=preview_log(log_path());auto p=catalog.wakePreferences;
        std::wstring text;try{text=task_log_display(preview.text,current_language()!=Language::english);}catch(...){text=tr(L"日志编码异常，可导出原始文件。");}
        // Native multiline edit uses CRLF.
        std::wstring lines;lines.reserve(text.size()+256);for(wchar_t ch:text){if(ch==L'\n')lines+=L'\r';lines+=ch;}
        unsigned previous=p.logLimitMiB;
        if(log_form(w,font,dpi,lines,preview.totalBytes,p.logLimitMiB)&&p.logLimitMiB!=previous){
            save_wake_preferences(p);
            if(preview.totalBytes>static_cast<uint64_t>(p.logLimitMiB)*1024*1024){TaskLog trim(log_path(),p.logLimitMiB);if(!trim.good()){message(tr(L"上限已保存，暂时无法清理旧日志，下次任务重试。"));return;}}
            message(tr(L"日志容量上限已保存"));
        }
    }
    void export_task_log(){
        auto path=path_for(w,true,true);if(path.empty())return;if(protected_path(path))throw std::runtime_error("不能覆盖内部数据");
        if(MessageBoxW(w,tr(L"日志包含设备MAC、UDP目标地址及发送状态，确认导出？"),tr(L"导出日志"),MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)!=IDYES)return;
        save_file(path,read_log_for_export(log_path()));message(tr(L"任务日志已导出"));
    }
    void clear_task_log(){
        if(MessageBoxW(w,tr(L"清空本地任务日志？设备配置不变。"),tr(L"清空日志"),MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)!=IDYES)return;
        if(!DeleteFileW(log_path().c_str())&&GetLastError()!=ERROR_FILE_NOT_FOUND)throw std::runtime_error("无法清空日志");
        message(tr(L"任务日志已清空"));
    }
    void start_wake(std::vector<size_t> ts,bool rowOnly=false){
        if(ts.empty()){alert(w,tr(L"请勾选要唤醒的设备。"));return;}
        auto prompt=rowOnly?tr(L"仅唤醒此设备：")+wide(catalog.devices.at(ts.front()).name)+L"（"+wide(catalog.devices.at(ts.front()).mac)+L"）？":tr(L"将对选中的 ")+number(ts.size())+tr(L" 台设备（含筛选外）执行唤醒，是否继续？");
        auto prefs=catalog.wakePreferences;auto tier=wake_tier();size_t eligible=eligible_count(ts);
        uint32_t sourceIp=0;unsigned interfaceIndex=0;
        if(!prefs.adapterId.empty()){
            auto nics=adapters();auto it=std::find_if(nics.begin(),nics.end(),[&](const Adapter& a){return a.identity==prefs.adapterId&&ipv4_text(a.ip)==prefs.sourceIp&&a.index;});
            if(it==nics.end()){alert(w,tr(L"指定发送网卡或IP已不可用，请在选项中重新选择。未发送任何唤醒包。"));return;}
            sourceIp=it->ip;interfaceIndex=it->index;prompt+=tr(L"\n发送网卡： ")+it->name+L" "+wide(prefs.sourceIp);
        }
        if(!smoke){
            if(eligible>30&&!prefs.suppressPowerWarning){
                if(!wake_preferences_form(w,font,dpi,prefs,tier,ts.size(),eligible,true))return;
                save_wake_preferences(prefs);
            }else{
                if(eligible>1){
                    prompt+=prefs.split?tr(L"\n每批 ")+number(prefs.batchSize)+tr(L" 台 · 等待 ")+number(prefs.pauseSeconds)+tr(L" 秒"):tr(L"\n连续唤醒");
                    prompt+=tr(L"\n预计最短发送耗时约 ")+number(static_cast<size_t>((estimated_wake_ms(eligible,tier,prefs)+999)/1000))+tr(L" 秒。");
                }
                if(MessageBoxW(w,prompt.c_str(),rowOnly?tr(L"单设备唤醒"):tr(L"批量唤醒"),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES)return;
            }
        }
        std::vector<Device> snapshot;snapshot.reserve(ts.size());for(auto i:ts)snapshot.push_back(catalog.devices[i]);
        auto candidate=std::make_unique<Task>();candidate->gate=TaskGate(task_gate_path(storePath));if(!candidate->gate){message(tr(L"已有定时或其他任务执行中，未发送唤醒包。"));return;}candidate->cancelEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);candidate->stateEvent=CreateEventW(nullptr,FALSE,FALSE,nullptr);
        if(!candidate->cancelEvent||!candidate->stateEvent)throw std::runtime_error("无法初始化唤醒控制信号");retryTargets.clear();
        pause_probe();task=std::move(candidate);Task* t=task.get();t->targets=std::move(ts);t->total=snapshot.size();
        try{t->thread=std::thread([this,t,tier,prefs,sourceIp,interfaceIndex,path=log_path(),snapshot=std::move(snapshot)]() mutable{
            TaskLog log(path,prefs.logLimitMiB);unsigned previousGap=0;
            try{log.line(task_time()+" v0.10.17 wake id="+new_id()+" selected="+std::to_string(snapshot.size())+" gap_floor="+std::to_string(wake_gap(tier))+" source="+(sourceIp?ipv4_text(sourceIp):"auto")+" split="+std::to_string(prefs.split)+" batch="+std::to_string(prefs.batchSize)+" wait_s="+std::to_string(prefs.pauseSeconds));log.flush();}catch(...){t->logFailed=true;}
            try{WakeOptions options;options.preferences=prefs;options.cancelEvent=t->cancelEvent;options.stateEvent=t->stateEvent;options.pauseRequested=&t->pauseRequested;options.bindIp=sourceIp;options.interfaceIndex=interfaceIndex;
                options.clock=[&](uint64_t ms,bool paused){t->activeMs=ms;t->pausedAck=paused;t->signal(w);};
                options.result=[&](size_t i,WakeResult r){try{log.line(wake_log_row(snapshot[i],r));}catch(...){t->logFailed=true;}};
                options.telemetry=[&](unsigned gap,int cpu,unsigned wait,size_t sent){t->wakeGap=gap;t->cpu=cpu;t->waitSeconds=wait;t->submitted=sent;t->signal(w);if(previousGap!=gap){previousGap=gap;try{log.line("pace_ms="+std::to_string(gap)+" cpu="+std::to_string(cpu));}catch(...){t->logFailed=true;}}};
                t->wakeResults=wake(snapshot,tier,t->cancel,[&](size_t d,size_t n){t->progress(w,d,n);},options);}
            catch(const std::exception& e){t->error=ws(e);}catch(...){t->error=tr(L"唤醒异常");}
            try{log.line(task_time()+" end active_ms="+std::to_string(t->activeMs.load())+" submitted="+std::to_string(std::count_if(t->wakeResults.begin(),t->wakeResults.end(),[](WakeResult r){return r.state==WakeState::submitted;}))+" state="+(!t->error.empty()?"error":t->cancel?"cancelled":"complete"));log.flush();}catch(...){t->logFailed=true;}
            t->logFailed=t->logFailed||!log.good();PostMessageW(w,completeMsg,0,0);
        });}catch(...){task.reset();throw;}enable();message(tr(L"正在提交唤醒任务……"));
    }
    void start_scan(){
        int index=static_cast<int>(SendMessageW(adapterControl,CB_GETCURSEL,0,0));if(index<0)return;
        auto a=nic.at(static_cast<size_t>(index));auto range=scan_range(a,utf8(input(cidr)));
        int setting=static_cast<int>(SendMessageW(speed,CB_GETCURSEL,0,0));Speed tier=setting==0?Speed::low:setting==2?Speed::high:Speed::normal;
        auto candidate=std::make_unique<Task>();candidate->gate=TaskGate(task_gate_path(storePath));if(!candidate->gate){message(tr(L"已有定时或其他任务执行中，未开始扫描。"));return;}candidate->cancelEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(!candidate->cancelEvent)throw std::runtime_error("无法初始化扫描取消信号");
        pause_probe();task=std::move(candidate);Task* t=task.get();t->isScan=true;t->broadcast=range.broadcast;t->total=range.last-range.first+1;
        hits.clear();scanChecked.clear();scanSelected=0;clear_click();scanSortColumn=-1;scanSortDescending=false;update_scan_headers();scanBroadcast=range.broadcast;ListView_SetItemCountEx(scanView,0,0);scanDone=0;scanTotal=t->total.load();SendMessageW(progressBar,PBM_SETRANGE32,0,scanTotal);SendMessageW(progressBar,PBM_SETPOS,0,0);
        try{t->thread=std::thread([this,t,a,range,tier,path=log_path(),canLog=!readOnly,limit=catalog.wakePreferences.logLimitMiB]{
            std::optional<TaskLog> log;auto started=GetTickCount64();
            if(canLog){log.emplace(path,limit);try{log->line(task_time()+" v0.10.17 scan id="+new_id()+" range="+ipv4_text(range.first)+"-"+ipv4_text(range.last));log->flush();}catch(...){t->logFailed=true;}}
            try{
                ArpProbe probe=arp_probe;
                if(smoke)probe=[&](uint32_t ip,uint32_t,Mac& m){
                    if(ip==range.first){m=parse_mac("02:01:02:03:04:06");return true;}
                    while(!t->smokeContinue&&!t->cancel)Sleep(1);
                    return false; // second fixture is a cached-only, unresponsive device
                };
                ScanOptions options;options.speed=tier;options.cancelEvent=t->cancelEvent;options.verifyOnline=true;options.includeIpv6=!smoke;if(smoke){options.cacheSnapshot=[&](const Adapter&,ScanRange r){return ArpCache{{r.first,parse_mac("02:01:02:03:04:06")},{r.first+1,parse_mac("02:01:02:03:04:07")}};};options.online=[](uint32_t ip){return (ip&1)==0;};}options.telemetry=[&](unsigned limit,unsigned ceiling,int cpu){t->parallelLimit=limit;t->parallelCeiling=ceiling;t->cpu=cpu;t->signal(w);};
                t->hits=scan(a,range,t->cancel,[&](size_t d,size_t n){t->progress(w,d,n);},probe,[&](const ScanHit& hit){t->discovered(w,hit);},options);
            }catch(const std::exception& e){t->error=ws(e);}catch(...){t->error=tr(L"扫描异常");}
            if(log){try{log->line(task_time()+" end elapsed_ms="+std::to_string(GetTickCount64()-started)+" processed="+std::to_string(t->done.load())+" found="+std::to_string(t->hits.size())+" state="+(!t->error.empty()?"error":t->cancel?"cancelled":"complete"));log->flush();}catch(...){t->logFailed=true;}t->logFailed=t->logFailed||!log->good();}
            PostMessageW(w,completeMsg,0,0);
        });}catch(...){task.reset();throw;}enable();scan_status();
    }
    void drain(Task& t){
        std::vector<ScanHit> pending;t.noticePending=false;
        {std::lock_guard<std::mutex> lock(t.pendingMutex);pending.swap(t.pendingHits);}
        if(!pending.empty()){hits.insert(hits.end(),pending.begin(),pending.end());scanChecked.resize(hits.size(),false);ListView_SetItemCountEx(scanView,static_cast<int>(hits.size()),LVSICF_NOINVALIDATEALL|LVSICF_NOSCROLL);}
    }
    Device scanned_device(const ScanHit& h)const{
        Device d;d.id=new_id();d.mac=mac_text(h.mac);d.name=h.ip?ipv4_text(h.ip):d.mac;d.broadcast=h.ip?ipv4_text(scanBroadcast):"255.255.255.255";d.unicast=h.ip?ipv4_text(h.ip):"";d.deviceIp=d.unicast;d.group=groupFilter.value_or("");validate(d);return d;
    }
    void edit_scanned(size_t i){
        if(task||readOnly){if(task)message(tr(L"请等待扫描结束或取消后编辑。"));return;}
        auto d=scanned_device(hits.at(i));if(smoke){smokeScanEdit=d;return;}
        std::vector<size_t> existing;for(size_t j=0;j<catalog.devices.size();++j)if(catalog.devices[j].mac==d.mac)existing.push_back(j);
        if(existing.size()==1){edit(existing);return;}
        if(existing.size()>1){alert(w,tr(L"同一MAC已有多条记录，请在设备管理中选择要编辑的设备。"));return;}
        if(!edit_form(w,font,dpi,d,false))return;auto next=catalog;
        if(next.devices.size()>=maxDevices)throw std::runtime_error("设备数量已达上限");
        next.devices.push_back(d);if(confirm_duplicate_macs(next)){persist(std::move(next));message(tr(L"已保存扫描设备，未自动唤醒。"));}
    }
    void add_hits(const std::vector<size_t>& rows){
        if(task||readOnly)return;
        auto next=catalog;std::set<std::string> macs;for(const auto& d:next.devices)macs.insert(d.mac);std::vector<size_t> addedRows;size_t skipped=0;
        for(size_t i:rows){
            auto h=hits.at(i);auto mac=mac_text(h.mac);if(!macs.insert(mac).second){++skipped;continue;}
            if(next.devices.size()>=maxDevices)throw std::runtime_error("设备数量已达上限");
            addedRows.push_back(next.devices.size());next.devices.push_back(scanned_device(h));
        }
        if(!addedRows.empty()){
            if(!smoke&&!scan_remarks_form(w,font,dpi,next,addedRows,skipped))return; // candidate not persisted on cancel
            persist(std::move(next));
        }
        message(tr(L"添加 ")+number(addedRows.size())+tr(L" 台，已有 MAC 跳过 ")+number(skipped)+tr(L" 台。未自动唤醒。"));
    }
    std::vector<size_t> checked_hits()const{std::vector<size_t> rows;for(size_t i=0;i<hits.size();++i)if(scanChecked[i])rows.push_back(i);return rows;}
    void progress(){
        if(!task)return;
        if(task->isScan){drain(*task);if(!closing)scan_status();}
        else{task->noticePending=false;if(!closing&&!task->cancel){
            auto wait=task->waitSeconds.load();auto done=task->done.load(),total=task->total.load();auto load=task->cpu.load();
            auto detail=(task->pausedAck?tr(L"已暂停"):task->pauseRequested?tr(L"正在暂停"):wait?tr(L"分批等待 ")+number(wait)+tr(L" 秒"):tr(L"正在唤醒"))+tr(L" · 已提交 ")+number(task->submitted.load())+tr(L" · 剩余 ")+number(total-done)+L"/"+number(total)+tr(L" · 有效 ")+number(static_cast<size_t>(task->activeMs.load()/1000))+tr(L"秒");
            if(!wait&&total>1&&task->wakeGap.load())detail+=tr(L" · 间隔 ")+number(task->wakeGap.load())+tr(L" ms · 整机 CPU ")+(load<0?tr(L"采样中"):number(static_cast<size_t>(load))+L"%");
            message(detail);}}
    }
    void complete(){
        if(!task)return;task->thread.join();auto t=std::move(task);
        if(closing){finish_close();return;}
        if(t->isScan){
            drain(*t);scanDone=t->done.load();scanTotal=t->total.load();SendMessageW(progressBar,PBM_SETPOS,scanDone,0);show_scan_progress();message((t->error.empty()?(t->cancel?tr(L"扫描已取消"):tr(L"扫描完成")):tr(L"扫描异常：")+t->error)+L" · "+number(t->done.load())+L"/"+number(t->total.load())+tr(L" · 已发现 ")+number(hits.size())+tr(L" 台 · 已选 ")+number(scanSelected)+tr(L" 台 · 双击编辑，未确认≠离线")+(t->logFailed?tr(L" · 日志写入失败"):L""));
        }else if(!t->error.empty())message(tr(L"任务异常：")+t->error);
        else{
            size_t sent=0,failed=0,unsupported=0,cancelled=0,disabled=0;
            for(size_t i=0;i<t->wakeResults.size();++i){auto r=t->wakeResults[i];states.at(t->targets[i])=r;
                switch(r.state){case WakeState::submitted:++sent;break;case WakeState::failed:++failed;retryTargets.push_back(t->targets[i]);break;case WakeState::unsupported:++unsupported;break;case WakeState::cancelled:++cancelled;retryTargets.push_back(t->targets[i]);break;case WakeState::disabled:++disabled;break;default:break;}}
            if(device_sort_mode()==8)apply_device_sort(false);InvalidateRect(device,nullptr,FALSE);message(tr(L"已提交 ")+number(sent)+tr(L" · 失败 ")+number(failed)+tr(L" · SSH未执行 ")+number(unsupported)+tr(L" · 取消 ")+number(cancelled)+tr(L" · 停用 ")+number(disabled)+tr(L" · 有效 ")+number(static_cast<size_t>(t->activeMs.load()/1000))+tr(L"秒")+(t->logFailed?tr(L" · 日志写入失败"):L"")+tr(L"；不代表已开机。"));
        }
        enable();update_scope();arm_probe();
    }
    void command(int id,int notification){
        clear_click();
        if(id==listLeft||id==listRight){if(!closing&&(!task||scanMode))scroll_page(id==listRight);return;}
        if(id==cancelTask){if(task&&!task->cancel){task->request_cancel();enable();if(task->isScan){scan_status();}else message(tr(L"正在取消，等待在途操作结束……"));}return;}
        if(id==wakeSelected&&task&&!task->isScan&&!closing&&!task->cancel){task->pauseRequested=!task->pauseRequested.load();SetEvent(task->stateEvent);enable();progress();return;}
        if(task){if(task->isScan&&!closing&&id==scanSelect)all(true,1);else if(task->isScan&&!closing&&id==scanClear)all(true,0);return;}
        switch(id){
        case optionsMenu:show_options();break;
        case toolsMenu:show_tools();break;
        case manage:view(false);if(readOnly)message(tr(L"设备数据只读，不会覆盖原文件"));else selection_status();break;
        case scanPage:view(true);if(!nic.empty())scan_status();break;
        case addDevice:if(!readOnly)add();break;
        case editDevice:if(!readOnly)edit(targets());break;
        case delDevice:if(!readOnly)remove(targets());break;
        case importFile:if(!readOnly)import_devices();break;
        case exportFile:if(!readOnly)export_devices();break;
        case selectAll:all(false,1);break;case invertSelection:all(false,2);break;case clearAll:all(false,0);break;
        case newGroup:case renameGroup:case delGroup:if(!readOnly)group_action(id);break;
        case moveGroup:if(!readOnly)move_devices(targets());break;case tagsManage:if(!readOnly)manage_tags();break;case pinSelected:if(!readOnly)pin_devices(targets());break;
        case groupList:if(notification==LBN_SELCHANGE&&!populating){int i=static_cast<int>(SendMessageW(groupControl,LB_GETCURSEL,0,0));if(i<=0)groupFilter.reset();else if(i==1)groupFilter="";else groupFilter=catalog.groups.at(static_cast<size_t>(i-2));populate();selection_status();}break;
        case sortBox:if(notification==CBN_SELCHANGE&&!populating)apply_device_sort();break;
        case descending:apply_device_sort();break;
        case searchEdit:if(notification==EN_CHANGE&&!populating){populate();selection_status();}break;
        case wakeSelected:if(!readOnly)start_wake(targets());break;
        case scheduleWake:if(!readOnly){std::vector<std::string> ids;for(auto i:targets()){auto& d=catalog.devices[i];if(d.enabled&&d.mode==1)ids.push_back(d.id);}schedule_form(w,font,dpi,storePath,ids,catalog.wakePreferences,wake_tier());}break;
        case wakeSettings:if(!readOnly)edit_wake_preferences();break;
        case scanRefresh:refresh_adapters();break;
        case adaptersBox:if(notification==CBN_SELCHANGE)sync_cidr();break;
        case scanStart:start_scan();break;
        case scanAdd:if(!readOnly)add_hits(checked_hits());break;
        case scanSelect:all(true,1);break;case scanClear:all(true,0);break;
        }
    }
    void row_tag(size_t index,bool add){
        auto next=catalog;auto choices=add?next.tags:next.devices.at(index).tags;std::wstring value;
        if(choices.empty()&&!add){alert(w,tr(L"此设备没有标签。"));return;}
        if(!text_form(w,font,dpi,add?tr(L"给此设备添加标签"):tr(L"移除此设备标签"),add?tr(L"选择已有标签或输入新名称"):tr(L"请选择要移除的标签"),value,choices,false))return;
        auto name=utf8(value);if(add&&std::find(next.tags.begin(),next.tags.end(),name)==next.tags.end())add_label(next,LabelKind::tag,name);
        if(!add&&std::find(choices.begin(),choices.end(),name)==choices.end())throw std::runtime_error("此设备没有该标签");
        change_tag(next,{index},name,add);persist(std::move(next));message(tr(L"已更新此设备的标签"));
    }
    void row_action(bool scanning,int row,int cmd){
        if(!valid_row(scanning,row)||closing)return;
        size_t i=static_cast<size_t>(row);
        if(scanning){
            if(is_scan_sort(cmd)){scan_sort_action(cmd);return;}
            if(cmd==ctxToggle){toggle(true,row);return;}
            if(cmd==ctxCopyMac){clipboard_text(w,wide(mac_text(hits[i].mac)));return;}
            if(cmd==ctxCopyIp){if(hits[i].ip)clipboard_text(w,wide(ipv4_text(hits[i].ip)));return;}
            if(cmd==ctxCopyIpv6){if(!hits[i].ipv6.empty())clipboard_text(w,wide(hits[i].ipv6));return;}
            if(cmd==ctxScanAdd&&!task&&!readOnly)add_hits({i});else if(cmd==ctxEdit)edit_scanned(i);return;
        }
        if(task)return;i=shown.at(i);const auto& d=catalog.devices.at(i);
        if(cmd==ctxCopyMac){clipboard_text(w,wide(d.mac));return;}
        if(cmd==ctxCopyIp||cmd==ctxCopyTarget){auto value=copy_address(d,cmd);if(!value.empty())clipboard_text(w,value);return;}
        if(readOnly)return;
        switch(cmd){
        case ctxWake:start_wake({i},true);break;
        case ctxProbe:start_probe({i},true);break;
        case ctxEdit:edit({i});break;
        case ctxMove:move_devices({i},true);break;
        case ctxTagAdd:row_tag(i,true);break;
        case ctxTagRemove:row_tag(i,false);break;
        case ctxPin:pin_devices({i});break;
        case ctxDelete:remove({i},true);break;
        }
    }
    void row_items(HMENU menu,bool scanning,int row){
        bool write=!task&&!readOnly;
        if(scanning){large_menu_item(menu,ctxToggle,is_checked(true,row)?tr(L"取消勾选"):tr(L"勾选"));if(hits[static_cast<size_t>(row)].ip)large_menu_item(menu,ctxCopyIp,tr(L"复制 IPv4"));if(!hits[static_cast<size_t>(row)].ipv6.empty())large_menu_item(menu,ctxCopyIpv6,tr(L"复制 IPv6（缓存）"));large_menu_item(menu,ctxCopyMac,tr(L"复制 MAC"));large_menu_item(menu,ctxScanAdd,tr(L"添加此设备"),write);large_menu_item(menu,ctxEdit,tr(L"编辑此设备"),write);
            if(!task){Menu submenu;if(submenu.h){scan_sort_items(submenu.h);large_menu_item(menu,ctxScanSortPopup,tr(L"排序"),true,false,submenu.h);submenu.h=nullptr;}}
        }
        else{const auto& d=catalog.devices[shown[static_cast<size_t>(row)]];large_menu_item(menu,ctxWake,tr(L"唤醒此设备"),write&&d.enabled&&d.mode==1);large_menu_item(menu,ctxEdit,tr(L"编辑此设备"),write);large_menu_item(menu,ctxProbe,tr(L"立即探测此设备"),write&&probe_target(d).has_value());
            AppendMenuW(menu,MF_SEPARATOR,0,nullptr);large_menu_item(menu,ctxCopyMac,tr(L"复制 MAC"));
            auto ip=copy_address(d,ctxCopyIp),target=copy_address(d,ctxCopyTarget);
            if(!ip.empty())large_menu_item(menu,ctxCopyIp,tr(L"复制设备 IP"));
            if(!target.empty()&&!same_address(ip,target))large_menu_item(menu,ctxCopyTarget,tr(L"复制唤醒目标地址"));
            AppendMenuW(menu,MF_SEPARATOR,0,nullptr);large_menu_item(menu,ctxMove,tr(L"移至分组"),write);large_menu_item(menu,ctxTagAdd,tr(L"添加标签"),write);large_menu_item(menu,ctxTagRemove,tr(L"移除标签"),write&&!d.tags.empty());
            large_menu_item(menu,ctxPin,d.pinned?tr(L"取消置顶"):tr(L"置顶此设备"),write);AppendMenuW(menu,MF_SEPARATOR,0,nullptr);large_menu_item(menu,ctxDelete,tr(L"删除此设备"),write);}
    }
    void row_menu(bool scanning,int row,POINT screen){
        if(!valid_row(scanning,row)||closing||(!scanning&&task))return;
        clear_click();Menu m;if(!m.h)return;row_items(m.h,scanning,row);
        int selected=TrackPopupMenuEx(m.h,TPM_RETURNCMD|TPM_NONOTIFY|TPM_RIGHTBUTTON,screen.x,screen.y,w,nullptr);
        if(selected)row_action(scanning,row,selected);
    }
    void keyboard_menu(HWND list){if(list!=device&&list!=scanView)return;int row=ListView_GetNextItem(list,-1,LVNI_FOCUSED);if(row<0)return;RECT r{};if(!ListView_GetItemRect(list,row,&r,LVIR_BOUNDS))return;POINT p{r.left,r.bottom};ClientToScreen(list,&p);row_menu(list==scanView,row,p);}
    HFONT menu_font()const{return adapterFont?adapterFont:font;}
    bool measure_menu(MEASUREITEMSTRUCT* m){
        if(m->CtlType!=ODT_MENU||!m->itemData)return false;
        HDC dc=GetDC(w);SIZE size{};if(dc){auto old=SelectObject(dc,menu_font());auto label=reinterpret_cast<const wchar_t*>(m->itemData);GetTextExtentPoint32W(dc,label,lstrlenW(label),&size);SelectObject(dc,old);ReleaseDC(w,dc);}
        m->itemWidth=static_cast<UINT>(std::max(s(180),static_cast<int>(size.cx)+s(58)));
        m->itemHeight=static_cast<UINT>(std::max(s(44),static_cast<int>(size.cy)+s(16)));return true;
    }
    bool draw_menu(DRAWITEMSTRUCT* d){
        if(d->CtlType!=ODT_MENU||!d->itemData)return false;
        bool selected=(d->itemState&ODS_SELECTED)!=0,disabled=(d->itemState&(ODS_GRAYED|ODS_DISABLED))!=0;
        int saved=SaveDC(d->hDC);FillRect(d->hDC,&d->rcItem,ui_brush(selected?COLOR_HIGHLIGHT:COLOR_MENU));
        auto rect=d->rcItem;rect.left+=s(12);rect.right-=s(12);
        auto old=SelectObject(d->hDC,menu_font());SetBkMode(d->hDC,TRANSPARENT);SetTextColor(d->hDC,ui_color(disabled?COLOR_GRAYTEXT:selected?COLOR_HIGHLIGHTTEXT:COLOR_MENUTEXT));
        if((d->itemID>=ctxColumnBase&&d->itemID<ctxColumnBase+columnCount)||d->itemID==ctxTargetAuto||(d->itemID>=ctxLangAuto&&d->itemID<=ctxLangEnglish)||(d->itemID>=ctxThemeAuto&&d->itemID<=ctxThemeDark)){
            RECT check=rect;check.right=check.left+s(22);if(d->itemState&ODS_CHECKED)DrawTextW(d->hDC,L"✓",-1,&check,DT_SINGLELINE|DT_VCENTER|DT_CENTER|DT_NOPREFIX);rect.left+=s(26);
        }
        if(d->itemID==ctxScanIpv6){RECT check=rect;check.left=check.right-s(22);if(d->itemState&ODS_CHECKED)DrawTextW(d->hDC,L"✓",-1,&check,DT_SINGLELINE|DT_VCENTER|DT_CENTER|DT_NOPREFIX);rect.right-=s(26);}
        DrawTextW(d->hDC,reinterpret_cast<const wchar_t*>(d->itemData),-1,&rect,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);SelectObject(d->hDC,old);
        if(saved)RestoreDC(d->hDC,saved);return true;
    }
    void option_items(HMENU menu){
        if(scanMode)large_menu_item(menu,ctxScanIpv6,tr(L"显示 IPv6 地址"),true,scanIpv6Visible);else large_menu_item(menu,ctxColumns,tr(L"列表列设置"));
        large_menu_item(menu,ctxAdapter,tr(L"发送网卡"),!readOnly);large_menu_item(menu,ctxRetry,tr(L"重试未完成/发送失败"),!readOnly&&!retryTargets.empty());
        large_menu_item(menu,ctxRestore,tr(L"恢复上次有效备份"),dataLock!=INVALID_HANDLE_VALUE&&GetFileAttributesW((storePath+L".bak").c_str())!=INVALID_FILE_ATTRIBUTES);
        bool hasLog=GetFileAttributesW(log_path().c_str())!=INVALID_FILE_ATTRIBUTES;large_menu_item(menu,ctxViewLog,tr(L"查看任务日志 / 容量设置"),!readOnly);large_menu_item(menu,ctxExportLog,tr(L"导出任务日志"),!readOnly&&hasLog);large_menu_item(menu,ctxClearLog,tr(L"清空任务日志"),!readOnly&&hasLog);
        Menu lang,theme;
        if(lang.h){const wchar_t* names[]={tr(L"自动"),L"简体中文",L"繁體中文",L"English"};for(int i=0;i<4;++i)large_menu_item(lang.h,ctxLangAuto+i,names[i],!readOnly,static_cast<int>(displayPrefs.language)==i);large_menu_item(menu,ctxLangMenu,tr(L"语言"),!readOnly,false,lang.h);lang.h=nullptr;}
        if(theme.h){const wchar_t* names[]={tr(L"自动"),tr(L"浅色"),tr(L"深色")};for(int i=0;i<3;++i)large_menu_item(theme.h,ctxThemeAuto+i,names[i],!readOnly,static_cast<int>(displayPrefs.theme)==i);large_menu_item(menu,ctxThemeMenu,tr(L"主题"),!readOnly,false,theme.h);theme.h=nullptr;}
        large_menu_item(menu,ctxAbout,tr(L"关于糖心唤醒"));
        large_menu_item(menu,ctxPrivacy,tr(L"隐私与开源声明"));large_menu_item(menu,ctxWebsite,tr(L"官方网站"));large_menu_item(menu,ctxGithub,L"GitHub");
    }
    void tool_items(HMENU menu){large_menu_item(menu,ctxDetector,tr(L"魔术包检测"));}
    void show_tools(){
        Menu m;if(!m.h)return;tool_items(m.h);RECT r{};GetWindowRect(controls[toolsMenu],&r);
        if(TrackPopupMenuEx(m.h,TPM_RETURNCMD|TPM_NONOTIFY|TPM_RIGHTBUTTON,r.left,r.bottom,w,nullptr)==ctxDetector)detector_form(w,font,dpi);
    }
    bool restart_allowed()const{
        if(readOnly||closing||task||probeTask||detector_open())return false;
        // Observe, never acquire the scheduled-wake gate just to restart the UI.
        if(GetFileAttributesW(task_gate_path(storePath).c_str())!=INVALID_FILE_ATTRIBUTES)return false;
        auto err=GetLastError();return err==ERROR_FILE_NOT_FOUND||err==ERROR_PATH_NOT_FOUND;
    }
    bool begin_restart(){
        if(!restart_allowed())return false;
        // A storage failure must not discard pending selection changes.
        if(selectionDirty){save_catalog_file(storePath,catalog,false);selectionDirty=false;}
        if(!restart_allowed())return false;
        restartRequested=true;close();return true;
    }
    void language_restart_prompt(){
        const bool allowed=restart_allowed();
        const TASKDIALOG_BUTTON buttons[]={{100,tr(L"立即重启")},{101,tr(L"稍后重启")}};
        TASKDIALOGCONFIG dialog{sizeof dialog};dialog.hwndParent=w;dialog.dwFlags=TDF_ALLOW_DIALOG_CANCELLATION;
        dialog.pszWindowTitle=tr(L"糖心唤醒");dialog.pszMainInstruction=tr(L"语言设置已保存");
        dialog.pszContent=allowed?tr(L"重启程序后生效。请确认设备已保存，且没有正在进行的操作。"):tr(L"当前有任务或检测窗口未关闭，请完成操作后再重启。");
        dialog.pButtons=allowed?buttons:buttons+1;dialog.cButtons=allowed?2:1;dialog.nDefaultButton=101;
        int choice=101;
        if(FAILED(TaskDialogIndirect(&dialog,&choice,nullptr,nullptr))){
            if(allowed&&MessageBoxW(w,dialog.pszContent,dialog.pszMainInstruction,MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)==IDYES)choice=100;
            else if(!allowed)MessageBoxW(w,dialog.pszContent,dialog.pszMainInstruction,MB_OK|MB_ICONINFORMATION);
        }
        if(choice==100&&!begin_restart())MessageBoxW(w,tr(L"当前有任务或检测窗口未关闭，请完成操作后再重启。"),tr(L"糖心唤醒"),MB_OK|MB_ICONINFORMATION);
    }
    void show_options(){
        Menu m;if(!m.h)return;option_items(m.h);RECT r{};GetWindowRect(controls[optionsMenu],&r);
        int cmd=TrackPopupMenuEx(m.h,TPM_RETURNCMD|TPM_NONOTIFY|TPM_RIGHTBUTTON,r.left,r.bottom,w,nullptr);
        if(cmd==ctxScanIpv6)toggle_scan_ipv6();else if(cmd==ctxColumns)column_menu({r.left,r.bottom});
        else if(cmd==ctxAdapter)edit_send_adapter();else if(cmd==ctxRetry)start_wake(retryTargets);else if(cmd==ctxRestore)restore_backup();else if(cmd==ctxViewLog)show_task_log();else if(cmd==ctxExportLog)export_task_log();else if(cmd==ctxClearLog)clear_task_log();
        else if((cmd>=ctxLangAuto&&cmd<=ctxLangEnglish)||(cmd>=ctxThemeAuto&&cmd<=ctxThemeDark)){
            if(readOnly||task||closing)return;auto next=displayPrefs;
            if(cmd<=ctxLangEnglish)next.language=static_cast<Language>(cmd-ctxLangAuto);else next.theme=static_cast<Theme>(cmd-ctxThemeAuto);
            auto old=displayPrefs;if(!(next==old)){save_display(storePath,next);displayPrefs=next;}
            if(old.theme!=next.theme)restyle();
            if(cmd<=ctxLangEnglish&&(next.language!=old.language||(next.language==Language::automatic?system_language(GetUserDefaultUILanguage()):next.language)!=current_language()))language_restart_prompt();
        }
        else if(cmd==ctxWebsite||cmd==ctxGithub){auto url=cmd==ctxWebsite?L"https://aibit.ltd/":L"https://github.com/forMoneyUp/CandyWake";if(reinterpret_cast<INT_PTR>(ShellExecuteW(w,L"open",url,nullptr,nullptr,SW_SHOWNORMAL))<=32)alert(w,tr(L"无法打开链接"));}
        else if(cmd==ctxPrivacy)MessageBoxW(w,tr(L"隐私说明：设备清单（含备注、MAC、地址、分组、标签）、选择、计划和任务日志仅保存在本地目录。本程序不主动上传这些数据，不使用广告、遥测或云端账户。扫描、唤醒、探测和监听会按功能在网络上发送或接收数据；监听不保存接收内容。导入导出由用户触发，导出的文件可能含网络标识，请自行保管。\n\n开源：CandyWake 桌面端采用 Apache License 2.0；nlohmann/json 采用 MIT License（Copyright © 2013–2025 Niels Lohmann）。完整许可见随包 LICENSE、THIRD-PARTY-NOTICES.txt。\n\n仅对您获授权的设备和网络使用。发送成功不代表设备已开机。官网：https://aibit.ltd/\nGitHub：https://github.com/forMoneyUp/CandyWake"),tr(L"隐私与开源声明"),MB_OK|MB_ICONINFORMATION);
        else if(cmd==ctxAbout)
            MessageBoxW(w,tr(L"CandyWake 0.10.17 · 糖心唤醒\n\n轻量、非常驻、用完即停。\n本地 IPv4 UDP 唤醒、定时唤醒、ARP 扫描、IPv6 邻居缓存辅助发现与设备状态探测。\n低性能／默认（自动）／高性能；任务期间按整机负载调节。支持分批唤醒。\n\n数据保护：首次保存或打开有效清单缺少备份时，自动创建本地备份。\n新增、删除、修改等配置变更保存时，仅保留一份变更前的有效备份。\n仅改变设备勾选不更新备份，无定期备份或后台任务。\n手动恢复时，另存恢复前的原始配置，避免二次丢失。"),tr(L"关于"),MB_OK|MB_ICONINFORMATION);
    }
    LRESULT notify(NMHDR* n){
        if(dotTip&&n->hwndFrom==dotTip&&n->code==TTN_GETDISPINFOW){
            dotText=valid_row(false,dotRow)?probe_tip(catalog.devices[shown[static_cast<size_t>(dotRow)]]):L"";
            reinterpret_cast<NMTTDISPINFOW*>(n)->lpszText=dotText.data();return 0;
        }
        if((device&&n->hwndFrom==ListView_GetHeader(device))||(scanView&&n->hwndFrom==ListView_GetHeader(scanView))){
            if(n->code==HDN_ENDTRACKW||n->code==HDN_ITEMCHANGEDW){update_header_tip();update_scroll_arrows();}return 0;
        }
        bool scanList=n->idFrom==scanListId();
        if(n->idFrom!=deviceList&&!scanList)return 0;
        HWND list=scanList?scanView:device;
        if(n->code==LVN_GETDISPINFOW){display(scanList,reinterpret_cast<NMLVDISPINFOW*>(n));return 0;}
        if(n->code==LVN_COLUMNCLICK){auto* event=reinterpret_cast<NMLISTVIEW*>(n);if(scanList)sort_scan(event->iSubItem,scanSortColumn==event->iSubItem&&!scanSortDescending);else sort_device_column(event->iSubItem);return 0;}
        if(!scanList&&n->code==LVN_GETINFOTIPW){auto* tip=reinterpret_cast<NMLVGETINFOTIPW*>(n);if(valid_row(false,tip->iItem)&&tip->pszText&&tip->cchTextMax>0){auto text=probe_tip(catalog.devices[shown[static_cast<size_t>(tip->iItem)]]);lstrcpynW(tip->pszText,text.c_str(),tip->cchTextMax);}return 0;}
        if(n->code==NM_CLICK){
            auto* event=reinterpret_cast<NMITEMACTIVATE*>(n);int row=event->iItem;if(row<0)row=row_at(list,event->ptAction);
            auto key=row_key(scanList,row);auto now=GetTickCount64();
            // Some touch/remote input emits two ordinary clicks instead of WM_LBUTTONDBLCLK.
            // Only combine real hit points on the same device within the system time and distance.
            const bool checkbox=checkbox_hit(list,event->ptAction);
            if(!checkbox&&!key.empty()&&lastClick&&lastClick->list==list&&lastClick->key==key&&now-lastClick->at<=GetDoubleClickTime()&&
               row_at(list,event->ptAction)==row&&row_at(list,lastClick->point)==row&&
               abs(event->ptAction.x-lastClick->point.x)<=GetSystemMetrics(SM_CXDOUBLECLK)/2&&abs(event->ptAction.y-lastClick->point.y)<=GetSystemMetrics(SM_CYDOUBLECLK)/2){
                auto click=std::move(*lastClick);edit_double(list,row,click);return 0;
            }
            clear_click();
            if(!key.empty()&&!closing){
                if(checkbox)toggle(scanList,row);
                else if(row_at(list,event->ptAction)==row)lastClick=RowClick{list,std::move(key),now,event->ptAction}; // only for two-click touch/remote fallback
            }
            return 0;
        }
        if(n->code==NM_RCLICK){auto* a=reinterpret_cast<NMITEMACTIVATE*>(n);int row=a->iItem;if(row<0){LVHITTESTINFO hit{};hit.pt=a->ptAction;row=ListView_SubItemHitTest(list,&hit);}POINT p=a->ptAction;ClientToScreen(list,&p);row_menu(scanList,row,p);return 1;}
        if(n->code==LVN_KEYDOWN&&reinterpret_cast<NMLVKEYDOWN*>(n)->wVKey==VK_SPACE){clear_click();toggle(scanList,ListView_GetNextItem(list,-1,LVNI_FOCUSED));}
        return 0;
    }
    static UINT_PTR scanListId(){return cwui::scanList;}
    void finish_close(){
        if(task||probeTask)return;
        if(flush_selection())DestroyWindow(w);else{closing=false;enable();arm_probe();message(tr(L"任务已结束，程序未退出。"));}
    }
    void close(){
        if(closing)return;
        if(task&&MessageBoxW(w,tr(L"任务正在运行。取消剩余任务并退出？"),tr(L"糖心唤醒"),MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)!=IDYES)return;
        clear_click();closing=true;pause_probe();
        if(task){task->request_cancel();show_scan_progress();enable();}
        if(task||probeTask)message(tr(L"取消在途任务后自动退出……"));
        finish_close();
    }
    ~App(){if(probeTask)probeTask.reset();if(task)task.reset();if(dataLock!=INVALID_HANDLE_VALUE)CloseHandle(dataLock);if(checks)ImageList_Destroy(checks);if(deviceChecks)ImageList_Destroy(deviceChecks);if(sortImages)ImageList_Destroy(sortImages);if(adapterFont)DeleteObject(adapterFont);if(wakeFont)DeleteObject(wakeFont);if(font&&font!=GetStockObject(DEFAULT_GUI_FONT))DeleteObject(font);}
};
LRESULT CALLBACK proc(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    auto* a=reinterpret_cast<App*>(GetWindowLongPtrW(w,GWLP_USERDATA));
    if(msg==WM_NCCREATE){a=static_cast<App*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);a->w=w;SetWindowLongPtrW(w,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(a));}
    if(!a)return DefWindowProcW(w,msg,wp,lp);LRESULT themed=0;if(palette_message(w,msg,wp,lp,themed))return themed;
    try{
        switch(msg){
        case WM_CREATE:a->create();return 0;
        case WM_SETTINGCHANGE:case WM_SYSCOLORCHANGE:if(a->status)a->restyle();break;
        case WM_SIZE:a->minimized=wp==SIZE_MINIMIZED;a->layout();a->visibility_changed();return 0;
        case WM_ACTIVATE:a->active=LOWORD(wp)!=WA_INACTIVE;if(a->status)a->visibility_changed();break;
        case WM_SHOWWINDOW:if(!wp)a->pause_probe();else if(a->status)a->visibility_changed();break;
        case WM_TIMER:if(wp==probeTimerId){a->probe_timer();return 0;}break;
        case WM_GETMINMAXINFO:{auto* m=reinterpret_cast<MINMAXINFO*>(lp);m->ptMinTrackSize={a->s(800),a->s(520)};return 0;}
        case WM_COMMAND:if(a->status)a->command(LOWORD(wp),HIWORD(wp));return 0;
        case WM_MEASUREITEM:if(!wp&&a->measure_menu(reinterpret_cast<MEASUREITEMSTRUCT*>(lp)))return TRUE;if(wp==groupList){auto* m=reinterpret_cast<MEASUREITEMSTRUCT*>(lp);m->itemHeight=static_cast<UINT>(a->s(36));return TRUE;}break;
        case WM_DRAWITEM:if(!wp&&a->draw_menu(reinterpret_cast<DRAWITEMSTRUCT*>(lp)))return TRUE;if(wp==groupList){auto* d=reinterpret_cast<DRAWITEMSTRUCT*>(lp);bool sel=(d->itemState&ODS_SELECTED)!=0;FillRect(d->hDC,&d->rcItem,ui_brush(sel?COLOR_HIGHLIGHT:COLOR_WINDOW));
            if(d->itemID!=static_cast<UINT>(-1)){int len=static_cast<int>(SendMessageW(d->hwndItem,LB_GETTEXTLEN,d->itemID,0));if(len>=0){std::wstring txt(static_cast<size_t>(len)+1,L'\0');SendMessageW(d->hwndItem,LB_GETTEXT,d->itemID,reinterpret_cast<LPARAM>(txt.data()));auto rect=d->rcItem;rect.left+=a->s(8);SetTextColor(d->hDC,ui_color(sel?COLOR_HIGHLIGHTTEXT:COLOR_WINDOWTEXT));SetBkMode(d->hDC,TRANSPARENT);auto old=SelectObject(d->hDC,a->font);DrawTextW(d->hDC,txt.c_str(),len,&rect,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);SelectObject(d->hDC,old);}}
            if(d->itemState&ODS_FOCUS)DrawFocusRect(d->hDC,&d->rcItem);return TRUE;}break;
        case WM_NOTIFY:return a->notify(reinterpret_cast<NMHDR*>(lp));
        case WM_CONTEXTMENU:if(GET_X_LPARAM(lp)==-1&&GET_Y_LPARAM(lp)==-1)a->keyboard_menu(reinterpret_cast<HWND>(wp));return 0;
        case progressMsg:a->progress();return 0;
        case completeMsg:a->complete();return 0;
        case probeCompleteMsg:a->probe_complete();return 0;
        case columnWidthMsg:a->width_changed();return 0;
        case WM_CLOSE:a->close();return 0;
        case WM_DESTROY:PostQuitMessage(0);return 0;
        }
    }catch(const std::exception& e){if(a->smoke)return -1;alert(w,ws(e));if(msg==WM_CREATE)return -1;if(a->status)a->enable();}
    return DefWindowProcW(w,msg,wp,lp);
}
// Scope the startup mutex and window identity to the configuration directory.
std::wstring instance_key(const std::wstring& store){return config_key(store);}
void activate_existing(HWND main){
    if(IsIconic(main))ShowWindowAsync(main,SW_RESTORE);
    HWND target=main;
    for(int i=0;i<8;++i){HWND popup=GetLastActivePopup(target);if(popup==target||!IsWindowVisible(popup))break;target=popup;}
    if(!SetForegroundWindow(target)){FLASHWINFO flash{sizeof flash,main,FLASHW_TRAY,3,0};FlashWindowEx(&flash);}
}
struct InstanceGate{
    HANDLE mutex=nullptr,ready=nullptr;bool owner=false;
    std::wstring windowClass;
    ~InstanceGate(){if(owner){if(ready)ResetEvent(ready);ReleaseMutex(mutex);}if(ready)CloseHandle(ready);if(mutex)CloseHandle(mutex);}
    bool enter(const std::wstring& store,bool hiddenTest=false){
        auto key=instance_key(store);windowClass=classPrefix+key;
        auto name=L"Local\\CandyWake.Instance."+key;
        mutex=CreateMutexW(nullptr,FALSE,name.c_str());if(!mutex)throw std::runtime_error("无法创建启动锁");
        ready=CreateEventW(nullptr,TRUE,FALSE,(name+L".Ready").c_str());if(!ready)throw std::runtime_error("无法创建启动信号");
        HANDLE handles[]{mutex,ready};
        // One bounded wait during simultaneous startup, no resident monitor.
        DWORD result=WaitForMultipleObjects(2,handles,FALSE,6000);
        if(result==WAIT_OBJECT_0||result==WAIT_ABANDONED_0){owner=true;ResetEvent(ready);return true;}
        if(result==WAIT_OBJECT_0+1){
            if(HWND w=FindWindowW(windowClass.c_str(),nullptr)){if(!hiddenTest)activate_existing(w);return false;}
            // Previous window may have just closed; take the lock if it is released.
            result=WaitForSingleObject(mutex,6000);
            if(result==WAIT_OBJECT_0||result==WAIT_ABANDONED){owner=true;ResetEvent(ready);return true;}
        }
        throw std::runtime_error("糖心唤醒正在启动或退出，请稍后再试");
    }
    void signal_ready(){SetEvent(ready);}
};
std::wstring storage_path(){
    wchar_t path[32768]{};DWORD n=GetModuleFileNameW(nullptr,path,static_cast<DWORD>(std::size(path)));
    if(!n||n>=std::size(path))throw std::runtime_error("无法定位程序目录");
    std::wstring p(path,n);return p.substr(0,p.find_last_of(L"\\/")+1)+L"CandyWake.devices.json";
}
void pump(){MSG m{};while(PeekMessageW(&m,nullptr,0,0,PM_REMOVE)){TranslateMessage(&m);DispatchMessageW(&m);}}
void row_touch(App& a,bool scan,int row,bool checkbox=true){
    NMITEMACTIVATE event{};event.hdr.hwndFrom=scan?a.scanView:a.device;event.hdr.idFrom=scan?cwui::scanList:deviceList;event.hdr.code=NM_CLICK;event.iItem=row;
    if(checkbox){
        ListView_EnsureVisible(event.hdr.hwndFrom,row,FALSE);RECT r{};ListView_GetItemRect(event.hdr.hwndFrom,row,&r,LVIR_BOUNDS);
        event.ptAction={r.left,(r.top+r.bottom)/2};for(int x=r.left;x<r.left+a.s(90);++x){event.ptAction.x=x;if(App::checkbox_hit(event.hdr.hwndFrom,event.ptAction))break;}
    }else{RECT r{};ListView_GetSubItemRect(event.hdr.hwndFrom,row,scan?2:1,LVIR_BOUNDS,&r);event.ptAction={(r.left+r.right)/2,(r.top+r.bottom)/2};}
    SendMessageW(a.w,WM_NOTIFY,event.hdr.idFrom,reinterpret_cast<LPARAM>(&event));
}
bool state_image(App& a,bool scan,int row,bool checked){
    NMLVDISPINFOW event{};event.hdr.hwndFrom=scan?a.scanView:a.device;event.hdr.idFrom=scan?cwui::scanList:deviceList;event.hdr.code=LVN_GETDISPINFOW;
    event.item.mask=LVIF_STATE;event.item.iItem=row;SendMessageW(a.w,WM_NOTIFY,event.hdr.idFrom,reinterpret_cast<LPARAM>(&event));
    return (event.item.state&LVIS_STATEIMAGEMASK)==static_cast<UINT>(INDEXTOSTATEIMAGEMASK(checked?2:1));
}
int display_smoke(App& a){
    if(a.readOnly||!a.device||!a.status)return 201;
    if(input(a.controls[manage])!=tr(L"设备管理")||input(a.controls[wakeSelected])!=tr(L"唤醒选中"))return 202;
    if(current_language()==Language::english&&(input(a.controls[manage])!=L"Devices"||input(a.controls[wakeSelected])!=L"Wake selected"))return 203;
    if(current_language()==Language::traditional&&(input(a.controls[manage])!=L"裝置管理"||input(a.controls[wakeSelected])!=L"喚醒選中"))return 204;
    if(system_language(MAKELANGID(LANG_CHINESE,SUBLANG_CHINESE_SIMPLIFIED))!=Language::simplified||system_language(MAKELANGID(LANG_CHINESE,SUBLANG_CHINESE_TRADITIONAL))!=Language::traditional||system_language(MAKELANGID(LANG_ENGLISH,SUBLANG_ENGLISH_US))!=Language::english)return 206;
    if(!(decode_display("invalid")==DisplayPreferences{})||!(decode_display(encode_display(a.displayPrefs))==a.displayPrefs))return 207;
    Menu m;a.option_items(m.h);if(!GetSubMenu(m.h,7)||!GetSubMenu(m.h,8))return 208;
    save_display(a.storePath,a.displayPrefs);if(!(load_display(a.storePath)==a.displayPrefs))return 209;
    if(GetFileAttributesW(a.storePath.c_str())!=INVALID_FILE_ATTRIBUTES)return 210;
    if(!a.protected_path(display_path(a.storePath))||!a.protected_path(executable_path())||!a.protected_path(a.storePath+L".recovery-test")||!a.protected_path(L"test.EXE")||a.protected_path(a.storePath+L".export.json"))return 215;
    if(!forms_self_test(a.w,a.font,a.dpi)||!schedule_forms_self_test(a.w,a.font,a.dpi,a.storePath))return 211;
    auto old=dark_palette();a.displayPrefs.theme=old?Theme::light:Theme::dark;a.restyle();
    HIGHCONTRASTW hc{sizeof hc};SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof hc,&hc,0);
    if(!(hc.dwFlags&HCF_HIGHCONTRASTON)&&dark_palette()==old)return 212;
    if(ListView_GetTextColor(a.device)!=ui_color(COLOR_WINDOWTEXT)||ListView_GetBkColor(a.device)!=ui_color(COLOR_WINDOW))return 213;
    const auto selected=a.catalog.selected;SendMessageW(a.controls[descending],BM_CLICK,0,0);if(SendMessageW(a.controls[descending],BM_GETCHECK,0,0)!=BST_CHECKED||a.catalog.selected!=selected)return 214;
    for(auto pair:{std::pair<int,int>{wakeSelected,114},{scheduleWake,102}}){
        RECT actual{};GetClientRect(a.controls[pair.first],&actual);if(actual.right<a.icon_button_width(pair.first,pair.second))return 216;
    }
    if(!a.restart_allowed())return 217;
    {TaskGate held(task_gate_path(a.storePath));if(!held||a.restart_allowed())return 218;}
    a.task=std::make_unique<Task>();if(a.restart_allowed())return 219;a.task.reset();
    HWND detect=detector_form(a.w,a.font,a.dpi,false);if(!detect||a.restart_allowed())return 220;DestroyWindow(detect);
    a.selectionDirty=true;if(!a.begin_restart()||!a.restartRequested||a.selectionDirty||IsWindow(a.w)||GetFileAttributesW(a.storePath.c_str())==INVALID_FILE_ATTRIBUTES)return 221;
    DeleteFileW(display_path(a.storePath).c_str());return 0;
}
int smoke_test(App& a){
    if(a.readOnly||!a.device||!a.status)return 2;
    if(!forms_self_test(a.w,a.font,a.dpi)||!schedule_forms_self_test(a.w,a.font,a.dpi,a.storePath))return 23;
    // Native popup entries use the actual owner-draw path and touch-sized measure.
    Menu opt,tools;if(!opt.h||!tools.h)return 101;a.option_items(opt.h);a.tool_items(tools.h);
    if(GetMenuItemCount(opt.h)!=13||GetMenuItemCount(tools.h)!=1||GetMenuState(opt.h,ctxDetector,MF_BYCOMMAND)!=static_cast<UINT>(-1)||input(a.controls[toolsMenu])!=L"工具")return 102;
    auto languageMenu=GetSubMenu(opt.h,7),themeMenu=GetSubMenu(opt.h,8);if(!languageMenu||!themeMenu||GetMenuItemCount(languageMenu)!=4||GetMenuItemCount(themeMenu)!=3||!(GetMenuState(languageMenu,ctxLangSimplified,MF_BYCOMMAND)&MF_CHECKED)||!(GetMenuState(themeMenu,ctxThemeLight,MF_BYCOMMAND)&MF_CHECKED))return 205;
    RECT optionsRect{},toolsRect{};GetWindowRect(a.controls[optionsMenu],&optionsRect);GetWindowRect(a.controls[toolsMenu],&toolsRect);if(toolsRect.left<optionsRect.right||toolsRect.top!=optionsRect.top)return 103;
    MENUITEMINFOW mi{sizeof mi};mi.fMask=MIIM_ID|MIIM_FTYPE|MIIM_DATA|MIIM_STATE;
    if(!GetMenuItemInfoW(tools.h,0,TRUE,&mi)||mi.wID!=ctxDetector||!(mi.fType&MFT_OWNERDRAW)||!mi.dwItemData)return 104;
    MEASUREITEMSTRUCT measured{};measured.CtlType=ODT_MENU;measured.itemID=mi.wID;measured.itemData=mi.dwItemData;
    if(!SendMessageW(a.w,WM_MEASUREITEM,0,reinterpret_cast<LPARAM>(&measured))||measured.itemHeight<static_cast<UINT>(a.s(44)))return 105;
    HDC screen=GetDC(a.w),canvas=CreateCompatibleDC(screen);HBITMAP surface=CreateCompatibleBitmap(screen,measured.itemWidth,measured.itemHeight);ReleaseDC(a.w,screen);
    if(!canvas||!surface){if(canvas)DeleteDC(canvas);if(surface)DeleteObject(surface);return 106;}
    auto old=SelectObject(canvas,surface);DRAWITEMSTRUCT drawn{};drawn.CtlType=ODT_MENU;drawn.itemID=mi.wID;drawn.itemData=mi.dwItemData;drawn.hDC=canvas;drawn.rcItem={0,0,static_cast<LONG>(measured.itemWidth),static_cast<LONG>(measured.itemHeight)};drawn.itemState=ODS_SELECTED;
    bool painted=SendMessageW(a.w,WM_DRAWITEM,0,reinterpret_cast<LPARAM>(&drawn))!=0&&GetPixel(canvas,1,1)==GetSysColor(COLOR_HIGHLIGHT);SelectObject(canvas,old);DeleteObject(surface);DeleteDC(canvas);if(!painted)return 107;
    // Native autocheck preserves keyboard/click semantics and uses the shared list image.
    HWND reverse=a.controls[descending];if(SendMessageW(reverse,BM_GETCHECK,0,0)!=BST_UNCHECKED)return 78;
    SendMessageW(reverse,BM_CLICK,0,0);if(SendMessageW(reverse,BM_GETCHECK,0,0)!=BST_CHECKED)return 79;
    SendMessageW(reverse,BM_CLICK,0,0);if(SendMessageW(reverse,BM_GETCHECK,0,0)!=BST_UNCHECKED)return 80;
    a.view(true);
    if(SendMessageW(a.speed,CB_GETITEMHEIGHT,static_cast<WPARAM>(-1),0)!=a.s(34)||SendMessageW(a.speed,CB_GETITEMHEIGHT,0,0)!=a.s(38)||SendMessageW(a.speed,CB_GETCURSEL,0,0)!=1)return 81;
    if(a.adapterFont&&reinterpret_cast<HFONT>(SendMessageW(a.speed,WM_GETFONT,0,0))!=a.adapterFont)return 82;
    RECT comboRect{},buttonRect{};GetWindowRect(a.speed,&comboRect);GetWindowRect(a.controls[scanStart],&buttonRect);
    if(comboRect.top!=buttonRect.top||abs((comboRect.bottom-comboRect.top)-(buttonRect.bottom-buttonRect.top))>a.s(6))return 83;
    a.view(false);if(SendMessageW(a.speed,CB_GETITEMHEIGHT,static_cast<WPARAM>(-1),0)!=a.s(29)||SendMessageW(a.speed,CB_GETCURSEL,0,0)!=1)return 84;
    Device d;d.id=new_id();d.name="Smoke device";d.mac="02:01:02:03:04:05";d.broadcast="192.168.1.255";d.useUnicast=true;d.unicast="127.0.0.1";d.group="Lab";validate(d);
    SOCKET rx=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(rx==INVALID_SOCKET)return 9;
    struct Receiver{SOCKET s;~Receiver(){closesocket(s);}} receiver{rx};
    sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);int timeout=2000,len=sizeof addr;
    setsockopt(rx,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof timeout);
    if(bind(rx,reinterpret_cast<sockaddr*>(&addr),sizeof addr)||getsockname(rx,reinterpret_cast<sockaddr*>(&addr),&len))return 10;
    d.port=ntohs(addr.sin_port);Catalog c;c.devices={d};c.groups={"Empty","Lab"};add_label(c,LabelKind::tag,"SmokeTag");change_tag(c,{0},"SmokeTag",true);a.persist(c);
    if(ListView_GetItemCount(a.device)!=1||decode_catalog(read_file(a.storePath),true).groups.size()!=2||SendMessageW(a.groupControl,LB_GETCOUNT,0,0)!=4)return 3;
    HANDLE other=CreateFileW((a.storePath+L".lock").c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,0,nullptr);if(other!=INVALID_HANDLE_VALUE){CloseHandle(other);return 11;}
    // Automatic visibility follows the complete catalog, not filtering or selection.
    auto broadcastCatalog=c;broadcastCatalog.devices[0].useUnicast=false;
    a.persist(broadcastCatalog);
    if(!a.columns.autoTarget||a.columns.visible[3]||ListView_GetColumnWidth(a.device,a.column_slot(3))!=0||std::wstring(columnNames[3])!=L"唤醒目标地址"||std::wstring(deviceSortNames[3])!=L"唤醒目标地址")return 164;
    a.persist(c);
    if(!a.columns.visible[3]||ListView_GetColumnWidth(a.device,a.column_slot(3))!=a.s(a.columns.widths[3]))return 165;
    set(a.search,L"no matching device");if(!a.columns.visible[3]||!a.shown.empty())return 167;set(a.search,L"");
    a.column_action(ctxColumnBase+3);a.load_columns();
    if(a.columns.autoTarget||a.columns.visible[3]||ListView_GetColumnWidth(a.device,a.column_slot(3))!=0)return 166;
    a.persist(broadcastCatalog);a.persist(c);if(a.columns.visible[3])return 168;
    a.column_action(ctxTargetAuto);a.load_columns();if(!a.columns.autoTarget||!a.columns.visible[3])return 169;
    a.persist(broadcastCatalog);if(a.columns.visible[3]||ListView_GetColumnWidth(a.device,a.column_slot(3))!=0)return 170;
    a.column_action(ctxColumnBase+3);a.load_columns();if(a.columns.autoTarget||!a.columns.visible[3])return 171;
    a.persist(c);a.persist(broadcastCatalog);if(!a.columns.visible[3])return 172;
    a.persist(c);
    // Native header reorder, separate overflow arrows, hide/show and persisted layout.
    int originalWidth=ListView_GetColumnWidth(a.device,8);
    ListView_SetColumnWidth(a.device,8,a.s(600));a.update_scroll_arrows();
    auto visible=[](HWND h){return (GetWindowLongPtrW(h,GWL_STYLE)&WS_VISIBLE)!=0;};
    HWND header=ListView_GetHeader(a.device);
    if(!App::scroll_room(a.device,true)||!visible(a.controls[listRight])||visible(a.controls[listLeft]))return 49;
    a.active=true;
    RECT source{},target{};Header_GetItemRect(header,1,&source);Header_GetItemRect(header,3,&target);
    int from=(source.left+source.right)/2,to=target.right-a.s(8);
    SendMessageW(header,WM_LBUTTONDOWN,MK_LBUTTON,MAKELPARAM(from,a.s(10)));
    SendMessageW(header,WM_MOUSEMOVE,MK_LBUTTON,MAKELPARAM(to,a.s(10)));
    SendMessageW(header,WM_LBUTTONUP,0,MAKELPARAM(to,a.s(10)));
    std::array<int,columnCount> nativeOrder{};ListView_GetColumnOrderArray(a.device,columnCount,nativeOrder.data());
    if(nativeOrder!=ColumnLayout{}.order||a.columns.order!=std::array<int,columnCount>{0,2,3,1,4,5,6,7,8,9}||a.probeTask||a.dragHeader)return 50;
    const std::array<std::wstring,columnCount> expected{L"",L"Smoke device",wide(d.mac),wide(d.unicast),std::to_wstring(d.port),L"Lab",L"SmokeTag",L"UDP 单播",L"",wide(d.unicast)};
    auto cells_match=[&]{
        for(int slot=0;slot<columnCount;++slot){
            int col=a.columns.order[slot];wchar_t caption[128]{},value[256]{};
            LVCOLUMNW item{};item.mask=LVCF_TEXT;item.pszText=caption;item.cchTextMax=128;
            if(!ListView_GetColumn(a.device,slot,&item)||std::wstring(caption)!=columnNames[col])return false;
            LVITEMW row{};row.mask=LVIF_TEXT;row.iItem=0;row.iSubItem=slot;row.pszText=value;row.cchTextMax=256;
            if(!ListView_GetItem(a.device,&row)||std::wstring(value)!=expected[col])return false;
            if(a.columns.visible[col]&&slot>0){RECT body{},head{};if(!ListView_GetSubItemRect(a.device,0,slot,LVIR_BOUNDS,&body)||!Header_GetItemRect(header,slot,&head))return false;
                MapWindowPoints(header,a.device,reinterpret_cast<POINT*>(&head),2);if(body.left!=head.left||body.right!=head.right)return false;}
        }return true;
    };
    if(!cells_match())return 76;
    // The state image column cannot be dragged or hidden; user selection and data are unrelated.
    auto bytes=read_file(a.storePath);a.column_action(ctxColumnBase);a.column_action(ctxColumnBase+1);
    if(!a.columns.visible[0]||!a.columns.visible[1])return 62;
    a.column_action(ctxColumnBase+6);a.column_action(ctxColumnBase+5);
    if(a.columns.visible[5]||a.columns.visible[6]||ListView_GetColumnWidth(a.device,a.column_slot(5))!=0||ListView_GetColumnWidth(a.device,a.column_slot(6))!=0)return 63;
    Header_GetItemRect(header,0,&source);Header_GetItemRect(header,a.column_slot(1),&target);
    from=(source.left+source.right)/2;to=target.right-a.s(8);
    SendMessageW(header,WM_LBUTTONDOWN,MK_LBUTTON,MAKELPARAM(from,a.s(10)));
    SendMessageW(header,WM_MOUSEMOVE,MK_LBUTTON,MAKELPARAM(to,a.s(10)));
    SendMessageW(header,WM_LBUTTONUP,0,MAKELPARAM(to,a.s(10)));
    if(a.columns.order!=std::array<int,columnCount>{0,2,3,1,4,5,6,7,8,9}||a.probeTask)return 71;
    Header_GetItemRect(header,a.column_slot(2),&source);from=(source.left+source.right)/2;
    SendMessageW(header,WM_LBUTTONDOWN,MK_LBUTTON,MAKELPARAM(from,a.s(10)));
    SendMessageW(header,WM_MOUSEMOVE,MK_LBUTTON,MAKELPARAM(to,a.s(10)));
    SendMessageW(header,WM_LBUTTONUP,0,MAKELPARAM(to,a.s(10)));
    ListView_GetColumnOrderArray(a.device,columnCount,nativeOrder.data());
    if(nativeOrder!=ColumnLayout{}.order||a.columns.order!=std::array<int,columnCount>{0,3,1,2,4,5,6,7,8,9}||ListView_GetColumnWidth(a.device,a.column_slot(5))!=0||ListView_GetColumnWidth(a.device,a.column_slot(6))!=0||!cells_match())return 72;
    // Reproduce the reported port -> remark position, then test the persisted mapping again.
    Header_GetItemRect(header,a.column_slot(4),&source);Header_GetItemRect(header,a.column_slot(1),&target);
    from=(source.left+source.right)/2;to=target.left+a.s(8);
    SendMessageW(header,WM_LBUTTONDOWN,MK_LBUTTON,MAKELPARAM(from,a.s(10)));
    SendMessageW(header,WM_MOUSEMOVE,MK_LBUTTON,MAKELPARAM(to,a.s(10)));
    SendMessageW(header,WM_LBUTTONUP,0,MAKELPARAM(to,a.s(10)));
    if(a.columns.order!=std::array<int,columnCount>{0,3,4,1,2,5,6,7,8,9}||!cells_match())return 77;
    // Sort through the physically reordered header: port now occupies slot 2.
    if(!a.sortImages||ImageList_GetImageCount(a.sortImages)!=3||Header_GetImageList(header)!=a.sortImages||Header_GetImageList(ListView_GetHeader(a.scanView))!=a.sortImages)return 126;
    // Compare the two independent hover/pressed regions through the real header custom-draw notification.
    RECT splitCell{};if(!Header_GetItemRect(header,0,&splitCell))return 137;
    auto leftCell=a.refresh_rect(splitCell);const auto width=splitCell.right-splitCell.left,height=splitCell.bottom-splitCell.top;
    HDC splitScreen=GetDC(a.w),splitDC=splitScreen?CreateCompatibleDC(splitScreen):nullptr;HBITMAP splitBmp=splitDC?CreateCompatibleBitmap(splitScreen,width,height):nullptr;
    if(!splitBmp){if(splitDC)DeleteDC(splitDC);if(splitScreen)ReleaseDC(a.w,splitScreen);return 137;}
    auto splitOld=SelectObject(splitDC,splitBmp);
    auto pixels=[&]{
        NMCUSTOMDRAW draw{};draw.hdr.hwndFrom=header;draw.hdr.code=NM_CUSTOMDRAW;draw.dwDrawStage=CDDS_ITEMPREPAINT;draw.dwItemSpec=0;draw.hdc=splitDC;draw.rc={0,0,width,height};
        std::vector<COLORREF> result;if(SendMessageW(a.device,WM_NOTIFY,0,reinterpret_cast<LPARAM>(&draw))!=CDRF_SKIPDEFAULT)return result;
        result.reserve(static_cast<size_t>(width)*height);for(int y=0;y<height;++y)for(int x=0;x<width;++x)result.push_back(GetPixel(splitDC,x,y));return result;
    };
    auto onlyPartChanged=[&](const auto& from,const auto& to,bool left){
        if(from.empty()||from.size()!=to.size())return false;bool inside=false;
        for(size_t i=0;i<from.size();++i)if(from[i]!=to[i]){if((static_cast<int>(i%width)<leftCell.right-splitCell.left)!=left)return false;inside=true;}
        return inside;
    };
    const auto leftPoint=MAKELPARAM((leftCell.left+leftCell.right)/2,(splitCell.top+splitCell.bottom)/2);
    const auto rightPoint=MAKELPARAM((leftCell.right+splitCell.right)/2,(splitCell.top+splitCell.bottom)/2);
    SendMessageW(header,WM_MOUSELEAVE,0,0);auto neutral=pixels();
    SendMessageW(header,WM_MOUSEMOVE,0,leftPoint);auto leftHover=pixels();
    SendMessageW(header,WM_LBUTTONDOWN,MK_LBUTTON,leftPoint);auto leftPressed=pixels();SendMessageW(header,WM_CANCELMODE,0,0);
    SendMessageW(header,WM_MOUSEMOVE,0,rightPoint);auto rightHover=pixels();
    SendMessageW(header,WM_LBUTTONDOWN,MK_LBUTTON,rightPoint);auto rightPressed=pixels();SendMessageW(header,WM_CANCELMODE,0,0);
    SendMessageW(header,WM_MOUSELEAVE,0,0);auto cleared=pixels();
    SelectObject(splitDC,splitOld);DeleteObject(splitBmp);DeleteDC(splitDC);ReleaseDC(a.w,splitScreen);
    if(!onlyPartChanged(neutral,leftHover,true)||!onlyPartChanged(neutral,rightHover,false)||!onlyPartChanged(neutral,leftPressed,true)||!onlyPartChanged(neutral,rightPressed,false)||neutral!=cleared||a.probeTask||a.device_sort_mode()!=0)return 137;
    // Sync glyph has two opposing arrows, a hollow center, smooth edge pixels and exact half-turn symmetry.
    for(int dpi:{96,120,144,192}){
        int iw=dpi_scale(28,dpi),ih=dpi_scale(24,dpi);RECT area{0,0,iw,ih};
        HDC iconScreen=GetDC(nullptr),iconDC=iconScreen?CreateCompatibleDC(iconScreen):nullptr;
        HBITMAP iconBmp=iconDC?CreateCompatibleBitmap(iconScreen,iw,ih):nullptr;
        if(!iconBmp){if(iconDC)DeleteDC(iconDC);if(iconScreen)ReleaseDC(nullptr,iconScreen);return 145;}
        auto iconOld=SelectObject(iconDC,iconBmp);FillRect(iconDC,&area,static_cast<HBRUSH>(GetStockObject(WHITE_BRUSH)));SetTextColor(iconDC,RGB(0,0,0));refresh_icon(iconDC,area,dpi);
        int glyph=dpi_scale(18,dpi),left=(iw-glyph)/2,top=(ih-glyph)/2,cx=left+glyph/2,cy=top+glyph/2,radius=dpi_scale(6,dpi);
        auto ink_near=[&](int x,int y){int tolerance=dpi_scale(2,dpi);for(int yy=y-tolerance;yy<=y+tolerance;++yy)for(int xx=x-tolerance;xx<=x+tolerance;++xx)if(GetPixel(iconDC,xx,yy)==RGB(0,0,0))return true;return false;};
        bool symmetric=true,antialiased=false;
        for(int y=0;y<glyph;++y)for(int x=0;x<glyph;++x){
            COLORREF c=GetPixel(iconDC,left+x,top+y);if(c==CLR_INVALID||c!=GetPixel(iconDC,left+glyph-1-x,top+glyph-1-y))symmetric=false;
            if(c!=RGB(255,255,255)&&c!=RGB(0,0,0)&&c!=CLR_INVALID)antialiased=true;
        }
        bool shape=symmetric&&antialiased&&GetPixel(iconDC,cx,cy)==RGB(255,255,255)&&ink_near(cx,cy-radius)&&ink_near(cx,cy+radius)&&ink_near(cx+radius,cy-dpi_scale(2,dpi))&&ink_near(cx-radius,cy+dpi_scale(2,dpi));
        SelectObject(iconDC,iconOld);DeleteObject(iconBmp);DeleteDC(iconDC);ReleaseDC(nullptr,iconScreen);if(!shape)return 145;
    }
    // Native bitmap pixels must have exact left/right and top/bottom symmetry.
    for(int scale:{96,120,144,192}){
        auto images=sort_images(dpi_scale(12,scale),dpi_scale(14,scale));if(!images)return 132;
        int iw=0,ih=0;ImageList_GetIconSize(images,&iw,&ih);
        HDC screen=GetDC(nullptr),dc=screen?CreateCompatibleDC(screen):nullptr;HBITMAP bmp=dc?CreateCompatibleBitmap(screen,iw,ih):nullptr;
        bool symmetric=false;
        if(dc&&bmp){
            auto old=SelectObject(dc,bmp);RECT r{0,0,iw,ih};FillRect(dc,&r,static_cast<HBRUSH>(GetStockObject(WHITE_BRUSH)));
            symmetric=ImageList_Draw(images,0,dc,0,0,ILD_TRANSPARENT)!=FALSE;
            for(int y=0;y<ih&&symmetric;++y)for(int x=0;x<iw;++x){
                const auto pixel=GetPixel(dc,x,y);
                if(pixel==CLR_INVALID||pixel!=GetPixel(dc,iw-1-x,y)||pixel!=GetPixel(dc,x,ih-1-y)){symmetric=false;break;}
            }
            symmetric=symmetric&&GetPixel(dc,iw/2,1)!=GetPixel(dc,0,0);
            SelectObject(dc,old);
        }
        if(bmp)DeleteObject(bmp);if(dc)DeleteDC(dc);if(screen)ReleaseDC(nullptr,screen);ImageList_Destroy(images);if(!symmetric)return 132;
    }
    auto indicator=[&](HWND h,int slot,int image){HDITEMW item{};item.mask=HDI_FORMAT|HDI_IMAGE;return Header_GetItem(h,slot,&item)&&(image<0?!(item.fmt&HDF_IMAGE):(item.fmt&HDF_IMAGE)&&item.iImage==image);};
    auto originalCatalog=a.catalog;auto sortingCatalog=originalCatalog;sortingCatalog.devices[0].port=10;sortingCatalog.devices[0].name="Alpha";
    auto second=sortingCatalog.devices[0];second.id=new_id();second.name="Zulu";second.port=2;second.mac="02:01:02:03:04:08";
    auto pinned=second;pinned.id=new_id();pinned.name="Pinned";pinned.port=99;pinned.pinned=true;pinned.mac="02:01:02:03:04:09";
    sortingCatalog.devices.push_back(second);sortingCatalog.devices.push_back(pinned);sortingCatalog.selected={second.id};a.persist(sortingCatalog);
    auto clickDeviceHeader=[&](int column){RECT r{};Header_GetItemRect(header,a.column_slot(column),&r);auto pos=MAKELPARAM((r.left+r.right)/2,(r.top+r.bottom)/2);SendMessageW(header,WM_LBUTTONDOWN,MK_LBUTTON,pos);SendMessageW(header,WM_LBUTTONUP,0,pos);};
    // Ascending numbers (2 before 10), pinned always first, check identity stable.
    clickDeviceHeader(4);if(a.device_sort_mode()!=5||a.device_sort_descending()||a.shown!=std::vector<size_t>{2,1,0}||a.catalog.selected!=sortingCatalog.selected||!state_image(a,false,1,true)||!indicator(header,a.column_slot(4),1)||!indicator(header,0,0))return 127;
    clickDeviceHeader(4);if(!a.device_sort_descending()||a.shown!=std::vector<size_t>{2,0,1}||!state_image(a,false,2,true)||!indicator(header,a.column_slot(4),2))return 128;
    // Right-click direction uses the same path, dropdown reverse still controls the indicators.
    a.sort_device_column(a.column_slot(1),false);if(a.device_sort_mode()!=1||a.device_sort_descending()||a.shown!=std::vector<size_t>{2,0,1}||!indicator(header,a.column_slot(4),0)||!indicator(header,a.column_slot(1),1))return 129;
    SendMessageW(a.controls[descending],BM_CLICK,0,0);if(a.shown!=std::vector<size_t>{2,1,0}||!indicator(header,a.column_slot(1),2))return 130;
    // Status sorting uses latest in-memory evidence only, with pin/selection identity unchanged.
    auto fourth=second;fourth.id=new_id();fourth.mac="02:01:02:03:04:10";sortingCatalog.devices.push_back(fourth);a.persist(sortingCatalog);
    auto now=GetTickCount64();
    a.probeCache[second.id]={*probe_target(second),ProbeState::noReply,now,{}};
    a.probeCache[fourth.id]={*probe_target(fourth),ProbeState::replied,now,{}};
    clickDeviceHeader(0);
    if(a.device_sort_mode()!=9||a.device_sort_descending()||a.shown!=std::vector<size_t>{2,3,1,0}||a.catalog.selected!=sortingCatalog.selected||!indicator(header,0,1)||a.probeTask)return 133;
    clickDeviceHeader(0);
    if(!a.device_sort_descending()||a.shown!=std::vector<size_t>{2,0,1,3}||!indicator(header,0,2)||a.probeTask)return 134;
    clickDeviceHeader(0);
    // Probe completion may change a dot but must not reshuffle the active list.
    a.active=true;a.start_probe({0},false);if(!a.probeTask)return 135;
    auto statusOrder=a.shown;auto stateDeadline=GetTickCount64()+6000;
    while(a.probeTask&&GetTickCount64()<stateDeadline){pump();Sleep(5);}
    if(a.probeTask||a.shown!=statusOrder||a.state_of(a.catalog.devices[0])!=ProbeState::replied||a.catalog.selected!=sortingCatalog.selected)return 136;
    a.active=false;a.pause_probe();a.lastProbe=0;a.probeCache.clear();
    sortingCatalog.devices[0].deviceIp="192.168.1.20";sortingCatalog.devices[1].deviceIp="192.168.1.2";sortingCatalog.devices[2].deviceIp="192.168.1.100";sortingCatalog.devices[3].deviceIp="";a.persist(sortingCatalog);
    a.sort_device_column(a.column_slot(9),false);if(a.device_sort_mode()!=10||a.shown!=std::vector<size_t>{2,1,0,3}||a.catalog.selected!=sortingCatalog.selected)return 151;
    set(a.search,L"192.168.1.20");if(a.shown!=std::vector<size_t>{0}||a.catalog.selected!=sortingCatalog.selected)return 152;
    set(a.search,L"");
    SendMessageW(a.sortControl,CB_SETCURSEL,0,0);SendMessageW(a.controls[descending],BM_SETCHECK,BST_UNCHECKED,0);a.apply_device_sort();a.persist(originalCatalog);
    if(!indicator(header,a.column_slot(1),0)||!cells_match())return 131;
    auto saved=ColumnLayout::decode(read_file(a.column_path()));if(!saved||saved->order!=a.columns.order||saved->visible[5]||saved->visible[6])return 64;
    a.columns=ColumnLayout{};a.load_columns();ListView_GetColumnOrderArray(a.device,columnCount,nativeOrder.data());
    if(nativeOrder!=ColumnLayout{}.order||a.columns.order!=saved->order||ListView_GetColumnWidth(a.device,a.column_slot(5))!=0||a.columns.widths!=saved->widths||read_file(a.storePath)!=bytes||!cells_match())return 65;
    a.column_action(ctxColumnBase+5);if(!a.columns.visible[5]||ListView_GetColumnWidth(a.device,a.column_slot(5))!=a.s(saved->widths[5])||!cells_match())return 66;
    auto legacy=ColumnLayout::decode("CandyWake-columns-v1\n0 2 1 3 4 5 6 7 8\n100 148 160 134 76 82 90 94 108\n1 1 1 1 1 1 0 1 1\n");
    if(!legacy||legacy->order[1]!=2||legacy->order[9]!=9||legacy->visible[3]!=1||legacy->autoTarget||legacy->visible[6]!=0||legacy->visible[9]!=1)return 148;
    auto v2=ColumnLayout::decode("CandyWake-columns-v2\n0 1 2 3 4 5 6 7 8 9\n100 148 160 134 76 82 90 94 108 142\n1 1 1 0 1 1 1 1 1 1\n");
    if(!v2||v2->autoTarget||v2->update_target(c)||v2->visible[3])return 173;
    auto malformed=ColumnLayout{}.encode();malformed.replace(malformed.size()-2,1,"2");if(ColumnLayout::decode(malformed))return 174;
    a.column_action(ctxColumnBase+9);if(a.columns.visible[9]||ListView_GetColumnWidth(a.device,a.column_slot(9))!=0)return 149;
    a.column_action(ctxColumnBase+9);if(!a.columns.visible[9]||!cells_match())return 150;
    // Preserve an old reordered layout, enlarging only the port width.
    auto oldLayout=a.columns;oldLayout.widths[4]=54;
    save_file(a.column_path(),oldLayout.encode());a.load_columns();
    auto upgradedWidths=oldLayout.widths;upgradedWidths[4]=a.columns.widths[4];
    if(upgradedWidths[4]<76||a.columns.order!=oldLayout.order||a.columns.visible!=oldLayout.visible||a.columns.widths!=upgradedWidths||ListView_GetColumnWidth(a.device,a.column_slot(4))!=a.s(upgradedWidths[4])||read_file(a.storePath)!=bytes||!cells_match())return 138;
    // The ordinary resize minimum is retained even after reordering (short titles can be narrowed in-session).
    HDITEMW narrow{};narrow.mask=HDI_WIDTH;narrow.cxy=a.s(40);NMHEADERW change{};change.hdr.hwndFrom=header;change.hdr.code=HDN_ITEMCHANGINGW;change.iItem=a.column_slot(4);change.pitem=&narrow;
    SendMessageW(a.device,WM_NOTIFY,0,reinterpret_cast<LPARAM>(&change));if(narrow.cxy!=a.s(ColumnLayout::minimum(4)))return 139;
    // Measure the actual header caption and sort image, reserving native margins.
    HDC portDC=GetDC(header);SIZE portText{};int portIconW=0,portIconH=0;
    if(!portDC)return 140;
    auto portFont=reinterpret_cast<HFONT>(SendMessageW(header,WM_GETFONT,0,0));auto portOld=portFont?SelectObject(portDC,portFont):nullptr;
    const bool measuredPort=GetTextExtentPoint32W(portDC,L"端口",2,&portText)!=FALSE;
    if(portOld)SelectObject(portDC,portOld);ReleaseDC(header,portDC);
    int margin=static_cast<int>(SendMessageW(header,HDM_GETBITMAPMARGIN,0,0));
    if(!measuredPort||!ImageList_GetIconSize(a.sortImages,&portIconW,&portIconH)||ListView_GetColumnWidth(a.device,a.column_slot(4))<portText.cx+portIconW+2*margin+a.s(6))return 140;
    // Reopen after the user has narrowed several short titles and one long title.
    auto shortLayout=a.columns;shortLayout.widths[1]=40;shortLayout.widths[4]=40;shortLayout.widths[5]=120;
    shortLayout.widths[6]=40;shortLayout.widths[7]=40;shortLayout.widths[8]=40;
    a.columns=shortLayout;a.apply_columns();a.width_changed();a.save_columns();
    if(ListView_GetColumnWidth(a.device,a.column_slot(4))!=a.s(40)||ListView_GetColumnWidth(a.device,a.column_slot(7))!=a.s(40))return 142;
    a.load_columns();
    if(a.columns.order!=shortLayout.order||a.columns.visible!=shortLayout.visible||a.columns.widths[1]!=40||a.columns.widths[5]!=120||ListView_GetColumnWidth(a.device,a.column_slot(6))!=0||read_file(a.storePath)!=bytes||!cells_match())return 143;
    for(int col:{4,6,7,8})if(a.columns.widths[col]<76||(a.columns.visible[col]&&ListView_GetColumnWidth(a.device,a.column_slot(col))!=a.s(a.columns.widths[col])))return 144;
    a.column_action(ctxColumnsReset);ListView_GetColumnOrderArray(a.device,columnCount,nativeOrder.data());
    if(nativeOrder!=ColumnLayout{}.order||!a.columns.autoTarget||!a.columns.visible[3]||ListView_GetColumnWidth(a.device,3)!=a.s(ColumnLayout{}.widths[3])||!a.columns.visible[6]||ListView_GetColumnWidth(a.device,6)!=a.s(ColumnLayout{}.widths[6])||!cells_match())return 67;
    // Corrupt independent layout cannot affect or erase device records.
    auto invalid=ColumnLayout{};invalid.order[1]=0;if(ColumnLayout::decode(invalid.encode()))return 73;
    invalid=ColumnLayout{};invalid.visible[1]=0;if(ColumnLayout::decode(invalid.encode()))return 74;
    invalid=ColumnLayout{};invalid.widths[2]=9999;if(ColumnLayout::decode(invalid.encode()))return 75;
    invalid=ColumnLayout{};invalid.widths[4]=39;if(ColumnLayout::decode(invalid.encode()))return 141;
    save_file(a.column_path(),"bad layout");a.load_columns();if(a.columns.order!=ColumnLayout{}.order||read_file(a.storePath)!=bytes)return 68;
    ListView_SetColumnWidth(a.device,8,a.s(600));a.update_scroll_arrows();
    for(int i=0;i<10&&App::scroll_room(a.device,true);++i)a.command(listRight,0);
    if(App::scroll_room(a.device,true)||visible(a.controls[listRight])||!visible(a.controls[listLeft]))return 51;
    for(int i=0;i<10&&App::scroll_room(a.device,false);++i)a.command(listLeft,0);
    if(App::scroll_room(a.device,false)||visible(a.controls[listLeft])||!visible(a.controls[listRight]))return 52;
    // Retain native scrollbar too; one right line then left.
    SendMessageW(a.device,WM_HSCROLL,SB_LINERIGHT,0);if(!App::scroll_room(a.device,false))return 69;
    SendMessageW(a.device,WM_HSCROLL,SB_LEFT,0);if(App::scroll_room(a.device,false))return 70;
    ListView_SetColumnWidth(a.device,8,originalWidth);a.width_changed();a.update_scroll_arrows();
    // Feed the actual native header click, but use the deterministic echo fixture in the hidden UI.
    a.active=true;a.arm_probe();if(!a.timerArmed||a.visible_probe_targets().size()!=1)return 31;
    auto refresh=[&]{auto position=MAKELPARAM(a.s(13),a.s(10));SendMessageW(header,WM_LBUTTONDOWN,MK_LBUTTON,position);SendMessageW(header,WM_LBUTTONUP,0,position);};
    refresh();
    if(!a.probeTask||a.timerArmed||a.device_sort_mode()!=0)return 32;
    auto* running=a.probeTask.get();refresh();if(a.probeTask.get()!=running)return 33;
    auto probeDeadline=GetTickCount64()+6000;while(a.probeTask&&GetTickCount64()<probeDeadline){pump();Sleep(5);}
    if(a.probeTask||!a.timerArmed||a.state_of(a.catalog.devices[0])!=ProbeState::replied||a.probeCache.size()!=1)return 34;
    LVITEMW dot{};dot.mask=LVIF_STATE;dot.iItem=0;dot.stateMask=LVIS_STATEIMAGEMASK;if(!ListView_GetItem(a.device,&dot)||(dot.state&LVIS_STATEIMAGEMASK)!=static_cast<UINT>(INDEXTOSTATEIMAGEMASK(3)))return 35;
    wchar_t tooltip[256]{};NMLVGETINFOTIPW tip{};tip.hdr.hwndFrom=a.device;tip.hdr.idFrom=deviceList;tip.hdr.code=LVN_GETINFOTIPW;tip.iItem=0;tip.pszText=tooltip;tip.cchTextMax=256;
    SendMessageW(a.w,WM_NOTIFY,deviceList,reinterpret_cast<LPARAM>(&tip));if(std::wstring(tooltip).find(L"上次探测")==std::wstring::npos)return 36;
    // Locate the real native state image, then verify its separate tooltip text and reset.
    RECT rowBounds{};if(!ListView_GetItemRect(a.device,0,&rowBounds,LVIR_BOUNDS))return 57;
    int dotX=-1,dotY=(rowBounds.top+rowBounds.bottom)/2;
    for(int x=0;x<a.s(70);++x){LVHITTESTINFO hit{};hit.pt={x,dotY};if(ListView_HitTest(a.device,&hit)==0&&(hit.flags&LVHT_ONITEMSTATEICON)){dotX=x;break;}}
    if(dotX<0)return 58;
    SendMessageW(a.device,WM_MOUSEMOVE,0,MAKELPARAM(dotX,dotY));
    if(a.dotRow!=0)return 59;
    wchar_t dotTooltip[1024]{};auto dotInfo=a.dot_tool();dotInfo.lpszText=dotTooltip;
    SendMessageW(a.dotTip,TTM_GETTEXTW,std::size(dotTooltip),reinterpret_cast<LPARAM>(&dotInfo));
    if(std::wstring(dotTooltip).find(L"绿色：目标 IP 有 ICMP 回应")==std::wstring::npos)return 60;
    SendMessageW(a.device,WM_MOUSELEAVE,0,0);if(a.dotRow!=-1)return 61;
    auto previous=a.probeCache.begin()->second.at;refresh();if(!a.probeTask)return 37;
    a.view(true);if(a.timerArmed||!a.probeTask->discard||!a.probeTask->cancel)return 38;
    probeDeadline=GetTickCount64()+6000;while(a.probeTask&&GetTickCount64()<probeDeadline){pump();Sleep(5);}
    if(a.probeTask||a.timerArmed||a.probeCache.begin()->second.at!=previous)return 39;
    a.view(false);if(!a.timerArmed)return 40;a.minimized=true;a.visibility_changed();if(a.timerArmed)return 41;
    a.minimized=false;a.active=false;a.visibility_changed();if(a.timerArmed)return 42;
    auto changed=a.catalog;changed.devices[0].unicast="127.0.0.2";a.persist(changed);if(!a.probeCache.empty()||a.state_of(a.catalog.devices[0])!=ProbeState::unknown)return 43;
    a.persist(c);a.lastProbe=0;
    row_touch(a,false,0,false);if(!a.lastClick||!a.targets().empty()||state_image(a,false,0,true))return 153;
    // Ordinary row remains only a native focus/selection, even after the double-click interval.
    a.lastClick->at=GetTickCount64()-GetDoubleClickTime()-1;pump();
    if(!a.targets().empty()||state_image(a,false,0,true))return 4;
    row_touch(a,false,0);if(a.lastClick||a.targets().size()!=1||!state_image(a,false,0,true))return 158;
    RECT checkBounds{};ListView_GetItemRect(a.device,0,&checkBounds,LVIR_BOUNDS);POINT checkPoint{0,(checkBounds.top+checkBounds.bottom)/2};
    bool foundCheck=false;for(int x=checkBounds.left;x<checkBounds.left+a.s(90);++x){checkPoint.x=x;if(App::checkbox_hit(a.device,checkPoint)){foundCheck=true;break;}}
    if(!foundCheck)return 154;
    NMITEMACTIVATE check{};check.hdr.hwndFrom=a.device;check.hdr.idFrom=deviceList;check.hdr.code=NM_CLICK;check.iItem=0;check.ptAction=checkPoint;
    SendMessageW(a.w,WM_NOTIFY,deviceList,reinterpret_cast<LPARAM>(&check));if(a.lastClick||!a.targets().empty())return 155;
    SendMessageW(a.w,WM_NOTIFY,deviceList,reinterpret_cast<LPARAM>(&check));if(a.lastClick||a.targets().size()!=1)return 156;
    LVITEMW state{};state.mask=LVIF_STATE;state.iItem=0;state.stateMask=LVIS_STATEIMAGEMASK;if(!ListView_GetItem(a.device,&state)||(state.state&LVIS_STATEIMAGEMASK)!=static_cast<UINT>(INDEXTOSTATEIMAGEMASK(2)))return 24;
    set(a.search,L"not found");if(ListView_GetItemCount(a.device)!=0||a.targets().size()!=1)return 5;
    set(a.search,L"Smoke");if(ListView_GetItemCount(a.device)!=1||!state_image(a,false,0,true))return 6;
    SendMessageW(a.controls[wakeSelected],BM_CLICK,0,0);auto deadline=GetTickCount64()+6000;
    while(a.task&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(a.task||a.states.empty()||a.states[0].state!=WakeState::submitted)return 12;
    std::array<uint8_t,102> packet{};if(recvfrom(rx,reinterpret_cast<char*>(packet.data()),static_cast<int>(packet.size()),0,nullptr,nullptr)!=102||packet!=magic(parse_mac(d.mac)))return 13;
    // The same real wake button must send while a modeless detector is receiving.
    if(input(a.controls[optionsMenu])!=L"选项"||!detector_self_test(a.w,a.font,a.dpi,[&](uint16_t port){
        auto original=a.catalog;auto listening=original;listening.devices[0].port=port;a.persist(listening);
        if(!IsWindowEnabled(a.controls[wakeSelected]))return false;
        SendMessageW(a.controls[wakeSelected],BM_CLICK,0,0);auto until=GetTickCount64()+6000;
        while(a.task&&GetTickCount64()<until){pump();Sleep(5);}
        bool ok=!a.task&&!a.states.empty()&&a.states[0].state==WakeState::submitted;
        if(!a.task)a.persist(original);return ok;
    }))return 99;
    // Exercise the real batch task entry and cancel button while the first batch waits.
    auto preBatch=a.catalog;auto splitCatalog=preBatch;auto otherDevice=d;otherDevice.id=new_id();otherDevice.mac="02:09:08:07:06:05";splitCatalog.devices.push_back(otherDevice);splitCatalog.selected.insert(otherDevice.id);a.persist(splitCatalog);
    WakePreferences pref{true,true,1,30};a.save_wake_preferences(pref);
    if(!(decode_catalog(read_file(a.storePath),true).wakePreferences==pref)||input(a.controls[wakeSettings])!=L"分批：已开")return 85;
    SendMessageW(a.controls[wakeSelected],BM_CLICK,0,0);deadline=GetTickCount64()+6000;
    while(a.task&&!a.task->waitSeconds.load()&&GetTickCount64()<deadline){pump();Sleep(5);}pump();
    if(!a.task||!a.task->waitSeconds.load()||a.task->submitted.load()!=1||IsWindowEnabled(a.controls[wakeSettings])||input(a.status).find(L"分批等待")==std::wstring::npos)return 86;
    SendMessageW(a.controls[wakeSelected],BM_CLICK,0,0);deadline=GetTickCount64()+3000;while(a.task&&!a.task->pausedAck&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(!a.task||!a.task->pausedAck||input(a.controls[wakeSelected])!=L"继续唤醒")return 90;
    auto elapsed=a.task->activeMs.load();Sleep(100);pump();if(a.task->activeMs.load()!=elapsed||a.task->submitted.load()!=1)return 91;
    SendMessageW(a.controls[wakeSelected],BM_CLICK,0,0);deadline=GetTickCount64()+3000;while(a.task&&a.task->pausedAck&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(!a.task||a.task->pausedAck||input(a.controls[wakeSelected])!=L"暂停唤醒")return 92;
    SendMessageW(a.controls[cancelTask],BM_CLICK,0,0);deadline=GetTickCount64()+3000;while(a.task&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(a.task||a.states.size()!=2||a.states[0].state!=WakeState::submitted||a.states[1].state!=WakeState::cancelled||!IsWindowEnabled(a.controls[wakeSettings]))return 87;
    if(recvfrom(rx,reinterpret_cast<char*>(packet.data()),static_cast<int>(packet.size()),0,nullptr,nullptr)!=102||packet!=magic(parse_mac(d.mac)))return 88;
    u_long pending=0;if(ioctlsocket(rx,FIONREAD,&pending)||pending)return 89;
    if(a.retryTargets!=std::vector<size_t>{1})return 93;
    auto taskLog=read_file(a.log_path());if(taskLog.find("result=submitted")==std::string::npos||taskLog.find("result=cancelled")==std::string::npos)return 94;
    a.start_wake(a.retryTargets);deadline=GetTickCount64()+3000;while(a.task&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(a.task||!a.retryTargets.empty()||a.states[1].state!=WakeState::submitted)return 95;
    if(recvfrom(rx,reinterpret_cast<char*>(packet.data()),102,0,nullptr,nullptr)!=102||packet!=magic(parse_mac(otherDevice.mac)))return 96;
    if(ioctlsocket(rx,FIONREAD,&pending)||pending)return 97;
    a.persist(preBatch);a.update_wake_settings_label();
    // Switch to empty group: selection survives. Persist it and then clear.
    SendMessageW(a.groupControl,LB_SETCURSEL,2,0);a.command(groupList,LBN_SELCHANGE);if(ListView_GetItemCount(a.device)!=0||a.targets().size()!=1)return 14;
    if(!a.flush_selection()||decode_catalog(read_file(a.storePath),true).selected.count(d.id)!=1)return 15;
    SendMessageW(a.groupControl,LB_SETCURSEL,0,0);a.command(groupList,LBN_SELCHANGE);a.command(clearAll,0);if(!a.targets().empty())return 7;
    // Deterministic ARP fixture holds other probes until the UI sees the first result.
    a.nic={{L"Fixture",0xc0a8010a,24}};a.view(true);SendMessageW(a.adapterControl,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(L"Fixture"));SendMessageW(a.adapterControl,CB_SETCURSEL,0,0);set(a.cidr,L"192.168.1.0/29");a.enable();
    a.command(scanStart,0);deadline=GetTickCount64()+6000;
    while(a.task&&a.hits.empty()&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(!a.task||a.hits.size()!=1||ListView_GetItemCount(a.scanView)!=1)return 16;
    a.scan_sort_action(ctxScanSortBase+1);if(a.scanSortColumn!=-1||a.hits.size()!=1)return 108;
    a.row_action(true,0,ctxScanAdd);if(a.catalog.devices.size()!=1)return 25;
    row_touch(a,true,0);if(a.scanSelected!=1||!state_image(a,true,0,true))return 17;
    a.task->smokeContinue=true;deadline=GetTickCount64()+6000;while(a.task&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(a.task||a.hits.size()!=2||a.scanSelected!=1||!state_image(a,true,0,true)||state_image(a,true,1,true))return 18;
    if(SendMessageW(a.progressBar,PBM_GETPOS,0,0)!=static_cast<LRESULT>(a.scanTotal)||visible(a.progressBar))return 26;
    // Real header click path reverses sort and preserves the checked IP; right-click menu maps to the same sorter.
    auto columnClick=[&](int col){auto header=ListView_GetHeader(a.scanView);RECT r{};Header_GetItemRect(header,col,&r);
        auto pos=MAKELPARAM((r.left+r.right)/2,(r.top+r.bottom)/2);SendMessageW(header,WM_LBUTTONDOWN,MK_LBUTTON,pos);SendMessageW(header,WM_LBUTTONUP,0,pos);};
    auto checkedIp=a.hits[0].ip;columnClick(2);columnClick(2);
    if(a.scanSortColumn!=2||!a.scanSortDescending||a.hits[0].cache!=CacheEvidence::cachedOnly||a.hits[1].ip!=checkedIp||!state_image(a,true,1,true)||a.scanSelected!=1)return 109;
    if(!indicator(ListView_GetHeader(a.scanView),2,2)||!indicator(ListView_GetHeader(a.scanView),0,0))return 110;
    Menu sorting;if(!sorting.h)return 111;a.scan_sort_items(sorting.h);if(GetMenuItemCount(sorting.h)!=6||GetMenuItemID(sorting.h,3)!=ctxScanSortBase+3)return 112;
    a.row_action(true,0,ctxScanSortBase+3);if(a.scanSortColumn!=1||!a.scanSortDescending||a.hits[0].mac<a.hits[1].mac||a.hits[1].ip!=checkedIp||!state_image(a,true,1,true))return 113;
    a.scan_sort_action(ctxScanSortBase);if(a.scanSortColumn!=0||a.scanSortDescending||a.hits[0].ip!=checkedIp||!state_image(a,true,0,true)||a.scanSelected!=1)return 114;
    // Right-click adding the other result must not change the selected row.
    auto beforeDouble=a.scanSelected;row_touch(a,true,1,false);if(!a.lastClick||a.scanSelected!=beforeDouble||state_image(a,true,1,true))return 157;
    RECT doubleRect{};if(!ListView_GetSubItemRect(a.scanView,1,2,LVIR_BOUNDS,&doubleRect))return 115;
    auto point=MAKELPARAM((doubleRect.left+doubleRect.right)/2,(doubleRect.top+doubleRect.bottom)/2);
    SendMessageW(a.scanView,WM_LBUTTONDBLCLK,MK_LBUTTON,point);if(!a.pendingDouble||a.smokeScanEdit)return 116;
    SendMessageW(a.scanView,WM_LBUTTONUP,0,point);if(a.pendingDouble)return 117;
    if(!a.smokeScanEdit||a.smokeScanEdit->mac!=mac_text(a.hits[1].mac)||a.smokeScanEdit->unicast!=ipv4_text(a.hits[1].ip)||a.smokeScanEdit->deviceIp!=ipv4_text(a.hits[1].ip)||a.scanSelected!=beforeDouble||a.catalog.devices.size()!=1)return 98;
    wchar_t evidence[64]{};LVITEMW evidenceCell{};evidenceCell.mask=LVIF_TEXT;evidenceCell.iItem=0;evidenceCell.iSubItem=2;evidenceCell.pszText=evidence;evidenceCell.cchTextMax=64;
    if(!ListView_GetItem(a.scanView,&evidenceCell)||std::wstring(evidence)!=L"有缓存 · 未确认")return 99;
    evidenceCell.iItem=1;if(!ListView_GetItem(a.scanView,&evidenceCell)||std::wstring(evidence)!=L"仅缓存 · 未确认")return 100;
    a.row_action(true,1,ctxScanAdd);if(a.catalog.devices.size()!=2||a.catalog.devices.back().mac!="02:01:02:03:04:07"||a.catalog.devices.back().unicast!=ipv4_text(a.hits[1].ip)||a.catalog.devices.back().deviceIp!=ipv4_text(a.hits[1].ip)||a.scanSelected!=1||!state_image(a,true,0,true))return 8;
    a.command(scanAdd,0);if(a.catalog.devices.size()!=3||decode_catalog(read_file(a.storePath),true).devices.size()!=3)return 19;
    a.command(scanAdd,0);if(a.catalog.devices.size()!=3||input(a.status).find(L"已有 MAC 跳过 1 台")==std::wstring::npos)return 27;
    // The remote/touch two-click notification path also opens the correct row and retains the check.
    NMITEMACTIVATE touch{};touch.hdr.hwndFrom=a.scanView;touch.hdr.idFrom=cwui::scanList;touch.hdr.code=NM_CLICK;touch.iItem=1;touch.ptAction={GET_X_LPARAM(point),GET_Y_LPARAM(point)};
    a.smokeScanEdit.reset();SendMessageW(a.w,WM_NOTIFY,cwui::scanList,reinterpret_cast<LPARAM>(&touch));if(a.scanSelected!=beforeDouble||!a.lastClick)return 147;SendMessageW(a.w,WM_NOTIFY,cwui::scanList,reinterpret_cast<LPARAM>(&touch));
    if(!a.smokeScanEdit||a.smokeScanEdit->mac!=mac_text(a.hits[1].mac)||a.scanSelected!=beforeDouble||state_image(a,true,1,true))return 118;
    Menu scanMenu;if(!scanMenu.h)return 119;a.row_items(scanMenu.h,true,1);
    MENUITEMINFOW sub{sizeof sub};sub.fMask=MIIM_SUBMENU|MIIM_FTYPE;
    if(!GetMenuItemInfoW(scanMenu.h,ctxScanSortPopup,FALSE,&sub)||!sub.hSubMenu||!(sub.fType&MFT_OWNERDRAW)||GetMenuItemCount(sub.hSubMenu)!=6)return 120;
    for(int i=0;i<GetMenuItemCount(scanMenu.h);++i){MENUITEMINFOW data{sizeof data};data.fMask=MIIM_FTYPE|MIIM_DATA;if(!GetMenuItemInfoW(scanMenu.h,i,TRUE,&data)||!(data.fType&MFT_OWNERDRAW)||!data.dwItemData)return 121;}
    // IPv6-only scan rows have unique MAC keys, no synthetic IPv4 or unicast target.
    if(ListView_GetColumnWidth(a.scanView,3)!=0)return 190;
    a.toggle_scan_ipv6();if(ListView_GetColumnWidth(a.scanView,3)<=0)return 191;
    a.hits.push_back({0,parse_mac("02:01:02:03:04:08"),CacheEvidence::cachedOnly,false,"fe80::8%5"});
    a.hits.push_back({0,parse_mac("02:01:02:03:04:09"),CacheEvidence::cachedOnly,false,"fe80::9%5"});
    a.scanChecked.resize(a.hits.size(),false);ListView_SetItemCountEx(a.scanView,static_cast<int>(a.hits.size()),0);
    auto only=a.scanned_device(a.hits[2]);if(only.deviceIp!=""||!only.unicast.empty()||only.broadcast!="255.255.255.255"||only.name!=only.mac||a.row_key(true,2)==a.row_key(true,3))return 192;
    a.toggle(true,2);auto picked=a.row_key(true,2);a.sort_scan(3,true);
    if(a.row_key(true,1)!=picked||!a.is_checked(true,1))return 193;
    wchar_t ipv6Cell[64]{};LVITEMW cell{};cell.mask=LVIF_TEXT;cell.iItem=1;cell.iSubItem=3;cell.pszText=ipv6Cell;cell.cchTextMax=64;
    if(!ListView_GetItem(a.scanView,&cell)||std::wstring(ipv6Cell)!=L"fe80::8%5")return 194;
    a.toggle_scan_ipv6();if(ListView_GetColumnWidth(a.scanView,3)!=0)return 195;
    // Cancellation feedback is synchronous, while the real task stays interlocked until joined.
    a.command(scanStart,0);deadline=GetTickCount64()+6000;
    while(a.task&&a.hits.empty()&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(!a.task||a.hits.size()!=1||!visible(a.progressBar)||a.scanSortColumn!=-1)return 53;
    a.command(cancelTask,0);
    if(!a.task||!a.task->cancel||WaitForSingleObject(a.task->cancelEvent,0)!=WAIT_OBJECT_0||visible(a.progressBar)||
        IsWindowEnabled(a.controls[cancelTask])||IsWindowEnabled(a.controls[scanStart]))return 54;
    a.progress();if(visible(a.progressBar))return 55;
    deadline=GetTickCount64()+6000;while(a.task&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(a.task||a.hits.size()!=1||visible(a.progressBar)||!IsWindowEnabled(a.controls[scanStart]))return 56;
    // Force all fixture targets to loopback even if the row scope were wrong.
    auto fixture=a.catalog;for(auto& dev:fixture.devices){dev.useUnicast=true;dev.unicast="127.0.0.1";dev.port=d.port;}
    fixture.selected={fixture.devices[1].id};a.persist(std::move(fixture));a.view(false);set(a.search,L"");
    auto before=a.catalog.selected;
    // Saved-device double-click edits only that row, not the other checked devices.
    row_touch(a,false,0,false);if(!a.lastClick||a.catalog.selected!=before)return 146;RECT savedRect{};if(!ListView_GetSubItemRect(a.device,0,1,LVIR_BOUNDS,&savedRect))return 122;
    point=MAKELPARAM((savedRect.left+savedRect.right)/2,(savedRect.top+savedRect.bottom)/2);
    SendMessageW(a.device,WM_LBUTTONDBLCLK,MK_LBUTTON,point);SendMessageW(a.device,WM_LBUTTONUP,0,point);
    if(!a.smokeDeviceEdit||*a.smokeDeviceEdit!=a.catalog.devices[a.shown[0]].id||a.catalog.selected!=before)return 123;
    auto& menuDevice=a.catalog.devices[a.shown[0]];const auto originalMenuDevice=menuDevice;
    auto menuAddressCheck=[&](bool ip,bool target,const std::wstring& expectedIp,const std::wstring& expectedTarget){
        Menu menu;if(!menu.h)return false;a.row_items(menu.h,false,0);
        auto entry=[&](UINT id,const wchar_t* label){MENUITEMINFOW data{sizeof data};data.fMask=MIIM_DATA;return GetMenuItemInfoW(menu.h,id,FALSE,&data)&&data.dwItemData&&std::wstring(reinterpret_cast<const wchar_t*>(data.dwItemData))==label;};
        return entry(ctxCopyIp,L"复制设备 IP")==ip&&entry(ctxCopyTarget,L"复制唤醒目标地址")==target&&copy_address(menuDevice,ctxCopyIp)==expectedIp&&copy_address(menuDevice,ctxCopyTarget)==expectedTarget;
    };
    menuDevice.mode=1;menuDevice.useUnicast=true;menuDevice.deviceIp="192.168.1.20";menuDevice.unicast="192.168.1.20";
    if(!menuAddressCheck(true,false,L"192.168.1.20",L"192.168.1.20"))return 159;
    menuDevice.useUnicast=false;menuDevice.broadcast="192.168.1.255";
    if(!menuAddressCheck(true,true,L"192.168.1.20",L"192.168.1.255"))return 160;
    menuDevice.deviceIp="";menuDevice.useUnicast=true;
    if(!menuAddressCheck(false,true,L"",L"192.168.1.20"))return 161;
    menuDevice.deviceIp.reset();if(!menuAddressCheck(true,false,L"192.168.1.20",L"192.168.1.20"))return 162;
    menuDevice.mode=3;menuDevice.sshText["routerHost"]="relay.example";
    if(!menuAddressCheck(false,true,L"",L"relay.example"))return 163;
    menuDevice=originalMenuDevice;
    Menu devMenu,columnsMenu;if(!devMenu.h||!columnsMenu.h)return 124;a.row_items(devMenu.h,false,0);a.column_items(columnsMenu.h);
    for(auto menu:{devMenu.h,columnsMenu.h})for(int i=0;i<GetMenuItemCount(menu);++i){MENUITEMINFOW data{sizeof data};data.fMask=MIIM_FTYPE|MIIM_DATA;if(!GetMenuItemInfoW(menu,i,TRUE,&data)||(!(data.fType&MFT_SEPARATOR)&&(!(data.fType&MFT_OWNERDRAW)||!data.dwItemData)))return 125;}
    a.row_action(false,0,ctxWake);
    if(!a.task||a.task->targets!=std::vector<size_t>{0}||a.catalog.selected!=before)return 28;
    deadline=GetTickCount64()+6000;while(a.task&&GetTickCount64()<deadline){pump();Sleep(5);}
    if(a.task||recvfrom(rx,reinterpret_cast<char*>(packet.data()),static_cast<int>(packet.size()),0,nullptr,nullptr)!=102||packet!=magic(parse_mac(d.mac))||a.catalog.selected!=before)return 29;
    a.row_action(false,0,ctxPin);if(!a.catalog.devices[0].pinned||a.catalog.selected!=before)return 30;
    // 10000 virtual rows: no per-row ListView insertion; retrieve a real item on demand.
    Catalog many;many.devices.reserve(10000);
    for(int i=0;i<10000;++i){Device item=d;item.id=new_id();item.name="Virtual "+std::to_string(i);item.mac=mac_text(Mac{2,0,0,1,static_cast<uint8_t>(i>>8),static_cast<uint8_t>(i)});many.devices.push_back(std::move(item));}
    a.groupFilter.reset();set(a.search,L"");a.persist(std::move(many));a.view(false);
    if(ListView_GetItemCount(a.device)!=10000)return 20;
    if(a.visible_probe_targets().empty()||a.visible_probe_targets().size()>maxVisibleProbe||a.visible_probe_targets().size()>=a.catalog.devices.size())return 44;
    row_touch(a,false,9999);if(a.targets().size()!=1||!state_image(a,false,9999,true))return 21;
    set(a.search,L"Virtual 9999");if(ListView_GetItemCount(a.device)!=1||!state_image(a,false,0,true))return 22;
    // Select visible and hidden rows, then verify full task scope survives filtering.
    size_t lastIndex=a.shown[0];a.catalog.selected.insert(a.catalog.devices[0].id);
    if(a.targets().size()!=2||a.targets().back()!=lastIndex)return 164;
    a.catalog.selected.erase(a.catalog.devices[0].id);
    // Simulate a due one-shot timer and close while its fixture echo is in flight.
    a.active=true;a.arm_probe();if(!a.timerArmed)return 45;a.probeDue=GetTickCount64();SendMessageW(a.w,WM_TIMER,probeTimerId,0);
    if(!a.probeTask||a.timerArmed||a.probeTask->subjects.size()!=1)return 46;
    a.close();if(!a.closing||!a.probeTask||!a.probeTask->cancel||a.timerArmed)return 47;
    auto closingDeadline=GetTickCount64()+6000;while(a.probeTask&&GetTickCount64()<closingDeadline){pump();Sleep(5);}
    if(a.probeTask||a.timerArmed||IsWindow(a.w))return 48;
    return 0;
}
}
int WINAPI wWinMain(HINSTANCE inst,HINSTANCE,LPWSTR command,int show){
    WSADATA data{};if(WSAStartup(MAKEWORD(2,2),&data)!=0)return 1;
    int result=1;bool restart=false;
    // Scheduled execution is deliberately before GUI initialization/single-instance forwarding.
    if(command&&std::wstring(command).rfind(L"--scheduled",0)==0){
        try{std::wstring args=command;if(args.rfind(L"--scheduled ",0)!=0){WSACleanup();return 3;}auto rest=args.substr(12);auto space=rest.find(L' ');
            if(space==36&&rest.size()==73){SYSTEMTIME now{};GetLocalTime(&now);result=run_scheduled(storage_path(),utf8(rest.substr(0,space)),utf8(rest.substr(space+1)),now);}else result=3;
        }catch(...){result=3;}WSACleanup();return result;
    }
    INITCOMMONCONTROLSEX controlsInit{sizeof controlsInit,ICC_LISTVIEW_CLASSES|ICC_STANDARD_CLASSES|ICC_WIN95_CLASSES|ICC_PROGRESS_CLASS|ICC_DATE_CLASSES};InitCommonControlsEx(&controlsInit);
    {
        InstanceGate gate;App a;std::wstring args=command?command:L"";bool displaySmoke=args==L"--display-smoke-en"||args==L"--display-smoke-zh-hant";a.smoke=args==L"--ui-smoke"||displaySmoke;bool instanceSmoke=args==L"--instance-smoke";
        try{
            a.storePath=storage_path();if(a.smoke)a.storePath+=L".smoke-"+wide(new_id());else if(instanceSmoke)a.storePath+=L".instance-smoke";
            if(!gate.enter(a.storePath,instanceSmoke)){WSACleanup();return 0;}
            a.displayPrefs=displaySmoke?DisplayPreferences{args==L"--display-smoke-en"?Language::english:Language::traditional,Theme::dark}:a.smoke||instanceSmoke?DisplayPreferences{Language::simplified,Theme::light}:load_display(a.storePath);set_language(a.displayPrefs.language);refresh_palette(a.displayPrefs.theme);
            WNDCLASSW c{};c.hInstance=inst;c.hCursor=LoadCursorW(nullptr,IDC_ARROW);c.hIcon=LoadIconW(inst,MAKEINTRESOURCEW(101));c.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_BTNFACE+1);c.lpfnWndProc=proc;c.lpszClassName=gate.windowClass.c_str();
            if(!RegisterClassW(&c))throw std::runtime_error("无法注册窗口");register_forms(inst);
            HDC dc=GetDC(nullptr);int dpi=dc?GetDeviceCaps(dc,LOGPIXELSX):96;if(dc)ReleaseDC(nullptr,dc);RECT work{};SystemParametersInfoW(SPI_GETWORKAREA,0,&work,0);
            int width=std::min(dpi_scale(1100,dpi),static_cast<int>(work.right-work.left)),height=std::min(dpi_scale(730,dpi),static_cast<int>(work.bottom-work.top));
            HWND w=CreateWindowExW(WS_EX_CONTROLPARENT,gate.windowClass.c_str(),tr(L"CandyWake · 糖心唤醒"),WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,width,height,nullptr,nullptr,inst,&a);
            if(!w)throw std::runtime_error("无法创建主窗口");
            if(a.smoke){result=displaySmoke?display_smoke(a):smoke_test(a);a.pause_probe();if(a.probeTask)a.probeTask.reset();if(a.task){a.task->request_cancel();a.task.reset();}if(IsWindow(w))DestroyWindow(w);DeleteFileW(a.storePath.c_str());DeleteFileW((a.storePath+L".bak").c_str());DeleteFileW(a.log_path().c_str());DeleteFileW(a.column_path().c_str());DeleteFileW(display_path(a.storePath).c_str());}
            else{ShowWindow(w,instanceSmoke?SW_HIDE:show);UpdateWindow(w);gate.signal_ready();MSG m{};int r;while((r=GetMessageW(&m,nullptr,0,0))>0){if(!detector_message(m)&&!IsDialogMessageW(w,&m)){TranslateMessage(&m);DispatchMessageW(&m);}}result=r<0?1:static_cast<int>(m.wParam);restart=result==0&&a.restartRequested&&!IsWindow(w)&&!instanceSmoke;}
        }catch(const std::exception& e){if(!a.smoke&&!instanceSmoke)alert(nullptr,ws(e));}
    }
    WSACleanup();
    if(restart){
        // The App and InstanceGate are already destroyed: no overlapping writable instance.
        try{auto exe=executable_path();STARTUPINFOW si{sizeof si};PROCESS_INFORMATION pi{};
            if(!CreateProcessW(exe.c_str(),nullptr,nullptr,nullptr,FALSE,0,nullptr,nullptr,&si,&pi))throw std::runtime_error("restart failed");
            CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
        }catch(...){alert(nullptr,tr(L"无法自动重启，请从原快捷方式重新打开程序。"));return 1;}
    }
    return result;
}
