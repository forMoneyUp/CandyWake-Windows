#include "ui_support.hpp"
#include "probe.hpp"
#include "detector.hpp"
#include <shellapi.h>
#include <commdlg.h>
#include <algorithm>
#include <stdexcept>
#include <utility>
#include <memory>
using namespace cw;
namespace cwui {
std::wstring ws(const std::exception& e){try{return translate_error(wide(e.what()));}catch(...){return tr(L"操作失败");}}
std::wstring number(size_t n){return std::to_wstring(n);}
std::wstring input(HWND h){int n=GetWindowTextLengthW(h);std::wstring s(static_cast<size_t>(n)+1,L'\0');GetWindowTextW(h,s.data(),n+1);s.resize(n);return s;}
void set(HWND h,const std::wstring& s){SetWindowTextW(h,s.c_str());}
void alert(HWND h,const std::wstring& s){MessageBoxW(h,s.c_str(),tr(L"糖心唤醒"),MB_OK|MB_ICONWARNING);}
HWND control(HWND parent,const wchar_t* cls,const wchar_t* caption,DWORD style,int id,HFONT font,DWORD ex){
    HWND h=CreateWindowExW(ex,cls,caption,WS_CHILD|WS_VISIBLE|style,0,0,1,1,parent,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),GetModuleHandleW(nullptr),nullptr);
    if(!h)throw std::runtime_error("无法创建窗口组件");SendMessageW(h,WM_SETFONT,reinterpret_cast<WPARAM>(font),TRUE);install_button_style(h);style_native_control(h);return h;
}
void limit(HWND h,WPARAM n){SendMessageW(h,EM_SETLIMITTEXT,n,0);}
void move(HWND h,int x,int y,int w,int hgt){MoveWindow(h,x,y,std::max(0,w),std::max(0,hgt),TRUE);}
int dpi_scale(int n,int dpi){return MulDiv(n,dpi,96);}
void add_column(HWND h,int i,const wchar_t* label,int w){LVCOLUMNW c{};c.mask=LVCF_TEXT|LVCF_WIDTH|LVCF_SUBITEM;c.pszText=const_cast<wchar_t*>(tr(label));c.cx=w;c.iSubItem=i;ListView_InsertColumn(h,i,&c);}
std::wstring path_for(HWND owner,bool save,bool log){
    wchar_t path[32768]={};OPENFILENAMEW f{};f.lStructSize=sizeof f;f.hwndOwner=owner;f.lpstrFilter=current_language()==Language::english?L"CandyWake config (*.json)\0*.json\0All files\0*.*\0":current_language()==Language::traditional?L"CandyWake 設定 (*.json)\0*.json\0所有檔案\0*.*\0":L"CandyWake 配置 (*.json)\0*.json\0所有文件\0*.*\0";
    f.lpstrFile=path;f.nMaxFile=static_cast<DWORD>(std::size(path));f.lpstrDefExt=log?L"txt":L"json";if(log)f.lpstrFilter=current_language()==Language::english?L"CandyWake log (*.txt)\0*.txt\0All files (*.*)\0*.*\0":current_language()==Language::traditional?L"CandyWake 記錄 (*.txt)\0*.txt\0所有檔案 (*.*)\0*.*\0":L"CandyWake 日志 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0";
    f.Flags=OFN_EXPLORER|OFN_NOCHANGEDIR|OFN_PATHMUSTEXIST|(save?OFN_OVERWRITEPROMPT:OFN_FILEMUSTEXIST);
    return (save?GetSaveFileNameW(&f):GetOpenFileNameW(&f))?path:L"";
}
bool same_file(const std::wstring& a,const std::wstring& b){
    wchar_t x[32768]{},y[32768]{};
    DWORD nx=GetFullPathNameW(a.c_str(),static_cast<DWORD>(std::size(x)),x,nullptr),ny=GetFullPathNameW(b.c_str(),static_cast<DWORD>(std::size(y)),y,nullptr);
    if(nx&&ny&&nx<std::size(x)&&ny<std::size(y)&&CompareStringOrdinal(x,-1,y,-1,TRUE)==CSTR_EQUAL)return true;
    HANDLE hx=CreateFileW(a.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,0,nullptr);
    HANDLE hy=CreateFileW(b.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,0,nullptr);
    BY_HANDLE_FILE_INFORMATION ix{},iy{};bool eq=hx!=INVALID_HANDLE_VALUE&&hy!=INVALID_HANDLE_VALUE&&GetFileInformationByHandle(hx,&ix)&&GetFileInformationByHandle(hy,&iy)&&(ix.nFileIndexHigh||ix.nFileIndexLow)&&ix.dwVolumeSerialNumber==iy.dwVolumeSerialNumber&&ix.nFileIndexHigh==iy.nFileIndexHigh&&ix.nFileIndexLow==iy.nFileIndexLow;
    if(hx!=INVALID_HANDLE_VALUE)CloseHandle(hx);if(hy!=INVALID_HANDLE_VALUE)CloseHandle(hy);return eq;
}
namespace {
int selected(HWND h){return static_cast<int>(SendMessageW(h,CB_GETCURSEL,0,0));}
void select(HWND h,int i){SendMessageW(h,CB_SETCURSEL,i,0);}
bool tick(HWND h){return SendMessageW(h,BM_GETCHECK,0,0)==BST_CHECKED;}
void tick(HWND h,bool b){SendMessageW(h,BM_SETCHECK,b?BST_CHECKED:BST_UNCHECKED,0);}
int numeric(HWND h,int low,int high){auto v=utf8(input(h));if(v.empty()||v.size()>10||!std::all_of(v.begin(),v.end(),[](char c){return c>='0'&&c<='9';}))throw std::runtime_error("请输入有效数字");auto n=std::stoll(v);if(n<low||n>high)throw std::runtime_error("数字超出允许范围");return static_cast<int>(n);}
bool valid_ipv4_or_empty(const std::string& v){uint32_t ip=0;return v.empty()||parse_ipv4(v,ip);}
struct Dialog {
    HWND w=nullptr;HFONT font=nullptr;int dpi=96;bool accepted=false,windowOwned=false;
    virtual ~Dialog()=default;
    int s(int n)const{return dpi_scale(n,dpi);}
    HWND widget(const wchar_t* cls,const wchar_t* title,DWORD style,int id,int x,int y,int width,int height,DWORD ex=0){
        auto h=control(w,cls,title,style,id,font,ex);move(h,s(x),s(y),s(width),s(height));return h;
    }
    HWND label(const wchar_t* title,int x,int y,int width,int height=34){return widget(L"STATIC",title,current_language()==Language::english?SS_LEFT:SS_CENTERIMAGE,0,x,y,width,height);}
    HWND button(const wchar_t* title,int id,int x,int y,int width,int height=36,DWORD style=BS_PUSHBUTTON){return widget(L"BUTTON",title,style|WS_TABSTOP,id,x,y,width,height);}
    HWND text(const std::wstring& value,int id,int x,int y,int width,int max){auto h=widget(L"EDIT",value.c_str(),WS_TABSTOP|ES_AUTOHSCROLL,id,x,y,width,34,WS_EX_CLIENTEDGE);limit(h,static_cast<WPARAM>(max));return h;}
    HWND combo(int id,int x,int y,int width,const std::vector<std::wstring>& values,int initial,DWORD style=CBS_DROPDOWNLIST){
        auto h=widget(L"COMBOBOX",L"",style|WS_TABSTOP|WS_VSCROLL,id,x,y,width,190);
        for(auto& v:values)SendMessageW(h,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(v.c_str()));select(h,initial);return h;
    }
    void actions(int y,int x=336){button(tr(L"确认"),formSave,x,y,100,38,BS_DEFPUSHBUTTON);button(tr(L"取消"),formCancel,x+110,y,100,38);}
    virtual void create()=0;
    virtual bool dirty()const=0;
    virtual void save()=0;
    virtual void event(int,int){}
    virtual bool extra(UINT,WPARAM,LPARAM,LRESULT&){return false;}
    void close(){
        if(!dirty()||MessageBoxW(w,tr(L"尚有未保存的修改，确认放弃？"),tr(L"糖心唤醒"),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES)DestroyWindow(w);
    }
};
LRESULT CALLBACK form_proc(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    auto* f=reinterpret_cast<Dialog*>(GetWindowLongPtrW(w,GWLP_USERDATA));
    if(msg==WM_NCCREATE){f=static_cast<Dialog*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);f->w=w;SetWindowLongPtrW(w,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(f));}
    if(!f)return DefWindowProcW(w,msg,wp,lp);
    try{
        LRESULT handled=0;if(palette_message(w,msg,wp,lp,handled)||f->extra(msg,wp,lp,handled))return handled;
        switch(msg){
        case WM_CREATE:f->create();return 0;
        case WM_SETTINGCHANGE:case WM_SYSCOLORCHANGE:apply_palette(w);break;
        case WM_COMMAND:if(LOWORD(wp)==formSave){f->save();f->accepted=true;DestroyWindow(w);return 0;}if(LOWORD(wp)==formCancel||LOWORD(wp)==IDCANCEL){f->close();return 0;}f->event(LOWORD(wp),HIWORD(wp));return 0;
        case WM_CLOSE:f->close();return 0;
        case WM_NCDESTROY:{
            f->w=nullptr;SetWindowLongPtrW(w,GWLP_USERDATA,0);
            auto result=DefWindowProcW(w,msg,wp,lp);if(f->windowOwned)delete f;return result;
        }
        }
    }catch(const std::exception& e){alert(w,ws(e));if(msg==WM_CREATE)return -1;}
    return DefWindowProcW(w,msg,wp,lp);
}
HWND create_form_window(HWND parent,HFONT font,int dpi,Dialog& dlg,const std::wstring& title,int w,int h){
    dlg.font=font;dlg.dpi=dpi;RECT r{};GetWindowRect(parent,&r);RECT work{};SystemParametersInfoW(SPI_GETWORKAREA,0,&work,0);
    w=dlg.s(w);h=dlg.s(h);
    int x=std::max(work.left,std::min(r.left+(r.right-r.left-w)/2,work.right-w));
    int y=std::max(work.top,std::min(r.top+(r.bottom-r.top-h)/2,work.bottom-h));
    HWND child=CreateWindowExW(WS_EX_DLGMODALFRAME|WS_EX_CONTROLPARENT,formClass,title.c_str(),WS_CAPTION|WS_SYSMENU|WS_POPUP,x,y,w,h,parent,nullptr,GetModuleHandleW(nullptr),&dlg);
    if(!child)throw std::runtime_error("无法打开编辑窗口");
    apply_palette(child);return child;
}
bool modal(HWND parent,HFONT font,int dpi,Dialog& dlg,const std::wstring& title,int w,int h){
    HWND child=create_form_window(parent,font,dpi,dlg,title,w,h);
    EnableWindow(parent,FALSE);ShowWindow(child,SW_SHOW);MSG m{};
    while(dlg.w){int code=GetMessageW(&m,nullptr,0,0);
        if(code<=0){if(dlg.w)DestroyWindow(dlg.w);if(code==0)PostQuitMessage(static_cast<int>(m.wParam));break;}
        if(!detector_message(m)&&!IsDialogMessageW(child,&m)){TranslateMessage(&m);DispatchMessageW(&m);}}
    EnableWindow(parent,TRUE);SetActiveWindow(parent);return dlg.accepted;
}
enum Field{fName,fMac,fBroadcast,fUnicast,fPort,fMode,fEnabled,fGroup,fDeviceIp,fields};
struct Editor:Dialog {
    Device draft;BatchEdit patch;bool bulk=false,scanRemarks=false;size_t count=0,skipped=0;Catalog* batchCatalog=nullptr;std::vector<size_t> batchTargets;
    struct Row{HWND policy=nullptr,value=nullptr;};Row rows[fields];
    HWND style=nullptr,numbered=nullptr,start=nullptr,digits=nullptr;std::vector<std::wstring> original;
    bool network(Field f)const{return f==fBroadcast||f==fUnicast||f==fPort||f==fMode;}
    int y=44;
    void row(Field f,const wchar_t* title,const std::wstring& initial,int max,const std::vector<std::wstring>& options={},int index=0){
        label(title,16,y,112);int x=134,width=414;
        if(bulk){if(f==fMac)return;rows[f].policy=combo(400+f,x,y,98,scanRemarks?std::vector<std::wstring>{tr(L"保留 IP"),tr(L"自定义")}:std::vector<std::wstring>{tr(L"保持"),tr(L"修改"),tr(L"清除")},0);x+=108;width-=108;}
        rows[f].value=options.empty()?text(initial,420+f,x,y,width,max):combo(420+f,x,y,width,options,index);
        if(f==fPort)SetWindowLongPtrW(rows[f].value,GWL_STYLE,GetWindowLongPtrW(rows[f].value,GWL_STYLE)|ES_NUMBER);
        y+=42;
    }
    Change policy(Field f)const{return bulk&&rows[f].policy?static_cast<Change>(std::max(0,selected(rows[f].policy))):Change::set;}
    bool enabled_value(Field f)const{return !bulk||policy(f)==Change::set;}
    void sync(){
        for(int i=0;i<fields;++i)if(rows[i].value){bool enable=enabled_value(static_cast<Field>(i))&&(bulk||draft.mode==1||!network(static_cast<Field>(i)));EnableWindow(rows[i].value,enable);}
        if(bulk){bool rename=policy(fName)==Change::set;EnableWindow(style,rename);EnableWindow(numbered,rename);EnableWindow(start,rename&&tick(numbered));EnableWindow(digits,rename&&tick(numbered));}
    }
    std::vector<std::wstring> snapshot()const{
        std::vector<std::wstring> state;
        for(int i=0;i<fields;++i)if(rows[i].value){
            auto f=static_cast<Field>(i);state.push_back(std::to_wstring(static_cast<int>(policy(f))));
            if(enabled_value(f))state.push_back(f==fMode||f==fEnabled?std::to_wstring(selected(rows[i].value)):input(rows[i].value));
        }
        if(bulk&&policy(fName)==Change::set){state.push_back(std::to_wstring(selected(style)));state.push_back(tick(numbered)?L"1":L"0");if(tick(numbered)){state.push_back(input(start));state.push_back(input(digits));}}
        return state;
    }
    void create()override{
        label(scanRemarks?(tr(L"待添加 ")+number(count)+tr(L" 台 · 重复 MAC 跳过 ")+number(skipped)+tr(L" 台")).c_str():bulk?(tr(L"操作范围：")+number(count)+tr(L" 台（含筛选外）；只修改明确选择的字段）")).c_str():draft.mode==3?tr(L"SSH 参数保留；本版仅允许修改设备资料。"):tr(L"设备 IP 用于在线探测，广播与单播独立保存。"),16,6,530);
        row(fName,tr(L"设备备注"),wide(draft.name),256);
        if(!bulk){row(fMac,tr(L"MAC 地址"),wide(draft.mac),32);
            auto legacy=probe_target(draft);row(fDeviceIp,tr(L"设备 IP"),wide(draft.deviceIp.value_or(legacy?ipv4_text(*legacy):"")),15);
            SendMessageW(rows[fDeviceIp].value,EM_SETCUEBANNER,FALSE,reinterpret_cast<LPARAM>(tr(L"选填，用于在线探测")));}
        if(bulk){
            label(tr(L"备注方式"),16,y,112);style=combo(440,134,y,110,{tr(L"覆盖"),tr(L"前缀"),tr(L"后缀")},0);
            numbered=button(tr(L"自动编号"),441,252,y,110,34,BS_AUTOCHECKBOX);label(tr(L"起始"),364,y,40);start=text(L"1",442,406,y,58,9);label(tr(L"位数"),468,y,40);digits=text(L"3",443,510,y,38,2);for(HWND h:{start,digits})SetWindowLongPtrW(h,GWL_STYLE,GetWindowLongPtrW(h,GWL_STYLE)|ES_NUMBER);y+=42;
        }
        if(scanRemarks){
            SendMessageW(rows[fName].value,EM_SETCUEBANNER,FALSE,reinterpret_cast<LPARAM>(tr(L"例如 机房")));
            label(tr(L"默认使用 IP 备注；编号按当前扫描列表顺序生成。"),16,y,530);actions(y+32);sync();original=snapshot();SetFocus(rows[fName].policy);return;
        }
        row(fBroadcast,tr(L"广播 IPv4"),wide(draft.broadcast),255);
        row(fUnicast,tr(L"单播 IPv4"),wide(draft.unicast),255);
        row(fPort,tr(L"UDP 端口"),std::to_wstring(draft.port),5);
        row(fMode,tr(L"地址类型"),L"",0,{tr(L"广播唤醒"),tr(L"单播唤醒")},draft.useUnicast?1:0);
        row(fEnabled,tr(L"设备状态"),L"",0,{tr(L"启用"),tr(L"停用")},draft.enabled?0:1);
        row(fGroup,tr(L"所属分组"),wide(draft.group),128);
        if(bulk){label(tr(L"清除端口恢复9；清除地址后必须仍有合法生效地址。"),16,y,530);y+=34;}
        actions(y+6);sync();original=snapshot();SetFocus(bulk?rows[fName].policy:rows[fName].value);
    }
    bool dirty()const override{return snapshot()!=original;}
    void event(int,int)override{sync();}
    void save()override{
        if(bulk){
            patch=BatchEdit{};
            auto textPatch=[&](Field field,Edit<std::string>& p){p.mode=policy(field);if(p.mode==Change::set)p.value=utf8(input(rows[field].value));};
            textPatch(fName,patch.name);
            if(!scanRemarks){textPatch(fBroadcast,patch.broadcast);textPatch(fUnicast,patch.unicast);textPatch(fGroup,patch.group);
                if(patch.group.mode==Change::set&&!patch.group.value.empty())validate_label(patch.group.value);
                patch.port.mode=policy(fPort);if(patch.port.mode==Change::set)patch.port.value=numeric(rows[fPort].value,1,65535);
                patch.useUnicast.mode=policy(fMode);if(patch.useUnicast.mode==Change::set)patch.useUnicast.value=selected(rows[fMode].value)==1;
                patch.enabled.mode=policy(fEnabled);if(patch.enabled.mode==Change::set)patch.enabled.value=selected(rows[fEnabled].value)==0;
            }
            if(patch.name.mode==Change::set){patch.style=static_cast<NameStyle>(std::max(0,selected(style)));patch.numbered=tick(numbered);
                if(patch.numbered){patch.start=numeric(start,0,999999999);patch.width=numeric(digits,1,12);}}
            if(scanRemarks&&patch.name.mode==Change::set&&patch.name.value.empty()&&!patch.numbered)throw std::runtime_error("请输入备注、开启自动编号或选择保留 IP");
            if(batchCatalog&&patch.changed())apply_batch(*batchCatalog,batchTargets,patch);return;
        }
        Device d=draft;d.name=utf8(input(rows[fName].value));d.mac=utf8(input(rows[fMac].value));d.group=utf8(input(rows[fGroup].value));d.enabled=selected(rows[fEnabled].value)==0;
        d.deviceIp=utf8(input(rows[fDeviceIp].value));
        if(!d.group.empty())validate_label(d.group);
        if(d.mode==1){d.broadcast=utf8(input(rows[fBroadcast].value));d.unicast=utf8(input(rows[fUnicast].value));d.port=numeric(rows[fPort].value,1,65535);d.useUnicast=selected(rows[fMode].value)==1;
            if(d.broadcast!=draft.broadcast&&!valid_ipv4_or_empty(d.broadcast))throw std::runtime_error("广播必须为 IPv4 地址");
            if(d.unicast!=draft.unicast&&!valid_ipv4_or_empty(d.unicast))throw std::runtime_error("单播必须为 IPv4 地址");
            if(d.address()!=draft.address()||d.useUnicast!=draft.useUnicast||draft.mac.empty())if(target_support(d)!=TargetSupport::valid)throw std::runtime_error("当前唤醒方式必须有合法 IPv4 地址");
        }
        validate(d);draft=std::move(d);
    }
};
struct TextDialog:Dialog {
    std::wstring prompt,value,original;std::vector<std::string> choices;bool allowEmpty=false;HWND field=nullptr;
    void create()override{
        label(prompt.c_str(),16,12,480);
        if(choices.empty())field=text(value,500,16,58,480,128);
        else {std::vector<std::wstring> names;for(const auto& s:choices)names.push_back(wide(s));field=combo(500,16,58,480,names,-1,CBS_DROPDOWN);SendMessageW(field,CB_LIMITTEXT,128,0);set(field,value);}
        actions(110,286);SetFocus(field);
    }
    bool dirty()const override{return field&&input(field)!=original;}
    void save()override{value=input(field);if(!allowEmpty||!value.empty())validate_label(utf8(value));}
};
constexpr UINT_PTR detectorRefresh=0xD20;
constexpr UINT detectorRead=WM_APP+0xD20;
HWND detectorWindow=nullptr;
struct DetectorDialog:Dialog{
    PacketListener listener;HWND port=nullptr,start=nullptr,stopButton=nullptr,status=nullptr,list=nullptr;
    struct Row{DetectedPacket packet;uint64_t count=0;};
    std::map<Mac,size_t> indexes;std::vector<Row> rows;uint64_t total=0,duplicates=0,overflow=0,ignored=0;bool refreshPending=false;
    void create()override{
        label(tr(L"临时UDP监听 · 仅识别魔术包；不是全网卡抓包或开机回执。"),16,8,734);
        label(tr(L"UDP端口"),16,48,88);port=text(L"9",530,106,48,100,5);
        start=button(tr(L"开始检测"),531,220,48,126);stopButton=button(tr(L"停止检测"),532,360,48,126);EnableWindow(stopButton,FALSE);
        status=label(tr(L"尚未监听。可返回主窗口唤醒，或从其他设备发送UDP魔术包。"),16,92,734);
        list=widget(WC_LISTVIEWW,L"",LVS_REPORT|LVS_OWNERDATA|LVS_SHOWSELALWAYS|WS_TABSTOP,533,16,134,734,326,WS_EX_CLIENTEDGE);
        ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER);set_detector_header_style(list);
        add_column(list,0,tr(L"设备MAC"),s(172));add_column(list,1,tr(L"来源 IP:端口"),s(190));add_column(list,2,tr(L"接收数"),s(88));add_column(list,3,tr(L"字节"),s(66));add_column(list,4,tr(L"最近时间"),s(176));
        label(tr(L"端口占用或防火墙可能影响接收。仅在需要时允许专用网络。"),16,462,734);
        button(tr(L"关闭"),formCancel,626,502,124,38);
    }
    uint16_t begin(uint16_t p,uint32_t local=0){
        auto bound=listener.open(p,local);
        if(WSAAsyncSelect(listener.socket(),w,detectorRead,FD_READ)==SOCKET_ERROR){end(false);throw std::runtime_error("无法注册UDP接收事件");}
        rows.clear();indexes.clear();total=duplicates=overflow=ignored=0;ListView_SetItemCountEx(list,0,0);
        EnableWindow(port,FALSE);EnableWindow(start,FALSE);EnableWindow(stopButton,TRUE);render();return bound;
    }
    void render(){
        if(refreshPending){KillTimer(w,detectorRefresh);refreshPending=false;}
        ListView_SetItemCountEx(list,static_cast<int>(rows.size()),LVSICF_NOINVALIDATEALL|LVSICF_NOSCROLL);InvalidateRect(list,nullptr,FALSE);
        auto head=listener.socket()!=INVALID_SOCKET?tr(L"检测中"):tr(L"已停止");
        set(status,std::wstring(head)+tr(L" · 魔术包 ")+std::to_wstring(total)+L" · MAC "+number(rows.size())+tr(L" · 重复 ")+std::to_wstring(duplicates)+tr(L" · 未列出 ")+std::to_wstring(overflow)+tr(L" · 忽略 ")+std::to_wstring(ignored));
    }
    void end(bool show=true){
        if(listener.socket()!=INVALID_SOCKET){WSAAsyncSelect(listener.socket(),w,0,0);listener.close();}
        // Cancel queued notifications before a subsequent bind can reuse the socket handle.
        MSG stale{};while(PeekMessageW(&stale,w,detectorRead,detectorRead,PM_REMOVE)){}
        if(refreshPending){KillTimer(w,detectorRefresh);refreshPending=false;}
        if(show){EnableWindow(port,TRUE);EnableWindow(start,TRUE);EnableWindow(stopButton,FALSE);render();}
    }
    void read_pending(){
        if(listener.socket()==INVALID_SOCKET)return;
        // One nonblocking read per notification; Winsock re-notifies when data remains.
        DetectedPacket packet;int r=listener.receive(packet);if(r==0)return;
        if(r<0){end();set(status,tr(L"接收异常（")+std::to_wstring(-r)+tr(L"），已停止。"));return;}
        if(r==2)++ignored;else{++total;
            auto it=indexes.find(packet.mac);
            if(it!=indexes.end()){auto& row=rows[it->second];row.packet=packet;++row.count;++duplicates;}
            else if(rows.size()<detectorMaxRows){indexes.emplace(packet.mac,rows.size());rows.push_back({packet,1});}
            else ++overflow;
        }
        if(!refreshPending){refreshPending=SetTimer(w,detectorRefresh,200,nullptr)!=0;if(!refreshPending)render();}
    }
    bool extra(UINT msg,WPARAM wp,LPARAM lp,LRESULT& result)override{
        if(msg==WM_DESTROY){if(detectorWindow==w)detectorWindow=nullptr;end(false);return false;}
        if(msg==detectorRead){
            if(listener.socket()!=INVALID_SOCKET&&static_cast<SOCKET>(wp)==listener.socket()){
                try{if(WSAGETSELECTERROR(lp)){end();set(status,tr(L"监听发生错误，已停止。"));}
                    else if(WSAGETSELECTEVENT(lp)==FD_READ)read_pending();}
                catch(const std::exception& e){end();set(status,tr(L"检测停止：")+ws(e));}
            }result=0;return true;
        }
        if(msg==WM_TIMER&&wp==detectorRefresh){render();result=0;return true;}
        if(msg==WM_NOTIFY){auto* h=reinterpret_cast<NMHDR*>(lp);if(h&&h->hwndFrom==list&&h->code==LVN_GETDISPINFOW){
                auto& cell=reinterpret_cast<NMLVDISPINFOW*>(lp)->item;if((cell.mask&LVIF_TEXT)&&cell.pszText&&cell.cchTextMax>0&&cell.iItem>=0&&static_cast<size_t>(cell.iItem)<rows.size()){
                    auto& r=rows[static_cast<size_t>(cell.iItem)];auto& p=r.packet;std::wstring value;
                    switch(cell.iSubItem){case 0:value=wide(mac_text(p.mac));break;case 1:value=wide(ipv4_text(p.source))+L":"+number(p.sourcePort);break;case 2:value=std::to_wstring(r.count);break;case 3:value=number(p.length);break;case 4:{wchar_t time[32]{};swprintf_s(time,L"%02u:%02u:%02u.%03u",static_cast<unsigned>(p.time.wHour),static_cast<unsigned>(p.time.wMinute),static_cast<unsigned>(p.time.wSecond),static_cast<unsigned>(p.time.wMilliseconds));value=time;break;}}
                    lstrcpynW(cell.pszText,value.c_str(),cell.cchTextMax);
                }result=0;return true;}}
        return false;
    }
    void event(int id,int)override{if(id==531&&listener.socket()==INVALID_SOCKET)begin(static_cast<uint16_t>(numeric(port,1,65535)));else if(id==532)end();}
    bool dirty()const override{return false;}
    void save()override{}
};
struct LogDialog:Dialog{
    std::wstring preview;uint64_t bytes=0;unsigned original=8,value=8;
    HWND field=nullptr,body=nullptr;
    const std::array<unsigned,5> limits{1,2,4,8,16};
    void create()override{
        label((tr(L"任务日志 · 当前存储 ")+number(static_cast<size_t>((bytes+1023)/1024))+L" KiB").c_str(),16,8,680);
        label(tr(L"存储上限"),16,48,100);
        auto initial=std::find(limits.begin(),limits.end(),original)-limits.begin();
        field=combo(525,124,48,140,{L"1 MiB",L"2 MiB",L"4 MiB",L"8 MiB",L"16 MiB"},static_cast<int>(initial));
        label(tr(L"超过上限自动保留近期记录，完整日志可导出。"),280,48,410);
        body=widget(L"EDIT",L"",WS_TABSTOP|ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL,526,16,94,680,350,WS_EX_CLIENTEDGE);
        SendMessageW(body,EM_SETLIMITTEXT,0,0);set(body,preview.empty()?tr(L"暂时没有任务日志"):preview);
        SendMessageW(body,EM_SETSEL,static_cast<WPARAM>(-1),static_cast<LPARAM>(-1));SendMessageW(body,EM_SCROLLCARET,0,0);
        label(tr(L"最近256 KiB · 时间为 UTC；可复制中文文本，导出保留原始日志。"),16,450,680);
        button(tr(L"保存并关闭"),formSave,446,488,126,38,BS_DEFPUSHBUTTON);button(tr(L"关闭"),formCancel,582,488,114,38);
    }
    bool dirty()const override{return field&&selected(field)>=0&&limits.at(static_cast<size_t>(selected(field)))!=original;}
    void save()override{int i=selected(field);if(i<0||static_cast<size_t>(i)>=limits.size())throw std::runtime_error("请选择日志上限");value=limits[static_cast<size_t>(i)];}
};
struct AdapterDialog:Dialog{
    WakePreferences original,draft;std::vector<Adapter> adapters;HWND field=nullptr;
    void create()override{
        label(tr(L"指定网卡仅用于唤醒，扫描网卡独立。"),16,8,520);
        label(tr(L"不可用时停止发送，不会自动切换网卡。"),16,44,520);
        std::vector<std::wstring> labels{tr(L"系统自动（默认）")};int initial=original.adapterId.empty()?0:-1;
        for(size_t i=0;i<adapters.size();++i){auto& a=adapters[i];labels.push_back(a.name+L"  "+wide(ipv4_text(a.ip)));
            if(a.identity==original.adapterId&&ipv4_text(a.ip)==original.sourceIp)initial=static_cast<int>(i+1);}
        field=combo(524,16,88,520,labels,initial);if(initial<0)label(tr(L"已保存的网卡/IP不可用，请重新选择。"),16,134,520);
        actions(184,326);
    }
    bool dirty()const override{if(!field)return false;int i=selected(field);if(i<0)return false;if(i==0)return !original.adapterId.empty();auto& a=adapters.at(static_cast<size_t>(i-1));return a.identity!=original.adapterId||ipv4_text(a.ip)!=original.sourceIp;}
    void save()override{
        int i=selected(field);if(i<0)throw std::runtime_error("请选择可用网卡或系统自动");
        draft=original;if(i==0){draft.adapterId.clear();draft.sourceIp.clear();}
        else{auto& a=adapters.at(static_cast<size_t>(i-1));draft.adapterId=a.identity;draft.sourceIp=ipv4_text(a.ip);}
        if(!draft.valid())throw std::runtime_error("网卡参数异常");
    }
};
struct WakePreferencesDialog:Dialog {
    WakePreferences original,draft;Speed speed=Speed::normal;size_t count=0,eligible=0;bool confirm=false;
    HWND split=nullptr,batch=nullptr,seconds=nullptr,suppress=nullptr,estimate=nullptr;
    WakePreferences read()const{
        auto p=original;p.split=tick(split);p.suppressPowerWarning=tick(suppress);
        if(p.split){p.batchSize=static_cast<unsigned>(numeric(batch,1,static_cast<int>(maxDevices)));p.pauseSeconds=static_cast<unsigned>(numeric(seconds,1,600));}
        return p;
    }
    void sync(){
        if(!split||!batch||!seconds||!suppress||!estimate)return;
        bool on=tick(split);EnableWindow(batch,on);EnableWindow(seconds,on);
        try{auto p=read();auto ms=estimated_wake_ms(eligible,speed,p);auto sec=(ms+999)/1000;
            set(estimate,tr(L"预计最短发送耗时：约 ")+number(static_cast<size_t>(sec))+tr(L" 秒（不含设备开机）"));}
        catch(...){set(estimate,tr(L"请输入有效的每批台数及等待秒数。"));}
    }
    void create()override{
        label((tr(L"已选 ")+number(count)+tr(L" 台（含筛选外） · UDP ")+number(eligible)+tr(L" 台")).c_str(),16,8,520);
        widget(L"STATIC",tr(L"大量设备同时开机可能产生瞬时供电负载。请按实际供电容量选择分批，预设不代表安全容量。"),SS_LEFT,0,16,46,520,58);
        split=button(tr(L"启用分批唤醒（关闭时连续发送）"),520,16,110,520,38,BS_AUTOCHECKBOX);tick(split,original.split);
        label(tr(L"每批台数（1～20000）"),16,160,250);
        batch=text(number(original.batchSize),521,278,160,258,5);
        label(tr(L"批间等待（1～600秒）"),16,206,250);
        seconds=text(number(original.pauseSeconds),522,278,206,258,3);
        suppress=button(tr(L"不再显示供电提醒（仍会确认唤醒）"),523,16,254,520,38,BS_AUTOCHECKBOX);tick(suppress,original.suppressPowerWarning);
        estimate=label(L"",16,298,520,40);
        button(confirm?tr(L"开始唤醒"):tr(L"确认"),formSave,318,350,108,38,BS_DEFPUSHBUTTON);button(tr(L"取消"),formCancel,434,350,102,38);sync();
    }
    bool dirty()const override{if(!estimate)return false;try{return !(read()==original);}catch(...){return true;}}
    void save()override{draft=read();if(!draft.valid())throw std::runtime_error("分批参数无效");}
    void event(int id,int)override{if(id>=520&&id<=523)sync();}
};
struct TagDialog:Dialog {
    Catalog draft,original;std::vector<size_t> target;
    HWND list=nullptr,name=nullptr,notice=nullptr;
    std::string focused()const{int i=static_cast<int>(SendMessageW(list,LB_GETCURSEL,0,0));return i>=0&&static_cast<size_t>(i)<draft.tags.size()?draft.tags[static_cast<size_t>(i)]:"";}
    void refresh(const std::string& focus={}){
        SendMessageW(list,LB_RESETCONTENT,0,0);
        std::map<std::string,size_t> counts;for(const auto& d:draft.devices)for(const auto& t:d.tags)++counts[t];
        for(size_t i=0;i<draft.tags.size();++i){const auto& t=draft.tags[i];
            auto display=wide(t)+L"  ·  "+number(counts[t])+tr(L" 台");SendMessageW(list,LB_ADDSTRING,0,reinterpret_cast<LPARAM>(display.c_str()));if(t==focus)SendMessageW(list,LB_SETCURSEL,i,0);}
    }
    void create()override{
        label((tr(L"当前已选 ")+number(target.size())+tr(L" 台，确认后统一保存标签修改。")).c_str(),16,8,520);
        list=widget(L"LISTBOX",L"",LBS_NOTIFY|WS_VSCROLL|WS_TABSTOP,tagList,16,48,520,208,WS_EX_CLIENTEDGE);
        name=text(L"",tagInput,16,270,520,128);SendMessageW(name,EM_SETCUEBANNER,TRUE,reinterpret_cast<LPARAM>(tr(L"请输入标签")));
        EnableWindow(button(tr(L"新建并添加"),515,16,316,148),!target.empty());button(tr(L"仅新建"),510,172,316,106);button(tr(L"重命名"),511,286,316,106);button(tr(L"删除标签"),512,400,316,136);
        EnableWindow(button(tr(L"添加到已选"),513,16,362,156),!target.empty());EnableWindow(button(tr(L"从已选移除"),514,180,362,156),!target.empty());
        notice=label(tr(L"新建并添加：直接关联已选设备；仅新建：不关联。"),16,406,520);actions(452,326);refresh();
    }
    bool dirty()const override{
        if(draft.tags!=original.tags)return true;
        for(size_t i=0;i<draft.devices.size();++i)if(draft.devices[i].tags!=original.devices[i].tags)return true;
        return false;
    }
    void event(int id,int notify)override{
        if(id==tagList&&notify==LBN_SELCHANGE){set(name,wide(focused()));return;}
        if(id<510||id>515)return;
        auto old=focused();auto value=utf8(input(name));
        if(id==510||id==515){
            if(id==515){
                if(target.empty())throw std::runtime_error("请先勾选设备");
                auto next=draft;add_label(next,LabelKind::tag,value);change_tag(next,target,value,true);draft=std::move(next);
            }else add_label(draft,LabelKind::tag,value);
            refresh(value);set(notice,id==515?tr(L"已新建并关联 ")+number(target.size())+tr(L" 台，确认后保存。"):tr(L"仅新建，尚未关联设备。可点击添加到已选。"));return;
        }
        if(old.empty())throw std::runtime_error("请先选择标签");
        if(id==511){rename_label(draft,LabelKind::tag,old,value);refresh(value);set(notice,tr(L"已重命名，关联设备一起更新。"));}
        if(id==512){if(MessageBoxW(w,tr(L"删除标签仅解除全部设备的该标签，继续？"),tr(L"标签管理"),MB_YESNO|MB_DEFBUTTON2)==IDYES){remove_label(draft,LabelKind::tag,old);refresh();set(name,L"");set(notice,tr(L"已删除标签，不删除设备。"));}}
        if(id==513||id==514){change_tag(draft,target,old,id==513);refresh(old);set(notice,id==513?tr(L"已添加到选中设备。"):tr(L"已解除选中设备的标签。"));}
    }
    void save()override{normalize(draft);}
};
}
void register_forms(HINSTANCE inst){WNDCLASSW c{};c.hInstance=inst;c.hCursor=LoadCursorW(nullptr,IDC_ARROW);c.hIcon=LoadIconW(inst,MAKEINTRESOURCEW(101));c.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_BTNFACE+1);c.lpfnWndProc=form_proc;c.lpszClassName=formClass;if(!RegisterClassW(&c))throw std::runtime_error("无法注册编辑窗口");}
bool edit_form(HWND parent,HFONT font,int dpi,Device& d,bool editing){Editor e;e.draft=d;if(!modal(parent,font,dpi,e,editing?tr(L"编辑设备"):tr(L"新增设备"),590,507))return false;d=std::move(e.draft);return true;}
bool bulk_form(HWND parent,HFONT font,int dpi,Catalog& c,const std::vector<size_t>& target,bool& changed){Editor e;e.bulk=true;e.count=target.size();e.batchCatalog=&c;e.batchTargets=target;if(!modal(parent,font,dpi,e,tr(L"批量编辑设备"),590,510))return false;changed=e.patch.changed();return true;}
bool scan_remarks_form(HWND parent,HFONT font,int dpi,Catalog& candidate,const std::vector<size_t>& targets,size_t skipped){
    Editor e;e.bulk=true;e.scanRemarks=true;e.count=targets.size();e.skipped=skipped;e.batchCatalog=&candidate;e.batchTargets=targets;
    return modal(parent,font,dpi,e,tr(L"添加扫描设备"),590,244);
}
bool text_form(HWND parent,HFONT font,int dpi,const std::wstring& title,const std::wstring& prompt,std::wstring& value,const std::vector<std::string>& choices,bool allowEmpty){
    TextDialog d;d.prompt=prompt;d.value=d.original=value;d.choices=choices;d.allowEmpty=allowEmpty;if(!modal(parent,font,dpi,d,title,544,206))return false;value=std::move(d.value);return true;
}
HWND detector_form(HWND parent,HFONT font,int dpi,bool show){
    if(detectorWindow){if(show){ShowWindow(detectorWindow,SW_RESTORE);SetActiveWindow(detectorWindow);}return detectorWindow;}
    auto d=std::make_unique<DetectorDialog>();auto child=create_form_window(parent,font,dpi,*d,tr(L"魔术包检测"),794,592);
    d->windowOwned=true;detectorWindow=child;d.release();
    if(show)ShowWindow(child,SW_SHOW);return child;
}
bool detector_open(){return detectorWindow!=nullptr;}
void refresh_detector_palette(){if(detectorWindow)apply_palette(detectorWindow);}
bool detector_message(MSG& message){
    return detectorWindow&&(message.hwnd==detectorWindow||IsChild(detectorWindow,message.hwnd))&&IsDialogMessageW(detectorWindow,&message);
}
bool log_form(HWND parent,HFONT font,int dpi,const std::wstring& preview,uint64_t bytes,unsigned& capacity){
    LogDialog d;d.preview=preview;d.bytes=bytes;d.original=d.value=capacity;
    if(!modal(parent,font,dpi,d,tr(L"任务日志"),742,580))return false;capacity=d.value;return true;
}
bool adapter_form(HWND parent,HFONT font,int dpi,WakePreferences& prefs,const std::vector<Adapter>& adapters){
    AdapterDialog d;d.original=d.draft=prefs;d.adapters=adapters;
    if(!modal(parent,font,dpi,d,tr(L"发送网卡"),580,282))return false;prefs=d.draft;return true;
}
bool wake_preferences_form(HWND parent,HFONT font,int dpi,WakePreferences& prefs,Speed speed,size_t selected,size_t eligible,bool confirm){
    WakePreferencesDialog d;d.original=d.draft=prefs;d.speed=speed;d.count=selected;d.eligible=eligible;d.confirm=confirm;
    if(!modal(parent,font,dpi,d,confirm?tr(L"批量唤醒"):tr(L"分批设置"),580,445))return false;prefs=d.draft;return true;
}
bool detector_self_test(HWND parent,HFONT font,int dpi,const std::function<bool(uint16_t)>& sendWake){
    HWND detectWin=detector_form(parent,font,dpi,false);
    auto& detection=*reinterpret_cast<DetectorDialog*>(GetWindowLongPtrW(detectWin,GWLP_USERDATA));
    if(!IsWindowEnabled(parent)||detector_form(parent,font,dpi,false)!=detectWin){DestroyWindow(detectWin);return false;}
    uint16_t port=detection.begin(0,INADDR_LOOPBACK);SOCKET sendSocket=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if(sendSocket==INVALID_SOCKET){DestroyWindow(detectWin);return false;}
    sockaddr_in destination{};destination.sin_family=AF_INET;destination.sin_addr.s_addr=htonl(INADDR_LOOPBACK);destination.sin_port=htons(port);
    auto packet=magic(parse_mac("02:01:02:03:04:05"));bool detectOk=true;
    for(int i=0;i<2;++i)detectOk=detectOk&&sendto(sendSocket,reinterpret_cast<const char*>(packet.data()),102,0,reinterpret_cast<sockaddr*>(&destination),sizeof destination)==102;
    char badPacket='x';sendto(sendSocket,&badPacket,1,0,reinterpret_cast<sockaddr*>(&destination),sizeof destination);closesocket(sendSocket);
    detectOk=detectOk&&sendWake(port);
    auto deadline=GetTickCount64()+2000;while((detection.total<3||detection.ignored<1)&&GetTickCount64()<deadline){
        MSG m{};while(PeekMessageW(&m,nullptr,0,0,PM_REMOVE)){TranslateMessage(&m);DispatchMessageW(&m);}Sleep(1);
    }detection.render();
    wchar_t cell[64]{};LVITEMW item{};item.mask=LVIF_TEXT;item.iItem=0;item.iSubItem=2;item.pszText=cell;item.cchTextMax=64;
    detectOk=detectOk&&detection.total==3&&detection.duplicates==2&&detection.ignored==1&&detection.rows.size()==1&&ListView_GetItemCount(detection.list)==1&&ListView_GetItem(detection.list,&item)&&std::wstring(cell)==L"3";
    // Stop/restart with the same port, then close the modeless window and prove it released the bind.
    detection.end();detectOk=detectOk&&detection.listener.socket()==INVALID_SOCKET;
    detection.begin(port,INADDR_LOOPBACK);detectOk=detectOk&&detection.total==0;
    DestroyWindow(detectWin);if(detectorWindow||!detectOk||!IsWindowEnabled(parent))return false;
    PacketListener rebound;if(rebound.open(port,INADDR_LOOPBACK)!=port)return false;rebound.close();
    HWND reopened=detector_form(parent,font,dpi,false);DestroyWindow(reopened);return !detectorWindow;
}
bool forms_self_test(HWND parent,HFONT font,int dpi){
    // Create the actual native controls hidden; exercise draft and policy transitions without touching user data.
    LogDialog log;log.font=font;log.dpi=dpi;for(int i=0;i<1000;++i)log.preview+=std::wstring(80,L'x')+L"\r\n";log.preview+=L"fixture end";
    HWND logWin=CreateWindowExW(WS_EX_DLGMODALFRAME,formClass,L"log-test",WS_POPUP,0,0,742,580,parent,nullptr,GetModuleHandleW(nullptr),&log);if(!logWin)return false;
    bool logOk=!log.dirty()&&input(log.body)==log.preview&&(GetWindowLongPtrW(log.body,GWL_STYLE)&ES_READONLY);
    select(log.field,0);logOk=logOk&&log.dirty();log.save();logOk=logOk&&log.value==1;
    DestroyWindow(logWin);if(!logOk)return false;
    WakePreferencesDialog prefs;prefs.font=font;prefs.dpi=dpi;prefs.count=prefs.eligible=100;prefs.speed=Speed::normal;
    HWND prefWin=CreateWindowExW(WS_EX_DLGMODALFRAME,formClass,L"wake-options-test",WS_POPUP,0,0,580,445,parent,nullptr,GetModuleHandleW(nullptr),&prefs);if(!prefWin)return false;
    bool prefOk=!prefs.dirty()&&!IsWindowEnabled(prefs.batch)&&!IsWindowEnabled(prefs.seconds);
    SendMessageW(prefs.split,BM_CLICK,0,0);set(prefs.batch,L"10");set(prefs.seconds,L"30");SendMessageW(prefs.suppress,BM_CLICK,0,0);
    prefOk=prefOk&&IsWindowEnabled(prefs.batch)&&prefs.dirty()&&input(prefs.estimate).find(L"273")!=std::wstring::npos;
    set(prefs.batch,L"0");bool invalid=false;try{prefs.save();}catch(...){invalid=true;}prefOk=prefOk&&invalid;
    set(prefs.batch,L"10");prefs.save();prefOk=prefOk&&prefs.draft.split&&prefs.draft.batchSize==10&&prefs.draft.pauseSeconds==30&&prefs.draft.suppressPowerWarning;
    DestroyWindow(prefWin);if(!prefOk)return false;
    auto init=[&](Editor& e){e.font=font;e.dpi=dpi;return CreateWindowExW(WS_EX_DLGMODALFRAME,formClass,L"form-test",WS_POPUP|WS_CAPTION,0,0,590,510,parent,nullptr,GetModuleHandleW(nullptr),&e);};
    Device d;d.id=new_id();d.name="Original";d.mac="02:12:34:56:78:90";d.broadcast="192.168.1.255";d.unicast="192.168.1.2";
    Editor e;e.draft=d;HWND win=init(e);if(!win)return false;
    bool ok=!e.dirty();set(e.rows[fName].value,L"Changed");ok=ok&&e.dirty();set(e.rows[fName].value,L"Original");ok=ok&&!e.dirty();
    ok=ok&&input(e.rows[fDeviceIp].value)==L"192.168.1.2";set(e.rows[fDeviceIp].value,L"192.168.1.20");
    select(e.rows[fMode].value,1);ok=ok&&e.dirty();e.save();ok=ok&&e.draft.useUnicast&&e.draft.broadcast==d.broadcast&&e.draft.unicast==d.unicast&&e.draft.deviceIp=="192.168.1.20";DestroyWindow(win);
    if(!ok)return false;
    Catalog c;auto d2=d;d2.id=new_id();d2.name="Second";c.devices={d,d2};Editor b;b.bulk=true;b.count=2;b.batchCatalog=&c;b.batchTargets={1,0};win=init(b);if(!win)return false;
    ok=!b.dirty()&&!IsWindowEnabled(b.rows[fName].value);select(b.rows[fName].policy,1);b.sync();ok=ok&&IsWindowEnabled(b.rows[fName].value)&&b.dirty();
    set(b.rows[fName].value,L"Lab");select(b.style,1);tick(b.numbered,true);b.sync();set(b.start,L"7");set(b.digits,L"3");
    select(b.rows[fBroadcast].policy,2);b.sync();bool failed=false;try{b.save();}catch(...){failed=true;}ok=ok&&failed&&c.devices[0].name==d.name&&c.devices[1].name==d2.name;
    select(b.rows[fBroadcast].policy,0);b.sync();b.save();ok=ok&&c.devices[1].name=="Lab007Second"&&c.devices[0].name=="Lab008Original"&&c.devices[0].broadcast==d.broadcast;DestroyWindow(win);if(!ok)return false;
    Catalog scanCatalog;Device old=d;old.name="Existing";Device first=d2;first.name=first.unicast="192.168.1.20";first.deviceIp=first.unicast;Device last=first;last.id=new_id();last.mac="02:12:34:56:78:91";last.name=last.unicast="192.168.1.21";last.deviceIp=last.unicast;scanCatalog.devices={old,first,last};
    auto originalScan=encode_catalog(scanCatalog,true);Editor sr;sr.bulk=true;sr.scanRemarks=true;sr.count=2;sr.skipped=1;sr.batchCatalog=&scanCatalog;sr.batchTargets={2,1};win=init(sr);if(!win)return false;
    ok=!sr.dirty()&&!IsWindowEnabled(sr.rows[fName].value)&&!sr.rows[fBroadcast].value;sr.save();ok=ok&&encode_catalog(scanCatalog,true)==originalScan;
    select(sr.rows[fName].policy,1);sr.sync();set(sr.rows[fName].value,L"机房");tick(sr.numbered,true);sr.sync();set(sr.start,L"999999999");set(sr.digits,L"3");bool invalidScan=false;try{sr.save();}catch(...){invalidScan=true;}ok=ok&&invalidScan&&encode_catalog(scanCatalog,true)==originalScan;
    set(sr.start,L"7");sr.save();ok=ok&&scanCatalog.devices[0].name=="Existing"&&scanCatalog.devices[2].name=="机房007"&&scanCatalog.devices[1].name=="机房008"&&scanCatalog.devices[1].deviceIp==first.deviceIp&&scanCatalog.devices[1].unicast==first.unicast&&scanCatalog.devices[2].broadcast==last.broadcast;
    DestroyWindow(win);if(!ok)return false;
    TagDialog t;t.original=t.draft=c;t.target={1};t.font=font;t.dpi=dpi;win=CreateWindowExW(WS_EX_DLGMODALFRAME,formClass,L"tag-test",WS_POPUP,0,0,580,545,parent,nullptr,GetModuleHandleW(nullptr),&t);if(!win)return false;
    wchar_t cue[64]{};ok=!t.dirty()&&input(t.name).empty()&&SendMessageW(t.name,EM_GETCUEBANNER,reinterpret_cast<WPARAM>(cue),std::size(cue))&&std::wstring(cue)==tr(L"请输入标签");set(t.name,L"NewTag");SendMessageW(GetDlgItem(win,510),BM_CLICK,0,0);ok=ok&&t.dirty()&&t.draft.tags.size()==1&&t.draft.devices[0].tags.empty()&&t.draft.devices[1].tags.empty();SendMessageW(t.list,LB_SETCURSEL,0,0);t.event(513,0);
    ok=ok&&t.draft.devices[0].tags.empty()&&t.draft.devices[1].tags==std::vector<std::string>{"NewTag"};set(t.name,L"RenamedTag");t.event(511,0);ok=ok&&t.draft.devices[1].tags[0]=="RenamedTag";t.event(514,0);ok=ok&&t.draft.devices[1].tags.empty();
    set(t.name,L"CombinedTag");SendMessageW(GetDlgItem(win,515),BM_CLICK,0,0);ok=ok&&t.focused()=="CombinedTag"&&t.draft.devices[0].tags.empty()&&t.draft.devices[1].tags==std::vector<std::string>{"CombinedTag"};
    auto unchanged=encode_catalog(t.draft,true);t.draft.devices[0].tags.resize(256,"Full");for(size_t i=0;i<256;++i)t.draft.devices[0].tags[i]="Full"+std::to_string(i);
    t.target={1,0};set(t.name,L"RejectedTag");bool rejected=false;try{t.event(515,0);}catch(...){rejected=true;}ok=ok&&rejected&&std::find(t.draft.tags.begin(),t.draft.tags.end(),"RejectedTag")==t.draft.tags.end()&&t.draft.devices[1].tags==std::vector<std::string>{"CombinedTag"};
    t.draft.devices[0].tags.clear();ok=ok&&encode_catalog(t.draft,true)==unchanged;t.target={1};t.save();
    auto saved=decode_catalog(encode_catalog(t.draft,true),true);ok=ok&&saved.devices[1].tags==std::vector<std::string>{"CombinedTag"};DestroyWindow(win);
    TagDialog empty;empty.original=empty.draft=c;empty.font=font;empty.dpi=dpi;win=CreateWindowExW(WS_EX_DLGMODALFRAME,formClass,L"tag-empty-test",WS_POPUP,0,0,580,545,parent,nullptr,GetModuleHandleW(nullptr),&empty);if(!win)return false;
    ok=ok&&!IsWindowEnabled(GetDlgItem(win,515))&&!IsWindowEnabled(GetDlgItem(win,513))&&!IsWindowEnabled(GetDlgItem(win,514))&&IsWindowEnabled(GetDlgItem(win,510));DestroyWindow(win);return ok;
}

namespace {
enum ScheduleControl { planList=600,planAdd,planEdit,planDelete,planRefresh,planNotify,planName,planDate,planClock,planRepeat,planSpeed,planEnabled,planWakePc,planReplace,planBatch,planAdapter,planRepair };
std::wstring plan_repeat(Repeat r){return r==Repeat::daily?tr(L"每天"):r==Repeat::weekly?tr(L"每周（所选星期）"):tr(L"单次");}
std::wstring plan_status(const WakePlan& p,bool taskIdle){
    if(p.lastResult=="running")return taskIdle?tr(L"结果未确认（不补发）"):tr(L"已开始 · 尚无结束记录");
    if(p.lastResult=="busy")return tr(L"互锁跳过（不补发）");
    if(p.lastResult=="done"||p.lastResult=="failed")return (p.lastResult=="done"?tr(L"已完成"):tr(L"执行异常"))+std::wstring(tr(L" · 已提交 "))+number(p.sent)+tr(L" · 失败 ")+number(p.failed)+tr(L" · 跳过 ")+number(p.skipped)+(p.logFailed?tr(L" · 日志写入失败"):L"");
    return tr(L"尚未执行");
}
std::string default_plan_time(){
    SYSTEMTIME now{};GetLocalTime(&now);now.wSecond=now.wMilliseconds=0;FILETIME f{};SystemTimeToFileTime(&now,&f);
    ULARGE_INTEGER u{};u.LowPart=f.dwLowDateTime;u.HighPart=f.dwHighDateTime;u.QuadPart+=120ull*10000000;
    f.dwLowDateTime=u.LowPart;f.dwHighDateTime=u.HighPart;FileTimeToSystemTime(&f,&now);return plan_time(now);
}
struct PlanEditor:Dialog {
    WakePlan draft;std::vector<std::string> current;bool adding=false;
    HWND name=nullptr,date=nullptr,clock=nullptr,repeat=nullptr,tier=nullptr,enabled=nullptr,wakePc=nullptr,replace=nullptr,summary=nullptr;
    std::wstring initial;WakePreferences initialPrefs;
    std::string time_value()const{
        SYSTEMTIME d{},t{};if(DateTime_GetSystemtime(date,&d)!=GDT_VALID||DateTime_GetSystemtime(clock,&t)!=GDT_VALID)throw std::runtime_error("请选择有效日期和时间");
        d.wHour=t.wHour;d.wMinute=t.wMinute;d.wSecond=d.wMilliseconds=0;return plan_time(d);
    }
    size_t target_count()const{return replace&&tick(replace)?current.size():draft.devices.size();}
    void update_summary(){set(summary,tr(L"计划设备 ")+number(target_count())+tr(L" 台 · ")+(draft.preferences.split?tr(L"每批 ")+number(draft.preferences.batchSize)+tr(L" 台，间隔 ")+number(draft.preferences.pauseSeconds)+tr(L" 秒"):tr(L"连续唤醒"))+L" · "+(draft.preferences.sourceIp.empty()?tr(L"自动网卡"):wide(draft.preferences.sourceIp)));}
    std::wstring fingerprint()const{
        try{return input(name)+L"|"+wide(time_value())+L"|"+std::to_wstring(selected(repeat))+L"|"+std::to_wstring(selected(tier))+L"|"+std::to_wstring(tick(enabled))+std::to_wstring(tick(wakePc))+std::to_wstring(replace&&tick(replace));}catch(...){return L"invalid";}
    }
    void create()override{
        label(tr(L"计划名称"),18,16,98);name=text(wide(draft.name),planName,120,16,436,128);
        label(tr(L"执行日期"),18,60,98);date=widget(DATETIMEPICK_CLASSW,L"",WS_TABSTOP|DTS_SHORTDATEFORMAT,planDate,120,60,220,35);
        clock=widget(DATETIMEPICK_CLASSW,L"",WS_TABSTOP|DTS_TIMEFORMAT,planClock,356,60,200,35);
        DateTime_SetFormat(date,L"yyyy-MM-dd");DateTime_SetFormat(clock,L"HH:mm");SYSTEMTIME time{};if(!parse_plan_time(draft.start,time))throw std::runtime_error("定时时间无效");
        DateTime_SetSystemtime(date,GDT_VALID,&time);DateTime_SetSystemtime(clock,GDT_VALID,&time);
        label(tr(L"重复方式"),18,104,98);repeat=combo(planRepeat,120,104,220,{tr(L"单次"),tr(L"每天"),tr(L"每周（所选星期）")},static_cast<int>(draft.repeat));
        label(tr(L"性能档位"),18,148,98);tier=combo(planSpeed,120,148,220,{tr(L"低性能"),tr(L"默认（自动）"),tr(L"高性能")},static_cast<int>(draft.speed));
        enabled=button(tr(L"启用计划"),planEnabled,18,194,150,36,BS_AUTOCHECKBOX);tick(enabled,draft.enabled);
        wakePc=button(tr(L"允许系统尝试唤醒本电脑"),planWakePc,180,194,376,36,BS_AUTOCHECKBOX);tick(wakePc,draft.wakeComputer);
        if(!adding){replace=button((tr(L"改用当前选中的 ")+number(current.size())+tr(L" 台 UDP 设备")).c_str(),planReplace,18,236,538,34,BS_AUTOCHECKBOX);EnableWindow(replace,!current.empty());}
        summary=label(L"",18,278,538);update_summary();
        button(tr(L"分批设置"),planBatch,18,320,126);button(tr(L"发送网卡"),planAdapter,156,320,126);
        widget(L"STATIC",tr(L"当前用户须保持登录；关机、断电或错过时间不会补发。设备参数以执行时的有效配置为准；已删除、停用设备跳过。"),0,0,18,364,538,60);
        actions(438,336);initial=fingerprint();initialPrefs=draft.preferences;
    }
    bool dirty()const override{return fingerprint()!=initial||!(draft.preferences==initialPrefs);}
    void event(int id,int)override{
        if(id==planReplace)update_summary();
        else if(id==planBatch){auto prefs=draft.preferences;auto count=target_count();int choice=selected(tier);if(wake_preferences_form(w,font,dpi,prefs,static_cast<Speed>(choice),count,count,false)){draft.preferences=prefs;update_summary();}}
        else if(id==planAdapter){auto prefs=draft.preferences;if(adapter_form(w,font,dpi,prefs,adapters())){draft.preferences=prefs;update_summary();}}
    }
    void save()override{
        auto next=draft;next.name=utf8(input(name));next.start=time_value();next.repeat=static_cast<Repeat>(selected(repeat));next.speed=static_cast<Speed>(selected(tier));next.enabled=tick(enabled);next.wakeComputer=tick(wakePc);
        if(replace&&tick(replace))next.devices=current;
        SYSTEMTIME now{};GetLocalTime(&now);if(next.enabled&&(adding||next.repeat==Repeat::once)&&next.start<=plan_time(now))throw std::runtime_error("请设置未来的时间（至少下一分钟）");
        if(estimated_wake_ms(next.devices.size(),next.speed,next.preferences)>23ull*60*60*1000)throw std::runtime_error("预计执行超过23小时，请缩短分批等待或减少设备");
        next.revision=new_id();validate_plan(next);draft=std::move(next);
    }
};
struct ScheduleDialog:Dialog {
    std::wstring store;std::vector<std::string> current;WakePreferences prefs;Speed speed=Speed::normal;
    ScheduleBook book;bool taskIdle=false;HWND list=nullptr,detail=nullptr,notify=nullptr;
    int selected_plan()const{return static_cast<int>(SendMessageW(list,LB_GETCURSEL,0,0));}
    void update_detail(){
        int i=selected_plan();bool valid=i>=0&&static_cast<size_t>(i)<book.plans.size();
        EnableWindow(GetDlgItem(w,planEdit),valid);EnableWindow(GetDlgItem(w,planDelete),valid);EnableWindow(GetDlgItem(w,planRepair),FALSE);
        if(!valid){set(detail,tr(L"选择计划以查看上次结果和系统登记状态。"));return;}
        const auto& p=book.plans[static_cast<size_t>(i)];std::wstring state;
        try{bool registered=registered_plan(store,p);state=registered?tr(L"系统任务已登记"):tr(L"系统任务缺失或设置不一致，可修复登记");EnableWindow(GetDlgItem(w,planRepair),!registered);}
        catch(...){state=tr(L"无法查询系统任务，原计划未改动");}
        set(detail,p.lastSlot.empty()?plan_status(p,taskIdle)+L" · "+state:wide(p.lastSlot)+L" · "+plan_status(p,taskIdle)+L"\r\n"+state);
    }
    void refresh(const std::string& selectId={}){
        book=load_schedules_for_view(store,taskIdle);SendMessageW(list,LB_RESETCONTENT,0,0);int index=-1;
        for(size_t i=0;i<book.plans.size();++i){
            const auto& p=book.plans[i];auto line=(p.enabled?tr(L"启用 · "):tr(L"停用 · "))+wide(p.name)+L"   "+wide(p.start.substr(0,16))+L"   "+plan_repeat(p.repeat)+L" · "+number(p.devices.size())+tr(L" 台");
            SendMessageW(list,LB_ADDSTRING,0,reinterpret_cast<LPARAM>(line.c_str()));if(p.id==selectId)index=static_cast<int>(i);
        }
        if(index<0&&!book.plans.empty())index=0;SendMessageW(list,LB_SETCURSEL,index,0);tick(notify,book.notify);update_detail();
    }
    void create()override{
        label((tr(L"本次已选 ")+number(current.size())+tr(L" 台有效 UDP 设备 · 支持单次、每日、每周")).c_str(),18,14,696);
        list=widget(L"LISTBOX",L"",LBS_NOTIFY|LBS_NOINTEGRALHEIGHT|WS_VSCROLL|WS_TABSTOP,planList,18,56,696,228,WS_EX_CLIENTEDGE);
        button(tr(L"新增定时唤醒任务"),planAdd,18,296,194);button(tr(L"编辑计划"),planEdit,222,296,112);button(tr(L"删除计划"),planDelete,344,296,112);button(tr(L"刷新列表"),planRefresh,466,296,112);button(tr(L"修复登记"),planRepair,588,296,126);
        detail=widget(L"STATIC",L"",0,0,18,344,696,62);
        notify=button(tr(L"定时完成提醒（Win10/11 系统通知）"),planNotify,18,414,540,36,BS_AUTOCHECKBOX);
        label(tr(L"关闭主窗口不影响定时；执行结束自动退出。通知关闭时只记录结果。"),18,456,696);
        button(tr(L"关闭"),formCancel,604,500,110,38);refresh();
    }
    bool dirty()const override{return false;}
    void save()override{}
    void event(int id,int code)override{
        if(id==planList&&code==LBN_SELCHANGE){update_detail();return;}
        if(id==planRefresh){refresh();return;}
        if(id==planNotify){
            bool value=tick(notify);
            try{
                if(value){
                    if(MessageBoxW(w,tr(L"启用后将创建本用户的开始菜单快捷方式，通知受系统设置控制。可以随时关闭，不影响定时任务。继续？"),tr(L"完成提醒"),MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)!=IDYES){tick(notify,book.notify);return;}
                    if(!enable_schedule_notifications(store))throw std::runtime_error("系统通知不可用或快捷方式无法创建，仍可使用定时及日志");
                }
                set_schedule_notify(store,value);refresh();
            }catch(...){tick(notify,book.notify);throw;}return;
        }
        int i=selected_plan();if(id!=planAdd&&(i<0||static_cast<size_t>(i)>=book.plans.size()))return;
        if(id==planRepair){const auto key=book.plans[static_cast<size_t>(i)].id;SYSTEMTIME now{};GetLocalTime(&now);
            repair_plan(store,key,now,[&](const WakePlan& p){register_plan(store,p);});refresh(key);return;}
        if(id==planDelete){
            const auto p=book.plans[static_cast<size_t>(i)];if(MessageBoxW(w,(tr(L"删除计划「")+wide(p.name)+tr(L"」？设备配置不受影响。")).c_str(),tr(L"删除定时计划"),MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)!=IDYES)return;
            remove_plan(store,p.id,[&](const WakePlan& value){unregister_plan(store,value);});refresh();return;
        }
        if(id!=planAdd&&id!=planEdit)return;
        PlanEditor editor;editor.current=current;editor.adding=id==planAdd;
        if(editor.adding){if(current.empty())throw std::runtime_error("请先勾选需要定时唤醒的有效 UDP 设备");if(book.plans.size()>=maxPlans)throw std::runtime_error("定时任务最多32项");editor.draft.id=new_id();editor.draft.revision=new_id();editor.draft.name=utf8(tr(L"定时唤醒"));editor.draft.start=default_plan_time();editor.draft.devices=current;editor.draft.preferences=prefs;editor.draft.speed=speed;}
        else editor.draft=book.plans[static_cast<size_t>(i)];
        if(!modal(w,font,dpi,editor,editor.adding?tr(L"新增定时唤醒任务"):tr(L"编辑定时计划"),584,525))return;
        if(editor.draft.enabled&&editor.draft.devices.size()>30&&!editor.draft.preferences.split){
            if(MessageBoxW(w,tr(L"计划包含超过30台设备，集中启动可能造成电源冲击。建议启用分批设置。仍保存连续唤醒计划？"),tr(L"大批量定时唤醒"),MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)!=IDYES)return;
        }
        auto savedId=editor.draft.id;put_plan(store,editor.draft,[&](const WakePlan& p){register_plan(store,p);});refresh(savedId);
    }
};
}
void schedule_form(HWND parent,HFONT font,int dpi,const std::wstring& store,const std::vector<std::string>& devices,const WakePreferences& prefs,Speed speed){
    ScheduleDialog d;d.store=store;d.current=devices;d.prefs=prefs;d.speed=speed;modal(parent,font,dpi,d,tr(L"定时唤醒"),752,584);
}
bool schedule_forms_self_test(HWND parent,HFONT font,int dpi,const std::wstring& store){
    PlanEditor e;e.draft.id=new_id();e.draft.revision=new_id();e.draft.name="测试计划";e.draft.start=default_plan_time();e.draft.devices={new_id()};e.current=e.draft.devices;e.adding=true;
    auto win=create_form_window(parent,font,dpi,e,L"schedule-test",584,525);bool good=!e.dirty()&&e.target_count()==1;select(e.repeat,2);select(e.tier,0);e.save();good=good&&e.draft.repeat==Repeat::weekly&&e.draft.speed==Speed::low;DestroyWindow(win);
    ScheduleDialog d;d.store=store;d.current={};win=create_form_window(parent,font,dpi,d,L"schedule-list-test",752,584);
    good=good&&IsWindowEnabled(GetDlgItem(win,planAdd))&&input(GetDlgItem(win,planAdd))==tr(L"新增定时唤醒任务")&&!IsWindowEnabled(GetDlgItem(win,planEdit))&&!IsWindowEnabled(GetDlgItem(win,planRepair))&&!tick(d.notify);
    bool rejected=false;try{d.event(planAdd,BN_CLICKED);}catch(const std::runtime_error& e){rejected=ws(e)==tr(L"请先勾选需要定时唤醒的有效 UDP 设备");}
    good=good&&rejected&&load_schedules(store).plans.empty();DestroyWindow(win);return good;
}
bool tags_form(HWND parent,HFONT font,int dpi,Catalog& c,const std::vector<size_t>& target){TagDialog d;d.original=d.draft=c;d.target=target;if(!modal(parent,font,dpi,d,tr(L"标签管理"),580,545)||!d.dirty())return false;c=std::move(d.draft);return true;}
}
