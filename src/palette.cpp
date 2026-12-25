#include "palette.hpp"
#include <VersionHelpers.h>
#include <uxtheme.h>
#include <windowsx.h>
#include <algorithm>
#include <array>
#include <string>

namespace cwui {
namespace {
struct Palette {
    bool dark=false,modern=false;
    std::array<HBRUSH,8> brushes{};
    ~Palette(){for(auto b:brushes)if(b)DeleteObject(b);}
    void reset(){for(auto& b:brushes){if(b)DeleteObject(b);b=nullptr;}}
} p;
constexpr std::array<int,8> brushIds{COLOR_WINDOW,COLOR_BTNFACE,COLOR_MENU,COLOR_HIGHLIGHT,COLOR_3DFACE,COLOR_3DSHADOW,COLOR_GRAYTEXT,COLOR_WINDOWTEXT};
bool high_contrast(){HIGHCONTRASTW hc{sizeof hc};return SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof hc,&hc,0)&&(hc.dwFlags&HCF_HIGHCONTRASTON);}
bool system_dark(){
    if(!IsWindows10OrGreater())return false;
    DWORD light=1,size=sizeof light;
    auto rc=RegGetValueW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",L"AppsUseLightTheme",RRF_RT_REG_DWORD,nullptr,&light,&size);
    return rc==ERROR_SUCCESS&&light==0;
}
int dpi(HWND h){HDC dc=GetDC(h);int d=dc?GetDeviceCaps(dc,LOGPIXELSX):96;if(dc)ReleaseDC(h,dc);return d;}
COLORREF mix(COLORREF a,COLORREF b,int f){return RGB((GetRValue(a)*(100-f)+GetRValue(b)*f)/100,(GetGValue(a)*(100-f)+GetGValue(b)*f)/100,(GetBValue(a)*(100-f)+GetBValue(b)*f)/100);}
bool class_is(HWND h,const wchar_t* name){wchar_t type[64]{};GetClassNameW(h,type,64);return _wcsicmp(type,name)==0;}
void title_theme(HWND w){
    if(!IsWindows10OrGreater())return;
    wchar_t system[MAX_PATH]{};auto length=GetSystemDirectoryW(system,MAX_PATH);if(!length||length>=MAX_PATH)return;
    if(HMODULE dll=LoadLibraryW((std::wstring(system)+L"\\dwmapi.dll").c_str())){
        using Fn=HRESULT(WINAPI*)(HWND,DWORD,LPCVOID,DWORD);
        auto proc=reinterpret_cast<Fn>(GetProcAddress(dll,"DwmSetWindowAttribute"));
        BOOL dark=p.dark;if(proc)proc(w,20,&dark,sizeof dark);FreeLibrary(dll);
    }
}
std::wstring caption(HWND w){auto len=GetWindowTextLengthW(w);std::wstring s(static_cast<size_t>(len)+1,L'\0');GetWindowTextW(w,s.data(),len+1);s.resize(len);return s;}
constexpr wchar_t roleProperty[]=L"CandyWake.ButtonRole";
void glyph(HDC dc,RECT box,int role,COLORREF color,int d){
    int stroke=std::max(1,MulDiv(2,d,96)),r=std::min(box.right-box.left,box.bottom-box.top)/2-2;
    if(r<2)return;int x=(box.left+box.right)/2,y=(box.top+box.bottom)/2;
    HPEN pen=CreatePen(PS_SOLID,stroke,color);if(!pen)return;auto old=SelectObject(dc,pen);auto brush=SelectObject(dc,GetStockObject(NULL_BRUSH));
    if(role==1){int direction=SetArcDirection(dc,AD_COUNTERCLOCKWISE),gap=std::max(1,3*r/4);Arc(dc,x-r,y-r,x+r+1,y+r+1,x-gap,y-r,x+gap,y-r);if(direction)SetArcDirection(dc,direction);MoveToEx(dc,x,y-r-1,nullptr);LineTo(dc,x,y);}
    else{Ellipse(dc,x-r,y-r,x+r+1,y+r+1);MoveToEx(dc,x,y-r/2,nullptr);LineTo(dc,x,y);LineTo(dc,x+r/2,y);}
    SelectObject(dc,brush);SelectObject(dc,old);DeleteObject(pen);
}
void paint_button(HWND h,HDC dc,bool hover){
    RECT r{};GetClientRect(h,&r);FillRect(dc,&r,ui_brush(COLOR_BTNFACE));
    int d=dpi(h);auto scale=[&](int n){return MulDiv(n,d,96);};
    bool enabled=IsWindowEnabled(h)!=FALSE;auto state=SendMessageW(h,BM_GETSTATE,0,0);
    bool pressed=(state&BST_PUSHED)!=0;auto style=GetWindowLongPtrW(h,GWL_STYLE)&BS_TYPEMASK;
    int role=static_cast<int>(reinterpret_cast<INT_PTR>(GetPropW(h,roleProperty)));
    COLORREF text=ui_color(enabled?COLOR_BTNTEXT:COLOR_GRAYTEXT);
    auto label=caption(h);auto font=reinterpret_cast<HFONT>(SendMessageW(h,WM_GETFONT,0,0));int saved=SaveDC(dc);
    if(font)SelectObject(dc,font);
    SetBkMode(dc,TRANSPARENT);
    if(style==BS_AUTOCHECKBOX||style==BS_CHECKBOX){
        int box=scale(19);RECT check{r.left+scale(4),(r.bottom-box)/2,r.left+scale(4)+box,(r.bottom+box)/2};
        DrawFrameControl(dc,&check,DFC_BUTTON,DFCS_BUTTONCHECK|((state&BST_CHECKED)?DFCS_CHECKED:0)|(enabled?0:DFCS_INACTIVE));
        r.left=check.right+scale(6);SetTextColor(dc,text);DrawTextW(dc,label.c_str(),-1,&r,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);
    }else{
        COLORREF bg=role==1&&enabled?RGB(36,104,207):p.dark?RGB(48,50,55):RGB(252,252,253);
        COLORREF border=role==1&&enabled?bg:role==2&&enabled?RGB(63,115,195):p.dark?RGB(82,84,92):RGB(211,215,222);
        if(role==1&&enabled)text=RGB(255,255,255);
        if(!enabled)bg=mix(bg,ui_color(COLOR_BTNFACE),50);
        else if(pressed)bg=mix(bg,p.dark?RGB(255,255,255):RGB(0,0,0),16);
        else if(hover)bg=mix(bg,p.dark?RGB(255,255,255):RGB(0,0,0),8);
        if(style==BS_DEFPUSHBUTTON&&enabled&&role==0)border=RGB(55,114,210);
        HBRUSH fill=CreateSolidBrush(bg);HPEN pen=CreatePen(PS_SOLID,1,border);
        if(fill&&pen){auto ob=SelectObject(dc,fill);auto op=SelectObject(dc,pen);int radius=role?std::max(4L,r.bottom-4):scale(12);
            RoundRect(dc,r.left+1,r.top+1,r.right-1,r.bottom-1,radius,radius);SelectObject(dc,op);SelectObject(dc,ob);}
        if(fill)DeleteObject(fill);if(pen)DeleteObject(pen);
        RECT content=r;InflateRect(&content,-scale(6),-scale(3));SetTextColor(dc,text);
        if(role){SIZE sz{};GetTextExtentPoint32W(dc,label.c_str(),static_cast<int>(label.size()),&sz);int icon=scale(19),gap=scale(5);
            int left=std::max(content.left,(content.left+content.right-static_cast<int>(sz.cx)-icon-gap)/2);
            RECT box{left,(r.bottom-icon)/2,left+icon,(r.bottom+icon)/2};glyph(dc,box,role,text,d);content.left=box.right+gap;
            DrawTextW(dc,label.c_str(),-1,&content,DT_SINGLELINE|DT_VCENTER|DT_NOPREFIX|DT_END_ELLIPSIS);
        }else DrawTextW(dc,label.c_str(),-1,&content,DT_CENTER|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX);
    }
    if(GetFocus()==h&&!(SendMessageW(h,WM_QUERYUISTATE,0,0)&UISF_HIDEFOCUS)){RECT f{};GetClientRect(h,&f);InflateRect(&f,-scale(4),-scale(4));DrawFocusRect(dc,&f);}
    if(saved)RestoreDC(dc,saved);
}
LRESULT CALLBACK button_proc(HWND h,UINT msg,WPARAM wp,LPARAM lp,UINT_PTR id,DWORD_PTR hover){
    const bool painted=p.modern||p.dark;
    if(painted){
        if(msg==WM_PAINT){PAINTSTRUCT ps{};HDC dc=BeginPaint(h,&ps);if(dc)paint_button(h,dc,hover!=0);EndPaint(h,&ps);return 0;}
        if(msg==WM_PRINTCLIENT){paint_button(h,reinterpret_cast<HDC>(wp),hover!=0);return 0;}
        if(msg==WM_ERASEBKGND)return 1;
        if(msg==WM_MOUSEMOVE&&!hover){TRACKMOUSEEVENT t{sizeof t,TME_LEAVE,h,0};TrackMouseEvent(&t);SetWindowSubclass(h,button_proc,id,1);InvalidateRect(h,nullptr,FALSE);}
        if(msg==WM_MOUSELEAVE){SetWindowSubclass(h,button_proc,id,0);InvalidateRect(h,nullptr,FALSE);}
    }
    auto result=DefSubclassProc(h,msg,wp,lp);
    if(painted&&(msg==WM_SETTEXT||msg==WM_ENABLE||msg==BM_SETSTATE||msg==BM_SETCHECK||msg==WM_LBUTTONUP||msg==WM_LBUTTONDOWN||msg==WM_KEYUP||msg==WM_KEYDOWN||msg==WM_SETFOCUS||msg==WM_KILLFOCUS||msg==WM_UPDATEUISTATE))InvalidateRect(h,nullptr,FALSE);
    if(msg==WM_NCDESTROY){RemovePropW(h,roleProperty);RemoveWindowSubclass(h,button_proc,id);}
    return result;
}
}
void refresh_palette(cw::Theme theme){
    bool hc=high_contrast();bool dark=!hc&&(theme==cw::Theme::dark||(theme==cw::Theme::automatic&&system_dark()));
    p.modern=!hc&&IsWindows10OrGreater();if(dark!=p.dark){p.reset();p.dark=dark;}
}
bool dark_palette(){return p.dark;}
bool modern_palette(){return p.modern;}
COLORREF ui_color(int i){
    if(!p.dark)return GetSysColor(i);
    switch(i){
    case COLOR_WINDOW:return RGB(30,31,35);
    case COLOR_BTNFACE:case COLOR_MENU:return RGB(39,41,46);
    case COLOR_3DSHADOW:return RGB(75,78,86);
    case COLOR_HIGHLIGHT:return RGB(40,91,154);
    case COLOR_HIGHLIGHTTEXT:return RGB(255,255,255);
    case COLOR_GRAYTEXT:return RGB(159,161,170);
    case COLOR_WINDOWTEXT:case COLOR_BTNTEXT:case COLOR_MENUTEXT:return RGB(237,239,244);
    default:return GetSysColor(i);
    }
}
HBRUSH ui_brush(int i){
    if(!p.dark)return GetSysColorBrush(i);
    auto it=std::find(brushIds.begin(),brushIds.end(),i);if(it==brushIds.end())return GetSysColorBrush(i);
    auto index=static_cast<size_t>(it-brushIds.begin());if(!p.brushes[index])p.brushes[index]=CreateSolidBrush(ui_color(i));
    return p.brushes[index]?p.brushes[index]:GetSysColorBrush(i);
}
void install_button_style(HWND h){
    if(!class_is(h,L"BUTTON"))return;
    auto style=GetWindowLongPtrW(h,GWL_STYLE)&BS_TYPEMASK;
    if(style==BS_PUSHBUTTON||style==BS_DEFPUSHBUTTON||style==BS_AUTOCHECKBOX||style==BS_CHECKBOX)SetWindowSubclass(h,button_proc,97,0);
}
void set_button_role(HWND h,int role){SetPropW(h,roleProperty,reinterpret_cast<HANDLE>(static_cast<INT_PTR>(role)));InvalidateRect(h,nullptr,FALSE);}
void style_native_control(HWND h){
    if(class_is(h,WC_LISTVIEWW)){
        ListView_SetBkColor(h,ui_color(COLOR_WINDOW));ListView_SetTextBkColor(h,ui_color(COLOR_WINDOW));ListView_SetTextColor(h,ui_color(COLOR_WINDOWTEXT));
        HWND header=ListView_GetHeader(h);if(header)SetWindowTheme(header,p.dark?L"":nullptr,p.dark?L"":nullptr);
    }else if(class_is(h,L"COMBOBOX")||class_is(h,L"EDIT")||class_is(h,L"LISTBOX")){
        SetWindowTheme(h,p.dark?L"":nullptr,p.dark?L"":nullptr);
    }else if(class_is(h,DATETIMEPICK_CLASSW)){
        DateTime_SetMonthCalColor(h,MCSC_BACKGROUND,ui_color(COLOR_WINDOW));DateTime_SetMonthCalColor(h,MCSC_MONTHBK,ui_color(COLOR_WINDOW));DateTime_SetMonthCalColor(h,MCSC_TEXT,ui_color(COLOR_WINDOWTEXT));
    }
}
namespace {
LRESULT CALLBACK detector_list_proc(HWND h,UINT message,WPARAM wp,LPARAM lp,UINT_PTR id,DWORD_PTR){
    if(message==WM_NOTIFY&&dark_palette()){
        auto* n=reinterpret_cast<NMHDR*>(lp);
        if(n&&n->hwndFrom==ListView_GetHeader(h)&&n->code==NM_CUSTOMDRAW){
            const auto& draw=*reinterpret_cast<NMCUSTOMDRAW*>(lp);
            if(draw.dwDrawStage==CDDS_PREPAINT)return CDRF_NOTIFYITEMDRAW;
            if(paint_dark_header(draw))return CDRF_SKIPDEFAULT;
        }
    }
    if(message==WM_NCDESTROY)RemoveWindowSubclass(h,detector_list_proc,id);
    return DefSubclassProc(h,message,wp,lp);
}
}
void set_detector_header_style(HWND h){SetWindowSubclass(h,detector_list_proc,98,0);}
void apply_palette(HWND w){
    title_theme(w);EnumChildWindows(w,[](HWND h,LPARAM)->BOOL{style_native_control(h);return TRUE;},0);
    RedrawWindow(w,nullptr,nullptr,RDW_INVALIDATE|RDW_ERASE|RDW_ALLCHILDREN);
}
bool palette_message(HWND w,UINT msg,WPARAM wp,LPARAM lp,LRESULT& result){
    if(msg==WM_ERASEBKGND&&p.dark){RECT r{};GetClientRect(w,&r);FillRect(reinterpret_cast<HDC>(wp),&r,ui_brush(COLOR_BTNFACE));result=1;return true;}
    if(p.dark&&(msg==WM_CTLCOLORSTATIC||msg==WM_CTLCOLOREDIT||msg==WM_CTLCOLORLISTBOX||msg==WM_CTLCOLORBTN||msg==WM_CTLCOLORDLG)){
        HWND h=reinterpret_cast<HWND>(lp);HDC dc=reinterpret_cast<HDC>(wp);
        int bg=msg==WM_CTLCOLOREDIT||msg==WM_CTLCOLORLISTBOX||class_is(h,L"EDIT")?COLOR_WINDOW:COLOR_BTNFACE;
        SetTextColor(dc,ui_color(IsWindowEnabled(h)?COLOR_WINDOWTEXT:COLOR_GRAYTEXT));SetBkColor(dc,ui_color(bg));result=reinterpret_cast<LRESULT>(ui_brush(bg));return true;
    }return false;
}
bool paint_dark_header(const NMCUSTOMDRAW& d){
    if(!p.dark||d.dwDrawStage!=CDDS_ITEMPREPAINT)return false;
    HWND h=d.hdr.hwndFrom;RECT r=d.rc;int saved=SaveDC(d.hdc);if(!saved)return false;
    FillRect(d.hdc,&r,ui_brush((d.uItemState&CDIS_HOT)?COLOR_HIGHLIGHT:COLOR_BTNFACE));
    wchar_t text[256]{};HDITEMW item{};item.mask=HDI_TEXT|HDI_FORMAT|HDI_IMAGE;item.pszText=text;item.cchTextMax=256;
    if(Header_GetItem(h,static_cast<int>(d.dwItemSpec),&item)){
        int margin=MulDiv(5,dpi(h),96);r.left+=margin;r.right-=margin;
        if(item.fmt&HDF_IMAGE){auto images=Header_GetImageList(h);int iw=0,ih=0;if(images&&ImageList_GetIconSize(images,&iw,&ih)){r.right-=iw+margin;ImageList_Draw(images,item.iImage,d.hdc,r.right+margin,(r.top+r.bottom-ih)/2,ILD_TRANSPARENT);}}
        if(auto font=SendMessageW(h,WM_GETFONT,0,0))SelectObject(d.hdc,reinterpret_cast<HFONT>(font));
        SetTextColor(d.hdc,ui_color(COLOR_WINDOWTEXT));SetBkMode(d.hdc,TRANSPARENT);DrawTextW(d.hdc,text,-1,&r,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);
    }
    RECT line{d.rc.right-1,d.rc.top,d.rc.right,d.rc.bottom};FillRect(d.hdc,&line,ui_brush(COLOR_3DSHADOW));RestoreDC(d.hdc,saved);return true;
}
}
