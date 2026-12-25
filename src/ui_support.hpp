#pragma once
#include "catalog.hpp"
#include "schedule.hpp"
#include "locale.hpp"
#include "palette.hpp"
#include <commctrl.h>
#include <string>
#include <vector>
namespace cwui {
enum Id { manage=100, scanPage, deviceList, addDevice, editDevice, delDevice, selectAll, clearAll, invertSelection, wakeSelected, importFile, exportFile,
    searchEdit, speedBox, cancelTask, scanList, adaptersBox, cidrEdit, scanStart, scanAdd, scanSelect, scanClear, scanRefresh,
    groupList, newGroup, renameGroup, delGroup, moveGroup, tagsManage, pinSelected, sortBox, descending, optionsMenu, scanProgress, listLeft, listRight, wakeSettings, toolsMenu, scheduleWake,
    formSave=300,formCancel,tagList,tagInput,tagMode,tagAction };
constexpr wchar_t formClass[]=L"CandyWake.DeviceForm";
std::wstring ws(const std::exception&);
std::wstring number(size_t);
std::wstring input(HWND);
void set(HWND,const std::wstring&);
void alert(HWND,const std::wstring&);
HWND control(HWND,const wchar_t*,const wchar_t*,DWORD,int,HFONT,DWORD ex=0);
void limit(HWND,WPARAM);
void move(HWND,int,int,int,int);
int dpi_scale(int,int);
void add_column(HWND,int,const wchar_t*,int);
std::wstring path_for(HWND,bool,bool log=false);
bool same_file(const std::wstring&,const std::wstring&);
void register_forms(HINSTANCE);
bool edit_form(HWND,HFONT,int,cw::Device&,bool editing);
bool bulk_form(HWND,HFONT,int,cw::Catalog&,const std::vector<size_t>&,bool& changed);
bool scan_remarks_form(HWND,HFONT,int,cw::Catalog&,const std::vector<size_t>&,size_t skipped);
bool forms_self_test(HWND,HFONT,int);
bool text_form(HWND,HFONT,int,const std::wstring&,const std::wstring&,std::wstring&,const std::vector<std::string>& choices={},bool allowEmpty=false);
HWND detector_form(HWND,HFONT,int,bool show=true);
bool detector_message(MSG&);
bool detector_open();
void refresh_detector_palette();
bool detector_self_test(HWND,HFONT,int,const std::function<bool(uint16_t)>&);
bool log_form(HWND,HFONT,int,const std::wstring& preview,uint64_t bytes,unsigned& limit);
bool adapter_form(HWND,HFONT,int,cw::WakePreferences&,const std::vector<cw::Adapter>&);
bool wake_preferences_form(HWND,HFONT,int,cw::WakePreferences&,cw::Speed,size_t selected,size_t eligible,bool confirm);
void schedule_form(HWND,HFONT,int,const std::wstring&,const std::vector<std::string>&,const cw::WakePreferences&,cw::Speed);
bool schedule_forms_self_test(HWND,HFONT,int,const std::wstring&);
bool tags_form(HWND,HFONT,int,cw::Catalog&,const std::vector<size_t>&);
}
