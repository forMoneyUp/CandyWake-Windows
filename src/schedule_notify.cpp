#include "schedule.hpp"
#include "locale.hpp"
#include <windows.ui.notifications.h>
#include <windows.data.xml.dom.h>
#include <roapi.h>
#include <winstring.h>
#include <wrl/client.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <propkey.h>
#include <propidl.h>
#include <VersionHelpers.h>
#include <cstring>
#include <cstdio>
namespace cw {
namespace {
using Microsoft::WRL::ComPtr;
namespace Notices=ABI::Windows::UI::Notifications;
namespace Xml=ABI::Windows::Data::Xml::Dom;
std::wstring app_id(const std::wstring& store){return L"CandyWake."+config_key(store);}
std::wstring shortcut_path(const std::wstring& store){
    wchar_t path[MAX_PATH]{};if(FAILED(SHGetFolderPathW(nullptr,CSIDL_PROGRAMS,nullptr,SHGFP_TYPE_CURRENT,path)))return {};
    return std::wstring(path)+L"\\CandyWake-"+config_key(store)+L".lnk";
}
struct ComApartment{
    HRESULT hr=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    ~ComApartment(){if(SUCCEEDED(hr))CoUninitialize();}
    explicit operator bool()const{return SUCCEEDED(hr)||hr==RPC_E_CHANGED_MODE;}
};
template<class Fn> Fn symbol(HMODULE module,const char* name){
    Fn result=nullptr;auto raw=GetProcAddress(module,name);static_assert(sizeof result==sizeof raw);std::memcpy(&result,&raw,sizeof result);return result;
}
struct Runtime{
    HMODULE module=nullptr;bool initialized=false;HRESULT result=E_FAIL;
    decltype(&RoInitialize) init=nullptr;decltype(&RoUninitialize) uninit=nullptr;
    decltype(&WindowsCreateString) make=nullptr;decltype(&WindowsDeleteString) destroy=nullptr;
    decltype(&RoGetActivationFactory) factory=nullptr;
    Runtime(){
        if(!IsWindows10OrGreater())return;
        wchar_t sys[MAX_PATH]{};auto n=GetSystemDirectoryW(sys,MAX_PATH);if(!n||n>=MAX_PATH)return;
        module=LoadLibraryW((std::wstring(sys)+L"\\combase.dll").c_str());if(!module)return;
        init=symbol<decltype(init)>(module,"RoInitialize");uninit=symbol<decltype(uninit)>(module,"RoUninitialize");make=symbol<decltype(make)>(module,"WindowsCreateString");destroy=symbol<decltype(destroy)>(module,"WindowsDeleteString");factory=symbol<decltype(factory)>(module,"RoGetActivationFactory");
        if(init&&uninit&&make&&destroy&&factory){result=init(RO_INIT_SINGLETHREADED);if(result==RPC_E_CHANGED_MODE)result=init(RO_INIT_MULTITHREADED);initialized=SUCCEEDED(result);}
    }
    ~Runtime(){if(initialized)uninit();if(module)FreeLibrary(module);}
};
struct HText{
    Runtime& runtime;HSTRING value=nullptr;bool ok=false;
    HText(Runtime& r,const std::wstring& text):runtime(r){ok=SUCCEEDED(r.make(text.c_str(),static_cast<UINT32>(text.size()),&value));}
    ~HText(){if(value)runtime.destroy(value);}
};
bool set_text(Runtime& r,Xml::IXmlNodeList* nodes,unsigned i,const std::wstring& text){
    HText value(r,text);ComPtr<Xml::IXmlNode> node;ComPtr<Xml::IXmlNodeSerializer> writer;
    return value.ok&&SUCCEEDED(nodes->Item(i,&node))&&node&&SUCCEEDED(node.As(&writer))&&SUCCEEDED(writer->put_InnerText(value.value));
}
}
bool enable_schedule_notifications(const std::wstring& store){
    if(!IsWindows10OrGreater())return false;ComApartment com;if(!com)return false;
    auto shortcut=shortcut_path(store);if(shortcut.empty())return false;
    ComPtr<IShellLinkW> link;ComPtr<IPersistFile> file;ComPtr<IPropertyStore> props;
    if(FAILED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&link)))||FAILED(link.As(&file))||FAILED(link.As(&props)))return false;
    const auto id=app_id(store);
    const auto attrs=GetFileAttributesW(shortcut.c_str());
    if(attrs!=INVALID_FILE_ATTRIBUTES){
        if(attrs&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))return false;
        if(FAILED(file->Load(shortcut.c_str(),STGM_READ)))return false;
        PROPVARIANT existing{};if(FAILED(props->GetValue(PKEY_AppUserModel_ID,&existing)))return false;
        bool ours=existing.vt==VT_LPWSTR&&existing.pwszVal&&id==existing.pwszVal;PropVariantClear(&existing);
        if(!ours)return false; // never overwrite an unrelated shortcut
    }else if(GetLastError()!=ERROR_FILE_NOT_FOUND&&GetLastError()!=ERROR_PATH_NOT_FOUND)return false;
    auto exe=executable_path();PROPVARIANT property{};property.vt=VT_LPWSTR;property.pwszVal=const_cast<wchar_t*>(id.c_str());
    bool saved=SUCCEEDED(link->SetPath(exe.c_str()))&&SUCCEEDED(link->SetArguments(L""))&&SUCCEEDED(link->SetWorkingDirectory(exe.substr(0,exe.find_last_of(L"\\/")).c_str()))&&SUCCEEDED(link->SetDescription(tr(L"糖心唤醒 · 可选定时任务通知")))&&SUCCEEDED(props->SetValue(PKEY_AppUserModel_ID,property))&&SUCCEEDED(props->Commit())&&SUCCEEDED(file->Save(shortcut.c_str(),TRUE));
    if(saved)SHChangeNotify(SHCNE_CREATE,SHCNF_PATHW|SHCNF_FLUSH,shortcut.c_str(),nullptr);return saved;
}
bool notify_schedule_result(const std::wstring& store,const WakePlan& p,bool display) noexcept{
    try{
        if(display)set_language(load_display(store).language);
        auto step=[&](HRESULT hr,const char* label){if(FAILED(hr)&&!display)std::fprintf(stderr,"notification %s: 0x%08lx\\n",label,static_cast<unsigned long>(hr));return SUCCEEDED(hr);};
        if(!IsWindows10OrGreater()||GetFileAttributesW(shortcut_path(store).c_str())==INVALID_FILE_ATTRIBUTES)return false;
        auto id=app_id(store);if(!step(SetCurrentProcessExplicitAppUserModelID(id.c_str()),"AppUserModelID"))return false;
        Runtime r;if(!r.initialized){step(r.result,"RoInitialize");return false;}
        ComPtr<Notices::IToastNotificationManagerStatics> mgr;HText managerClass(r,L"Windows.UI.Notifications.ToastNotificationManager");
        if(!managerClass.ok||!step(r.factory(managerClass.value,IID_PPV_ARGS(&mgr)),"manager factory"))return false;
        HText app(r,id);ComPtr<Notices::IToastNotifier> notifier;
        if(!app.ok||!step(mgr->CreateToastNotifierWithId(app.value,&notifier),"notifier"))return false;
        Notices::NotificationSetting setting{};auto settingHr=notifier->get_Setting(&setting);
        // A freshly installed desktop shortcut can have no settings entry yet.
        // Only submit via Windows' notification API (which enforces system policy); never use a custom popup.
        if(FAILED(settingHr)&&settingHr!=HRESULT_FROM_WIN32(ERROR_NOT_FOUND)){step(settingHr,"setting");return false;}
        if(SUCCEEDED(settingHr)&&setting!=Notices::NotificationSetting_Enabled)return false;
        ComPtr<Xml::IXmlDocument> doc;HText tag(r,L"text");ComPtr<Xml::IXmlNodeList> nodes;
        if(!tag.ok||!step(mgr->GetTemplateContent(Notices::ToastTemplateType_ToastText02,&doc),"template")||!step(doc->GetElementsByTagName(tag.value,&nodes),"XML tags"))return false;
        auto body=tr(L"已提交 ")+std::to_wstring(p.sent)+tr(L" 台 · 失败 ")+std::to_wstring(p.failed)+tr(L" 台 · 跳过 ")+std::to_wstring(p.skipped)+tr(L" 台（不代表已开机）");
        if(!set_text(r,nodes.Get(),0,p.lastResult=="done"?tr(L"糖心唤醒 · 定时任务已完成"):tr(L"糖心唤醒 · 定时任务异常"))||!set_text(r,nodes.Get(),1,body)){if(!display)std::fprintf(stderr,"notification XML text assignment failed\\n");return false;}
        HText cls(r,L"Windows.UI.Notifications.ToastNotification");ComPtr<Notices::IToastNotificationFactory> factory;ComPtr<Notices::IToastNotification> toast;
        if(!cls.ok||!step(r.factory(cls.value,IID_PPV_ARGS(&factory)),"toast factory")||!step(factory->CreateToastNotification(doc.Get(),&toast),"toast object"))return false;
        if(display)return step(notifier->Show(toast.Get()),"show");
        // Test a unique fixture identity without a banner; remove precisely its test entry.
        ComPtr<Notices::IToastNotification2> testToast;ComPtr<Notices::IToastNotificationManagerStatics2> historyManager;ComPtr<Notices::IToastNotificationHistory> history;
        HText testTag(r,L"probe"),testGroup(r,L"CandyWakeTest");
        if(!testTag.ok||!testGroup.ok||FAILED(toast.As(&testToast))||FAILED(mgr.As(&historyManager))||FAILED(historyManager->get_History(&history)))return false;
        if(FAILED(testToast->put_Tag(testTag.value))||FAILED(testToast->put_Group(testGroup.value))||FAILED(testToast->put_SuppressPopup(true)))return false;
        if(!step(notifier->Show(toast.Get()),"silent test show"))return false;
        return step(history->RemoveGroupedTagWithId(testTag.value,testGroup.value,app.value),"remove test history");
    }catch(...){return false;}
}
}
