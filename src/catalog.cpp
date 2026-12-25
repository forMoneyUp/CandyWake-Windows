#include "catalog.hpp"
#include <algorithm>
#include <stdexcept>
namespace cw {
namespace {
void need(bool b,const char* why){if(!b)throw std::runtime_error(why);}
std::vector<std::string>& labels(Catalog& c,LabelKind k){return k==LabelKind::group?c.groups:c.tags;}
bool contains(const std::vector<std::string>& v,const std::string& s){return std::find(v.begin(),v.end(),s)!=v.end();}
void append_unique(std::vector<std::string>& v,const std::string& s){if(!contains(v,s)){need(v.size()<maxLabels,"分组或标签数量超限");v.push_back(s);}}
std::set<size_t> indexes(const Catalog& c,const std::vector<size_t>& target){
    std::set<size_t> result;for(auto i:target)need(i<c.devices.size()&&result.insert(i).second,"操作范围已改变或重复");
    need(!result.empty(),"请选择设备");return result;
}
template<class T> void assign(T& v,const Edit<T>& e,const T& defaultValue){if(e.mode==Change::set)v=e.value;else if(e.mode==Change::clear)v=defaultValue;}
std::string num(int first,int width,size_t i){
    need(first>=0&&first<=999999999&&width>=1&&width<=12,"编号范围无效");
    uint64_t value=static_cast<uint64_t>(first)+i;need(value<=999999999,"编号超出范围");
    auto s=std::to_string(value);if(s.size()<static_cast<size_t>(width))s.insert(0,static_cast<size_t>(width)-s.size(),'0');return s;
}
}
void validate_label(const std::string& s){
    auto w=wide(s);need(!w.empty()&&w.size()<=128,"分组/标签名称需为1～128个字符");
    need(w.front()!=L' '&&w.back()!=L' ',"分组/标签首尾不能有空格");
    need(std::none_of(w.begin(),w.end(),[](wchar_t ch){return ch<32||ch==127;}),"分组/标签不能包含控制字符");
}
void normalize(Catalog& c){
    auto collect=[](std::vector<std::string>& v){std::set<std::string> names;std::vector<std::string> out;for(auto& s:v){validate_label(s);if(names.insert(s).second){need(out.size()<maxLabels,"分组或标签数量超限");out.push_back(s);}}v.swap(out);return names;};
    auto groups=collect(c.groups),tags=collect(c.tags);need(c.devices.size()<=maxDevices,"设备数量超限");
    auto add=[](std::set<std::string>& names,std::vector<std::string>& list,const std::string& value){if(names.insert(value).second){need(list.size()<maxLabels,"分组或标签数量超限");list.push_back(value);}};
    std::set<std::string> ids;
    for(auto& d:c.devices){
        validate(d);need(ids.insert(d.id).second,"重复设备编号");
        if(!d.group.empty()){validate_label(d.group);add(groups,c.groups,d.group);}
        std::set<std::string> own;std::vector<std::string> out;for(auto& t:d.tags){validate_label(t);if(own.insert(t).second){need(out.size()<256,"单台标签数量超限");out.push_back(t);}add(tags,c.tags,t);}d.tags.swap(out);
    }
    for(auto it=c.selected.begin();it!=c.selected.end();)if(!ids.count(*it))it=c.selected.erase(it);else ++it;
}
Merge merge_catalog(Catalog& c,const Catalog& source){
    auto next=c;auto incoming=source;normalize(incoming);
    for(const auto& d:incoming.devices)need(target_support(d)!=TargetSupport::invalid,"导入包含无效的生效 UDP 目标地址，未修改设备");
    auto m=merge_devices(next.devices,incoming.devices);
    for(const auto& s:incoming.groups)append_unique(next.groups,s);
    for(const auto& s:incoming.tags)append_unique(next.tags,s);
    // Selection never comes from transfer files.
    normalize(next);c=std::move(next);return m;
}
size_t extra_duplicate_macs(const Catalog& before,const Catalog& after){
    std::map<std::string,size_t> old,now;
    for(const auto& d:before.devices)++old[mac_text(parse_mac(d.mac))];
    for(const auto& d:after.devices)++now[mac_text(parse_mac(d.mac))];
    size_t count=0;for(const auto& p:now){size_t baseline=std::max<size_t>(1,old[p.first]);if(p.second>baseline)count+=p.second-baseline;}return count;
}
void add_label(Catalog& c,LabelKind k,const std::string& name){
    validate_label(name);auto& v=labels(c,k);need(!contains(v,name),"名称已存在");append_unique(v,name);
}
void rename_label(Catalog& c,LabelKind k,const std::string& old,const std::string& name){
    validate_label(name);auto& v=labels(c,k);auto it=std::find(v.begin(),v.end(),old);
    need(it!=v.end(),"分组或标签不存在");if(name==old)return;need(!contains(v,name),"名称已存在");
    *it=name;for(auto& d:c.devices){if(k==LabelKind::group){if(d.group==old)d.group=name;}else for(auto& t:d.tags)if(t==old)t=name;}
}
void remove_label(Catalog& c,LabelKind k,const std::string& old){
    auto& v=labels(c,k);auto it=std::find(v.begin(),v.end(),old);need(it!=v.end(),"分组或标签不存在");v.erase(it);
    for(auto& d:c.devices){if(k==LabelKind::group){if(d.group==old)d.group.clear();}else d.tags.erase(std::remove(d.tags.begin(),d.tags.end(),old),d.tags.end());}
}
void move_group(Catalog& c,const std::vector<size_t>& target,const std::string& group){
    auto indices=indexes(c,target);if(!group.empty())need(contains(c.groups,group),"分组不存在");
    for(auto i:indices)c.devices[i].group=group;
}
void change_tag(Catalog& c,const std::vector<size_t>& target,const std::string& label,bool add){
    auto indices=indexes(c,target);need(contains(c.tags,label),"标签不存在");
    if(add)for(auto i:indices){auto& tags=c.devices[i].tags;need(contains(tags,label)||tags.size()<256,"单台标签数量超限");}
    for(auto i:indices){auto& tags=c.devices[i].tags;auto it=std::find(tags.begin(),tags.end(),label);
        if(add&&it==tags.end())tags.push_back(label);else if(!add&&it!=tags.end())tags.erase(it);}
}
bool BatchEdit::networkChanged()const{return broadcast.mode!=Change::keep||unicast.mode!=Change::keep||port.mode!=Change::keep||useUnicast.mode!=Change::keep;}
bool BatchEdit::changed()const{return networkChanged()||name.mode!=Change::keep||enabled.mode!=Change::keep||group.mode!=Change::keep||tags.mode!=Change::keep;}
void apply_batch(Catalog& c,const std::vector<size_t>& target,const BatchEdit& e){
    indexes(c,target);if(!e.changed())return;
    Catalog next=c;
    for(size_t n=0;n<target.size();++n){
        auto& d=next.devices[target[n]];
        if(e.networkChanged())need(d.mode==1,"包含SSH设备；请仅选择UDP设备修改网络参数");
        if(e.name.mode==Change::clear)d.name.clear();
        else if(e.name.mode==Change::set){auto value=e.name.value+(e.numbered?num(e.start,e.width,n):"");
            if(e.style==NameStyle::replace)d.name=value;else if(e.style==NameStyle::prefix)d.name=value+d.name;else d.name+=value;}
        assign(d.broadcast,e.broadcast,std::string{});assign(d.unicast,e.unicast,std::string{});assign(d.port,e.port,9);assign(d.useUnicast,e.useUnicast,false);
        assign(d.enabled,e.enabled,true);assign(d.group,e.group,std::string{});assign(d.tags,e.tags,std::vector<std::string>{});
        if(e.networkChanged()){
            uint32_t ip=0;need(active_ipv4(d.address(),d.useUnicast,ip),"UDP地址无效：单播和广播不得互相回退");
        }
        validate(d);
    }
    normalize(next);c=std::move(next);
}
void pin(Catalog& c,const std::vector<size_t>& target){
    auto indices=indexes(c,target);bool unpin=std::all_of(indices.begin(),indices.end(),[&](size_t i){return c.devices[i].pinned;});
    if(unpin){for(auto i:indices)c.devices[i].pinned=false;return;}
    std::vector<Device> next;next.reserve(c.devices.size());
    for(auto i:target){auto d=std::move(c.devices[i]);d.pinned=true;next.push_back(std::move(d));}
    for(size_t i=0;i<c.devices.size();++i)if(!indices.count(i))next.push_back(std::move(c.devices[i]));
    c.devices.swap(next);
}
}
