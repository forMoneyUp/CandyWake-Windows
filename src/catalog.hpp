#pragma once
#include "core.hpp"
#include <set>
namespace cw {
constexpr size_t maxLabels=4096;
enum class LabelKind{group,tag};
enum class Change{keep,set,clear};
template<class T>struct Edit{Change mode=Change::keep;T value{};};
enum class NameStyle{replace,prefix,suffix};
struct BatchEdit{
    Edit<std::string> name,broadcast,unicast,group;
    Edit<int> port;
    Edit<bool> useUnicast,enabled;
    Edit<std::vector<std::string>> tags;
    NameStyle style=NameStyle::replace;
    bool numbered=false;int start=1,width=3;
    bool changed() const;
    bool networkChanged() const;
};
struct Catalog{
    std::vector<Device> devices;
    std::vector<std::string> groups,tags;
    std::set<std::string> selected;
    WakePreferences wakePreferences;
};
void validate_label(const std::string&);
void normalize(Catalog&);
std::string encode_catalog(const Catalog&,bool includeSelection);
Catalog decode_catalog(const std::string&,bool includeSelection);
Merge merge_catalog(Catalog&,const Catalog&);
void save_catalog_file(const std::wstring&,const Catalog&,bool rotate=true);
void ensure_catalog_backup(const std::wstring&,const std::string& verified);
bool missing_catalog_with_backup(const std::wstring&);
Catalog restore_catalog_backup(const std::wstring&);
size_t extra_duplicate_macs(const Catalog& before,const Catalog& after);
void add_label(Catalog&,LabelKind,const std::string&);
void rename_label(Catalog&,LabelKind,const std::string&,const std::string&);
void remove_label(Catalog&,LabelKind,const std::string&);
void move_group(Catalog&,const std::vector<size_t>&,const std::string&);
void change_tag(Catalog&,const std::vector<size_t>&,const std::string&,bool add);
void apply_batch(Catalog&,const std::vector<size_t>&,const BatchEdit&);
void pin(Catalog&,const std::vector<size_t>&);
}
