#pragma once
#include <string>
#include <string_view>
#include <windows.h>

namespace cw {
enum class Language { automatic, simplified, traditional, english };
enum class Theme { automatic, light, dark };
struct DisplayPreferences {
    Language language=Language::automatic;
    Theme theme=Theme::automatic;
    bool operator==(const DisplayPreferences& other) const {return language==other.language&&theme==other.theme;}
};
DisplayPreferences decode_display(const std::string&);
std::string encode_display(DisplayPreferences);
std::wstring display_path(const std::wstring&);
DisplayPreferences load_display(const std::wstring&) noexcept;
void save_display(const std::wstring&,DisplayPreferences);
Language system_language(LANGID id) noexcept;
void set_language(Language) noexcept;
Language current_language() noexcept;
const wchar_t* tr(const wchar_t*) noexcept;
std::wstring translate_error(const std::wstring&);
}
