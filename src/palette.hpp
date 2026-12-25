#pragma once
#include "locale.hpp"
#include <commctrl.h>
namespace cwui {
void refresh_palette(cw::Theme);
bool dark_palette();
bool modern_palette();
COLORREF ui_color(int index);
HBRUSH ui_brush(int index);
void style_native_control(HWND);
void apply_palette(HWND);
bool palette_message(HWND,UINT,WPARAM,LPARAM,LRESULT&);
void install_button_style(HWND);
void set_button_role(HWND,int); // 1: primary wake, 2: schedule
bool paint_dark_header(const NMCUSTOMDRAW&);
void set_detector_header_style(HWND);
}
