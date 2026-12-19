export interface Palette {
  bg: ResourceColor;
  surface: ResourceColor;
  surface2: ResourceColor;
  fg: ResourceColor;
  muted: ResourceColor;
  primary: ResourceColor;
  primaryContainer: ResourceColor;
  onPrimary: ResourceColor;
  border: ResourceColor;
  error: ResourceColor;
  errorContainer: ResourceColor;
  onErrorContainer: ResourceColor;
  placeholder: ResourceColor;
  logText: ResourceColor;
  headerBg: ResourceColor;
  lineSoft: ResourceColor;
  faint: ResourceColor;
  roundFill: ResourceColor;
  warn: ResourceColor;
}

// 鸿蒙系统语义资源：基础灰阶不随品牌色染色，深浅模式由系统解析。
export const LIGHT_PALETTE: Palette = {
  bg: $r('sys.color.background_primary'),
  surface: $r('sys.color.comp_background_primary'),
  surface2: $r('sys.color.comp_background_secondary'),
  fg: $r('sys.color.font_primary'),
  muted: $r('sys.color.font_secondary'),
  primary: $r('app.color.ui_primary'),
  primaryContainer: $r('app.color.ui_primaryContainer'),
  onPrimary: $r('app.color.ui_onPrimary'),
  border: $r('sys.color.comp_divider'),
  error: $r('app.color.ui_error'),
  errorContainer: $r('app.color.ui_errorContainer'),
  onErrorContainer: $r('app.color.ui_onErrorContainer'),
  placeholder: $r('sys.color.font_tertiary'),
  logText: $r('sys.color.font_secondary'),
  headerBg: $r('sys.color.background_primary'),
  lineSoft: $r('sys.color.comp_divider'),
  faint: $r('sys.color.font_tertiary'),
  roundFill: $r('sys.color.comp_background_secondary'),
  warn: $r('app.color.ui_warn'),
};

export const DARK_PALETTE: Palette = {
  bg: $r('sys.color.background_primary'),
  surface: $r('sys.color.comp_background_primary'),
  surface2: $r('sys.color.comp_background_secondary'),
  fg: $r('sys.color.font_primary'),
  muted: $r('sys.color.font_secondary'),
  primary: $r('app.color.ui_primary'),
  primaryContainer: $r('app.color.ui_primaryContainer'),
  onPrimary: $r('app.color.ui_onPrimary'),
  border: $r('sys.color.comp_divider'),
  error: $r('app.color.ui_error'),
  errorContainer: $r('app.color.ui_errorContainer'),
  onErrorContainer: $r('app.color.ui_onErrorContainer'),
  placeholder: $r('sys.color.font_tertiary'),
  logText: $r('sys.color.font_secondary'),
  headerBg: $r('sys.color.background_primary'),
  lineSoft: $r('sys.color.comp_divider'),
  faint: $r('sys.color.font_tertiary'),
  roundFill: $r('sys.color.comp_background_secondary'),
  warn: $r('app.color.ui_warn'),
};
