export interface Palette {
  bg: string;
  surface: string;
  surface2: string;
  fg: string;
  muted: string;
  primary: string;
  primaryContainer: string;
  onPrimary: string;
  border: string;
  error: string;
  errorContainer: string;
  onErrorContainer: string;
  placeholder: string;
  logText: string;
  headerBg: string;
  lineSoft: string;
  faint: string;
  roundFill: string;
  warn: string;
}

// 与桌面端、Android 端共用同一套浅色 / 深色色板。
export const LIGHT_PALETTE: Palette = {
  bg: '#F4F7F4',
  surface: '#FFFFFF',
  surface2: '#E8F0EB',
  fg: '#1C2A22',
  muted: '#66736C',
  primary: '#2F7A57',
  primaryContainer: '#E3F2EA',
  onPrimary: '#FFFFFF',
  border: '#DCE5DF',
  error: '#B3261E',
  errorContainer: '#FCE8E6',
  onErrorContainer: '#8A2C2C',
  placeholder: '#8A9690',
  logText: '#3A4740',
  headerBg: '#D9F4F7F4',
  lineSoft: '#EDF2EE',
  faint: '#98A49D',
  roundFill: '#E8F0EB',
  warn: '#B26A00',
};

export const DARK_PALETTE: Palette = {
  bg: '#0F1410',
  surface: '#171D18',
  surface2: '#222C25',
  fg: '#E8F0EB',
  muted: '#A5B4AB',
  primary: '#7FD3AA',
  primaryContainer: '#1A4D37',
  onPrimary: '#062B1D',
  border: '#33433A',
  error: '#F2B8B5',
  errorContainer: '#5B1F1C',
  onErrorContainer: '#FFDAD6',
  placeholder: '#7F8F85',
  logText: '#B8C7BE',
  headerBg: '#D90F1410',
  lineSoft: '#222C25',
  faint: '#6F7D74',
  roundFill: '#222C25',
  warn: '#F0B45A',
};
