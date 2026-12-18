import { spawnSync } from 'node:child_process';
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(scriptsDir, '..');
const repoRoot = path.resolve(desktopDir, '../..');
const iconsDir = path.join(desktopDir, 'src-tauri/icons');
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';

function runTauriIcon(args) {
  const result = spawnSync(npm, ['run', 'tauri', '--', 'icon', ...args], {
    cwd: desktopDir,
    stdio: 'inherit',
  });
  if (result.status !== 0) {
    throw result.error ?? new Error('Tauri 图标生成失败，退出码 ' + result.status);
  }
}

// 四端共用同一份图案。只替换底板和自适应图层，提手与文字的位置由 logo.svg 决定。
const assets = path.join(desktopDir, 'src/assets');
const logo = readFileSync(path.join(assets, 'logo.svg'), 'utf8');
const background = '<rect width="256" height="256" rx="56" ry="56" fill="#000"/>';
if (!logo.includes(background)) {
  throw new Error('请检查 logo.svg 的圆角底板，避免误裁图案。');
}
const fullBleed = logo.replace(background, '<rect width="256" height="256" fill="#000"/>');
// 108dp 的自适应图层中，中央 72dp 对应启动器的可见区域。
const foreground = logo.replace(background, '<g transform="translate(128 128) scale(0.666667) translate(-128 -128)">')
  .replace('</svg>', '  </g>\n</svg>');
writeFileSync(path.join(assets, 'logo-macos.svg'), fullBleed);
writeFileSync(path.join(assets, 'logo-mobile.svg'), fullBleed);
writeFileSync(path.join(assets, 'logo-mark.svg'), logo);
writeFileSync(path.join(assets, 'logo-foreground.svg'), foreground);
writeFileSync(path.join(assets, 'logo-monochrome.svg'), foreground.replaceAll('#00c853', '#fff'));

const tmp = mkdtempSync(path.join(tmpdir(), 'yopu-icons-'));
const fullTmp = path.join(tmp, 'full');
const uiLogoTmp = path.join(tmp, 'rounded');
try {
  runTauriIcon(['src/assets/icon-manifest.json', '--output', fullTmp]);
  runTauriIcon(['src/assets/logo.svg', '--output', uiLogoTmp]);
  // Windows 直接显示 ICO 和窗口 PNG，macOS 与鸿蒙使用满版黑底。
  mkdirSync(iconsDir, { recursive: true });
  for (const file of ['icon.icns', 'icon.png']) {
    copyFileSync(path.join(fullTmp, file), path.join(iconsDir, file));
  }
  for (const name of readdirSync(uiLogoTmp)) {
    if (name === 'icon.ico' || (name.endsWith('.png') && name !== 'icon.png')) {
      copyFileSync(path.join(uiLogoTmp, name), path.join(iconsDir, name));
    }
  }

  const androidRes = path.join(repoRoot, 'apps/android/app/src/main/res');
  const androidIcons = path.join(fullTmp, 'android');
  cpSync(androidIcons, path.join(iconsDir, 'android'), { recursive: true });
  for (const density of ['mdpi', 'hdpi', 'xhdpi', 'xxhdpi', 'xxxhdpi']) {
    const folder = 'mipmap-' + density;
    cpSync(path.join(androidIcons, folder), path.join(androidRes, folder), { recursive: true });
  }
  writeFileSync(
    path.join(androidRes, 'values/ic_launcher_background.xml'),
    '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n  <color name="ic_launcher_background">#000000</color>\n</resources>\n',
  );
  const adaptiveDir = path.join(androidRes, 'mipmap-anydpi');
  mkdirSync(adaptiveDir, { recursive: true });
  copyFileSync(
    path.join(iconsDir, 'android/mipmap-anydpi-v26/ic_launcher.xml'),
    path.join(adaptiveDir, 'ic_launcher.xml'),
  );

  const appIcon = path.join(iconsDir, 'icon.png');
  copyFileSync(
    appIcon,
    path.join(repoRoot, 'apps/harmony/AppScope/resources/base/media/app_icon.png'),
  );
  copyFileSync(
    appIcon,
    path.join(repoRoot, 'apps/harmony/entry/src/main/resources/base/media/startIcon.png'),
  );

  // 界面 / 启动页 / 关于页统一使用的透明圆角完整 Logo，避免运行时再裁圆角出现灰边。
  const uiLogo = path.join(uiLogoTmp, 'icon.png');
  const drawable = path.join(androidRes, 'drawable-nodpi');
  mkdirSync(drawable, { recursive: true });
  copyFileSync(uiLogo, path.join(drawable, 'logo.png'));
  copyFileSync(
    uiLogo,
    path.join(repoRoot, 'apps/harmony/entry/src/main/resources/base/media/logo.png'),
  );
  // 启动页图标按官方约定以实际像素尺寸居中显示，256x256 与首屏开屏页保持像素一致。
  copyFileSync(
    path.join(uiLogoTmp, '128x128@2x.png'),
    path.join(repoRoot, 'apps/harmony/entry/src/main/resources/base/media/start_window_icon.png'),
  );
  console.log('Icons regenerated for desktop, Android, and HarmonyOS.');
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
