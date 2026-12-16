import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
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
    process.exit(result.status ?? 1);
  }
}

const macTmp = mkdtempSync(path.join(tmpdir(), 'youpu-macos-icons-'));
const uiLogoTmp = mkdtempSync(path.join(tmpdir(), 'youpu-ui-logo-'));
try {
  // 四端 App 图标统一采用 macOS 风格黑底完整图标：系统负责裁切圆角。
  runTauriIcon(['src/assets/icon-manifest.json']);
  runTauriIcon(['src/assets/logo-macos.svg', '--output', macTmp]);
  copyFileSync(path.join(macTmp, 'icon.icns'), path.join(iconsDir, 'icon.icns'));

  const androidRes = path.join(repoRoot, 'apps/android/app/src/main/res');
  const densities = ['mdpi', 'hdpi', 'xhdpi', 'xxhdpi', 'xxxhdpi'];
  for (const density of densities) {
    mkdirSync(path.join(androidRes, `mipmap-${density}`), { recursive: true });
    for (const file of ['ic_launcher_foreground.png', 'ic_launcher_monochrome.png']) {
      copyFileSync(
        path.join(iconsDir, 'android', `mipmap-${density}`, file),
        path.join(androidRes, `mipmap-${density}`, file),
      );
    }
    for (const legacy of ['ic_launcher.png', 'ic_launcher_round.png']) {
      copyFileSync(
        path.join(macTmp, 'android', `mipmap-${density}`, legacy),
        path.join(androidRes, `mipmap-${density}`, legacy),
      );
    }
  }
  writeFileSync(
    path.join(androidRes, 'values/ic_launcher_background.xml'),
    '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n  <color name="ic_launcher_background">#000000</color>\n</resources>\n',
  );
  const adaptiveDir = path.join(androidRes, 'mipmap-anydpi-v26');
  mkdirSync(adaptiveDir, { recursive: true });
  copyFileSync(
    path.join(iconsDir, 'android/mipmap-anydpi-v26/ic_launcher.xml'),
    path.join(adaptiveDir, 'ic_launcher.xml'),
  );

  const appIcon = path.join(macTmp, 'icon.png');
  copyFileSync(
    appIcon,
    path.join(repoRoot, 'apps/harmony/AppScope/resources/base/media/app_icon.png'),
  );
  copyFileSync(
    appIcon,
    path.join(repoRoot, 'apps/harmony/entry/src/main/resources/base/media/startIcon.png'),
  );

  // 界面 / 启动页 / 关于页统一使用的透明圆角完整 Logo，避免运行时再裁圆角出现灰边。
  runTauriIcon(['src/assets/logo.svg', '--output', uiLogoTmp]);
  const uiLogo = path.join(uiLogoTmp, 'icon.png');
  for (const dir of ['drawable-nodpi', 'drawable']) {
    const outDir = path.join(androidRes, dir);
    mkdirSync(outDir, { recursive: true });
    copyFileSync(uiLogo, path.join(outDir, 'logo.png'));
  }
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
  rmSync(macTmp, { recursive: true, force: true });
  rmSync(uiLogoTmp, { recursive: true, force: true });
}
