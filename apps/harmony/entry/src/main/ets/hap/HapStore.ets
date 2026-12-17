import { common } from '@kit.AbilityKit';
import { picker, fileIo as fs } from '@kit.CoreFileKit';

export interface HapInfo {
  uri: string;
  path: string;
  fileName: string;
  size: number;
}

export type HapCopyStage = 'copying' | 'verifying';

function extractFileName(uri: string): string {
  const clean: string = uri.split('?')[0];
  const raw: string = clean.substring(clean.lastIndexOf('/') + 1);
  try {
    return decodeURIComponent(raw);
  } catch (err) {
    return raw;
  }
}

function removeIfExists(path: string): void {
  try {
    if (fs.accessSync(path)) {
      fs.unlinkSync(path);
    }
  } catch (err) {
    // 清理半成品失败不掩盖原始错误
  }
}

/**
 * 选择 HAP 并异步复制进沙箱（P0-05 收尾：大文件复制不再阻塞 UI 线程）。
 * 以任务阶段回调报告进度（copying → verifying），调用方可展示确认态。
 */
export async function pickHap(ctx: common.UIAbilityContext,
  onStage?: (stage: HapCopyStage) => void): Promise<HapInfo | null> {
  const chooser: picker.DocumentViewPicker = new picker.DocumentViewPicker(ctx);
  const uris: string[] = await chooser.select({
    fileSuffixFilters: ['.hap'],
    maxSelectNumber: 1
  });
  if (uris.length === 0) {
    return null;
  }

  const uri: string = uris[0];
  const fileName: string = extractFileName(uri);
  if (!fileName.toLowerCase().endsWith('.hap')) {
    throw new Error('请选择 .hap 文件。');
  }

  const dir: string = `${ctx.filesDir}/hap`;
  if (!fs.accessSync(dir)) {
    fs.mkdirSync(dir, true);
  }
  // P1-07：沙箱存储名使用无空格唯一 ID，避免重名覆盖与空格路径问题。
  // 原始文件名仅用于展示（info.fileName），实际读写一律走 info.path。
  const stamp: number = Date.now();
  const rand: number = Math.floor(Math.random() * 1000000);
  const path: string = `${dir}/hap-${stamp}-${rand}.hap`;
  if (onStage !== undefined) {
    onStage('copying');
  }
  try {
    // 异步复制：原生侧后台执行，不占用 UI 线程同步等待大文件。
    await fs.copyFile(uri, path);
  } catch (err) {
    removeIfExists(path);
    throw err instanceof Error ? err : new Error(String(err));
  }
  if (onStage !== undefined) {
    onStage('verifying');
  }
  const size: number = fs.statSync(path).size;
  if (size <= 0) {
    removeIfExists(path);
    throw new Error('HAP 文件为空。');
  }

  const info: HapInfo = {
    uri: uri,
    path: path,
    fileName: fileName,
    size: size
  };
  return info;
}
