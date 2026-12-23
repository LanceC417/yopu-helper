import { common } from '@kit.AbilityKit';
import { picker, fileIo as fs } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';

export interface HapInfo {
  uri: string;
  path: string;
  fileName: string;
  size: number;
  sha256: string;
}

// API 26 SDK: fileIo.read(Promise) + cryptoFramework.Md.update/digest(Promise).
// Never materialize a complete HAP in JS memory; bound both input size and each allocation.
const HASH_CHUNK_BYTES: number = 256 * 1024;
const MAX_HAP_BYTES: number = 2 * 1024 * 1024 * 1024;

export async function hapSha256(path: string): Promise<string> {
  if (!canIUse('SystemCapability.Security.CryptoFramework.MessageDigest')) {
    throw new Error('当前设备不支持安全文件摘要，已停止安装。');
  }
  try {
    const before: fs.Stat = fs.statSync(path);
    if (before.size > MAX_HAP_BYTES) { throw new Error('HAP 超过 2 GiB 安全上限，请选择更小的安装包。'); }
    if (!before.isFile() || !Number.isSafeInteger(before.size) || before.size <= 0) {
      throw new Error('HAP 文件为空或不是普通文件，请重新选择原包。');
    }
    const file: fs.File = await fs.open(path, fs.OpenMode.READ_ONLY);
    try {
      // @SuppressWarnings syscap
      const md: cryptoFramework.Md = cryptoFramework.createMd('SHA256');
      const buffer: ArrayBuffer = new ArrayBuffer(HASH_CHUNK_BYTES);
      let offset: number = 0;
      while (offset < before.size) {
        const requested: number = Math.min(HASH_CHUNK_BYTES, before.size - offset);
        const count: number = await fs.read(file.fd, buffer, { offset: offset, length: requested });
        if (!Number.isSafeInteger(count) || count <= 0 || count > requested) {
          throw new Error('读取 HAP 不完整，请重新选择原包。');
        }
        // @SuppressWarnings syscap
        await md.update({ data: new Uint8Array(buffer, 0, count) });
        offset += count;
      }
      const extra: number = await fs.read(file.fd, buffer, { offset: offset, length: 1 });
      const after: fs.Stat = fs.statSync(path);
      if (extra !== 0 || after.size !== before.size || after.mtime !== before.mtime ||
        after.ino !== before.ino || !after.isFile()) {
        throw new Error('HAP 在校验期间发生变化，请重新选择原包。');
      }
      // @SuppressWarnings syscap
      const result: cryptoFramework.DataBlob = await md.digest();
      if (result.data.length !== 32) { throw new Error('HAP 摘要校验失败。'); }
      let hex: string = '';
      for (let i = 0; i < result.data.length; i++) {
        hex += result.data[i].toString(16).padStart(2, '0');
      }
      return hex;
    } finally {
      await fs.close(file);
    }
  } catch (error) {
    throw error as Error;
  }
}

export async function assertHapSha256(path: string, expected: string): Promise<void> {
  if (!/^[a-f0-9]{64}$/.test(expected) || await hapSha256(path) !== expected) {
    throw new Error('原 HAP 已变化或记录缺少摘要，请重新选择原包。');
  }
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
  try {
    if (!fs.accessSync(dir)) {
      fs.mkdirSync(dir, true);
    }
  } catch (error) {
    throw error as Error;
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
  let size: number = 0;
  try {
    size = fs.statSync(path).size;
  } catch (error) {
    removeIfExists(path);
    throw error as Error;
  }
  if (size <= 0) {
    removeIfExists(path);
    throw new Error('HAP 文件为空。');
  }

  let digest: string = '';
  try { digest = await hapSha256(path); } catch (err) {
    removeIfExists(path);
    throw err as Error;
  }
  const info: HapInfo = {
    uri: uri,
    path: path,
    fileName: fileName,
    size: size,
    sha256: digest
  };
  return info;
}
