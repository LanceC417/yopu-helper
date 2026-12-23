import { common } from '@kit.AbilityKit';
import {
  connectHdc,
  disconnectHdc,
  generateKeypair,
  hapBundleName,
  importP12,
  installHap,
  installRoute as nativeInstallRoute,
  verifyProfile as nativeVerifyProfile,
  profileExpiry,
  ideStep,
  serviceAccountJwt,
  oauthPoll,
  oauthStart,
  oauthStop,
  signHap,
  udid,
  verifyMaterial as nativeVerifyMaterial,
  verifyCandidate as nativeVerifyCandidate,
} from 'libyopu_hdc.so';

export interface VerifiedCandidateReceipt {
  expiresAt: number;
  certificateNotAfter: number;
  profileSha256: string;
  certificateSha256: string;
}

export interface HdcTransport {
  readonly available: boolean;
  readonly unavailableReason: string;

  connect(endpoint: string): Promise<string>;

  install(target: string, hapPath: string): Promise<string>;

  disconnect(): Promise<void>;

  udid(target: string): Promise<string>;

  generateKeypair(keyPath: string, csrPath: string): Promise<string>;

  signHap(inputHap: string, outputHap: string, keyPath: string, certPath: string,
    profilePath: string): Promise<string>;

  hapBundleName(hapPath: string): Promise<string>;

  importP12(p12Path: string, password: string, keyOut: string, certOut: string): Promise<void>;

  profileExpiry(profilePath: string): Promise<number>;

  installRoute(hapPath: string, deviceId: string): Promise<string>;
  verifyProfile(keyPath: string, certPath: string, profilePath: string): Promise<void>;
  verifyMaterial?(keyPath: string, certPath: string): Promise<void>;

  verifyCandidate?(keyPath: string, certPath: string, profilePath: string,
    bundleName: string, udidValue: string, approvedAcls: string[]): Promise<VerifiedCandidateReceipt>;


  ideStep(payload: string): Promise<string>;
  serviceAccountJwt(credentialJson: string): Promise<string>;

  oauthStart(port: number, callbackPath: string, expectedState: string): void;

  oauthPoll(): string;

  oauthStop(): void;
}

class NativeHdcTransport implements HdcTransport {
  readonly available: boolean;
  readonly unavailableReason: string;
  private keyRoot: string;

  constructor(keyRoot: string) {
    this.keyRoot = keyRoot;
    // 启动探针：disconnect 在无存活链路时应无副作用成功；抛错即 NAPI 不可用，
    // 不再硬编码 available=true，如实反映加载/初始化失败并降级展示。
    let reason: string = '';
    try {
      disconnectHdc();
    } catch (err) {
      const detail: string = err instanceof Error && err.message !== '' ? err.message : String(err);
      reason = `内置 hdc 模块初始化失败：${detail}`;
    }
    this.available = reason === '';
    this.unavailableReason = reason;
  }

  private ensureAvailable(): void {
    if (!this.available) {
      throw new Error(this.unavailableReason);
    }
  }

  async connect(endpoint: string): Promise<string> {
    this.ensureAvailable();
    const target: string = endpoint.trim();
    const model: string = await connectHdc(this.keyRoot, target);
    const clean: string = model.trim();
    return clean.length > 0 ? clean : target;
  }

  async install(target: string, hapPath: string): Promise<string> {
    this.ensureAvailable();
    const output: string = await installHap(this.keyRoot, target.trim(), hapPath);
    return output.trim();
  }

  async disconnect(): Promise<void> {
    try {
      disconnectHdc();
    } catch (err) {
      // 页面退出时释放链路失败不应阻断生命周期
    }
  }

  async udid(target: string): Promise<string> {
    this.ensureAvailable();
    const value: string = await udid(this.keyRoot, target.trim());
    return value.trim();
  }

  async generateKeypair(keyPath: string, csrPath: string): Promise<string> {
    this.ensureAvailable();
    const value: string = await generateKeypair(keyPath, csrPath);
    return value.trim();
  }

  async signHap(inputHap: string, outputHap: string, keyPath: string, certPath: string,
    profilePath: string): Promise<string> {
    this.ensureAvailable();
    const value: string = await signHap(inputHap, outputHap, keyPath, certPath, profilePath);
    return value.trim();
  }

  async hapBundleName(hapPath: string): Promise<string> {
    this.ensureAvailable();
    const value: string = await hapBundleName(hapPath);
    return value.trim();
  }

  async importP12(p12Path: string, password: string, keyOut: string, certOut: string): Promise<void> {
    this.ensureAvailable();
    await importP12(p12Path, password, keyOut, certOut);
  }

  async profileExpiry(profilePath: string): Promise<number> {
    this.ensureAvailable();
    const raw: string = (await profileExpiry(profilePath)).trim();
    const value: number = Number.parseInt(raw, 10);
    if (!Number.isFinite(value)) {
      throw new Error('无法解析 Profile 有效期。');
    }
    return value;
  }

  async installRoute(hapPath: string, deviceId: string): Promise<string> {
    this.ensureAvailable();
    return await nativeInstallRoute(hapPath, deviceId);
  }

  async verifyProfile(keyPath: string, certPath: string, profilePath: string): Promise<void> {
    this.ensureAvailable();
    await nativeVerifyProfile(keyPath, certPath, profilePath);
  }

  async verifyMaterial(keyPath: string, certPath: string): Promise<void> {
    this.ensureAvailable();
    await nativeVerifyMaterial(keyPath, certPath);
  }

  async verifyCandidate(keyPath: string, certPath: string, profilePath: string,
    bundleName: string, udidValue: string, approvedAcls: string[]): Promise<VerifiedCandidateReceipt> {
    this.ensureAvailable();
    const raw: string = await nativeVerifyCandidate(keyPath, certPath, profilePath,
      bundleName, udidValue, JSON.stringify(approvedAcls));
    const receipt: VerifiedCandidateReceipt = JSON.parse(raw) as VerifiedCandidateReceipt;
    if (receipt === undefined || receipt === null ||
      !Number.isSafeInteger(receipt.expiresAt) || !Number.isSafeInteger(receipt.certificateNotAfter) ||
      receipt.expiresAt <= 0 || receipt.certificateNotAfter < receipt.expiresAt ||
      !/^[a-f0-9]{64}$/.test(receipt.profileSha256) ||
      !/^[a-f0-9]{64}$/.test(receipt.certificateSha256)) {
      throw new Error('候选签名校验回执无效。');
    }
    return receipt;
  }

  async ideStep(payload: string): Promise<string> {
    return await ideStep(payload);
  }

  async serviceAccountJwt(credentialJson: string): Promise<string> {
    this.ensureAvailable();
    const value: string = await serviceAccountJwt(credentialJson);
    return value.trim();
  }

  oauthStart(port: number, callbackPath: string, expectedState: string): void {
    oauthStart(port, callbackPath, expectedState);
  }

  oauthPoll(): string {
    return oauthPoll();
  }

  oauthStop(): void {
    if (!this.available) {
      // 原生不可用时登录监听本就未启动，直接返回，不让 AuthService.cancelLogin 抛错。
      return;
    }
    try {
      oauthStop();
    } catch (err) {
      // 清理登录监听失败不阻断页面退出
    }
  }
}

export function createHdcTransport(ctx: common.UIAbilityContext): HdcTransport {
  return new NativeHdcTransport(ctx.filesDir);
}
