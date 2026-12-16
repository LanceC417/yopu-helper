import { common } from '@kit.AbilityKit';
import {
  connectHdc,
  disconnectHdc,
  generateKeypair,
  hapBundleName,
  importP12,
  installHap,
  profileExpiry,
  serviceAccountJwt,
  oauthPoll,
  oauthStart,
  oauthStop,
  signHap,
  udid,
} from 'libyoupu_hdc.so';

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

  serviceAccountJwt(credentialJson: string): Promise<string>;

  oauthStart(port: number, callbackPath: string, expectedState: string): void;

  oauthPoll(): string;

  oauthStop(): void;
}

class NativeHdcTransport implements HdcTransport {
  readonly available: boolean = true;
  readonly unavailableReason: string = '';
  private keyRoot: string;

  constructor(keyRoot: string) {
    this.keyRoot = keyRoot;
  }

  async connect(endpoint: string): Promise<string> {
    const target: string = endpoint.trim();
    const model: string = await connectHdc(this.keyRoot, target);
    const clean: string = model.trim();
    return clean.length > 0 ? clean : target;
  }

  async install(target: string, hapPath: string): Promise<string> {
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
    const value: string = await udid(this.keyRoot, target.trim());
    return value.trim();
  }

  async generateKeypair(keyPath: string, csrPath: string): Promise<string> {
    const value: string = await generateKeypair(keyPath, csrPath);
    return value.trim();
  }

  async signHap(inputHap: string, outputHap: string, keyPath: string, certPath: string,
    profilePath: string): Promise<string> {
    const value: string = await signHap(inputHap, outputHap, keyPath, certPath, profilePath);
    return value.trim();
  }

  async hapBundleName(hapPath: string): Promise<string> {
    const value: string = await hapBundleName(hapPath);
    return value.trim();
  }

  async importP12(p12Path: string, password: string, keyOut: string, certOut: string): Promise<void> {
    await importP12(p12Path, password, keyOut, certOut);
  }

  async profileExpiry(profilePath: string): Promise<number> {
    const raw: string = (await profileExpiry(profilePath)).trim();
    const value: number = Number.parseInt(raw, 10);
    if (!Number.isFinite(value)) {
      throw new Error('无法解析 Profile 有效期。');
    }
    return value;
  }

  async serviceAccountJwt(credentialJson: string): Promise<string> {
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
