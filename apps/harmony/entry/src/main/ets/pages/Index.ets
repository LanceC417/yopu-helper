import { bundleManager, common, ConfigurationConstant } from '@kit.AbilityKit';
import { preferences } from '@kit.ArkData';
import { uiMaterial } from '@kit.ArkUI';
import { resourceManager } from '@kit.LocalizationKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import { HapCopyStage, HapInfo, pickHap, assertHapSha256 } from '../hap/HapStore';
import { HdcTransport, createHdcTransport } from '../hdc/HdcTransport';
import { AUTH_MODE_SERVICE_ACCOUNT, AuthService, DEFAULT_REDIRECT_URI, sha256Hex } from '../services/AuthService';
import { cleanupStaleImports, PickedMaterial, pickMaterial, removeMaterial } from '../services/MaterialStore';
import { EventLog, SignResult, SigningService } from '../services/SigningService';
import {
  applyConnectResult, emptySlots, ImportSlots, onAddressEdited,
  resolveInstallTarget, slotReplaced, slotsReleased
} from '../utils/PageGuards';
import { installPhase, loginResultIsCurrent } from '../utils/InstallFlow';
import { AppStrings, formatString, getStrings } from '../i18n/AppStrings';
import { Palette, LIGHT_PALETTE, DARK_PALETTE } from '../theme/Palette';
import { appearanceMenuMaterial, controlMaterial, immersiveSupported, titleMaterial } from '../theme/Material';

const SPLASH_HOLD_MS: number = 1000;
const SPLASH_FADE_MS: number = 200;
const SPLASH_ICON_PX: number = 256;
const HEADER_ROW_HEIGHT: number = 56;
const GITHUB_URL: string = 'https://github.com/LanceC417/yopu-helper';
const DONATE_URL: string = 'https://github.com/sponsors/LanceC417';
const THEME_MODES: string[] = ['system', 'light', 'dark'];
const LANGUAGE_MODES: string[] = ['system', 'zh', 'en'];

interface AppearanceMenuOption {
  value: string;
  label: string;
}

interface LinkRowParams {
  label: string;
  hint: string;
  url: string;
}

interface SectionTitleParams {
  title: string;
}

interface LegacyConflictView {
  pending: boolean;
  keyId: string;
  subAccount: string;
  previousAppId: string;
  appIdInput: string;
  error: string;
  message: string;
  busy: boolean;
  canConfirm: boolean;
}

interface RecentApp {
  file: string;
  bundle: string;
  device: string;
  model: string;
  expires: number;
  inputSha256?: string;
  sourceBinding?: string;
  source?: string;
}

interface InfoRowParams {
  label: string;
  value: string;
}

function pad2(value: number): string {
  return value < 10 ? `0${value}` : `${value}`;
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve: () => void) => {
    setTimeout(() => resolve(), ms);
  });
}

@Entry
@Component
struct Index {
  @StorageLink('safeTop') safeTop: number = 0;
  @StorageLink('safeBottom') safeBottom: number = 0;
  @StorageLink('safeLeft') safeLeft: number = 0;
  @StorageLink('safeRight') safeRight: number = 0;
  @StorageLink('windowHeightPx') windowHeightPx: number = 0;
  @StorageLink('systemDark') systemDark: boolean = false;
  @State address: string = '';
  @State connectedModel: string = '';
  @State connectedEndpoint: string = '';
  @State hapName: string = '';
  @State hapPath: string = '';
  @State hapDigest: string = '';
  @State hapSize: number = 0;
  @State busy: boolean = false;
  @State installProgress: number = 0;
  @State installStage: string = '';
  @State installCancelRequested: boolean = false;
  private installEpoch: number = 0;
  private loginEpoch: number = 0;
  private loginDeadline: number = 0;
  @State logsExpanded: boolean = false;
  @State recent: RecentApp[] = [];
  @State error: string = '';
  @State message: string = '';
  @State installed: boolean = false;
  @State logs: string[] = [];
  @State activeTab: number = 0;
  @State themeMode: string = 'system';
  @State localeMode: string = 'system';
  @State locale: string = 'zh';
  @State splashVisible: boolean = true;
  @State splashLeaving: boolean = false;
  @State refreshingMain: boolean = false;
  @State refreshingSettings: boolean = false;
  @State appVersion: string = '0.1.0';
  @State clientIdInput: string = '';
  @State redirectInput: string = DEFAULT_REDIRECT_URI;
  @State loggedIn: boolean = false;
  @State confirmedIdentity: string = '';
  private selectedForDevice: string = '';
  @State accountBusy: boolean = false;
  @State waitingLogin: boolean = false;
  @State loginMode: string = '';
  @State manualCode: string = '';
  @State accountError: string = '';
  @State accountMessage: string = '';
  @State profileExpiresAt: number = 0;
  @State hapBundle: string = '';
  @State authMode: string = 'oauth';
  @State saConfigured: boolean = false;
  @State saKeyId: string = '';
  @State saSubAccount: string = '';
  @State saAppIdInput: string = '';
  @State saJsonName: string = '';
  @State saJsonPath: string = '';
  @State oauthSecretInput: string = '';
  @State oauthHasSecret: boolean = false;
  @State signingReady: boolean = false;
  // 第四轮：偏好存储未就绪时失败关闭，不显示旧的可操作状态，也不发起迁移/提交/清理。
  @State storageReady: boolean = false;
  @State storageError: string = '';
  // R7：旧版 Service Account 主体冲突仅保存在内存中；确认输入始终独立于旧偏好值。
  @State legacyConflictPending: boolean = false;
  @State legacyConflictKeyId: string = '';
  @State legacyConflictSubAccount: string = '';
  @State legacyConflictPreviousAppId: string = '';
  @State legacyConflictAppIdInput: string = '';
  @State legacyConflictError: string = '';
  @State legacyConflictMessage: string = '';
  @State importedReady: boolean = false;
  @State signingSource: string = '';
  @State p12Name: string = '';
  @State p12Path: string = '';
  @State p7bName: string = '';
  @State p7bPath: string = '';
  @State p12Password: string = '';
  @State importBusy: boolean = false;
  @State importError: string = '';
  @State importMessage: string = '';
  @State renewalStatus: string = 'none';
  @State renewalDays: number = 0;
  @State renewalSource: string = '';
  // P0-5：输入地址与已确认目标分离，偏离即禁用安装类操作。
  @State targetStale: boolean = false;
  // P0-5：连接发起单调令牌，乱序迟到结果不得覆盖新目标。
  private connectEpoch: number = 0;

  private transport: HdcTransport | null = null;
  private auth: AuthService | null = null;
  private signing: SigningService | null = null;
  private storageCleanupDone: boolean = false;
  private ctx: common.UIAbilityContext | null = null;
  private prefs: preferences.Preferences | null = null;
  private splashTimerStarted: boolean = false;
  private splashHoldTimerId: number = -1;
  private splashFadeTimerId: number = -1;
  private toastTimerId: number = -1;
  // 统一导航：原生返回由 Navigation/NavDestination 消费，activeTab 仅做内容切换的派生状态。
  private navPathStack: NavPathStack = new NavPathStack();
  private mainScroller: Scroller = new Scroller();
  private settingsScroller: Scroller = new Scroller();
  @State toastMessage: string = '';
  @State showClearTarget: string = '';
  @State usesIdeLogin: boolean = false;
  @State huaweiLoginAvailable: boolean = false;

  aboutToAppear(): void {
    const host: common.Context | undefined = this.getUIContext().getHostContext();
    if (host !== undefined) {
      this.ctx = host as common.UIAbilityContext;
      this.bootServices();
    }
    this.readVersion();
    this.locale = this.systemLocale();
    this.syncSystemTheme();
    this.preloadSettings();
  }

  // 服务初始化时序（P0-2）：先创建传输与账号服务，等账号来源加载成功后再创建
  // 签名服务（其构造期迁移需要读到旧来源归属），最后做一次启动清理。
  private async bootServices(): Promise<void> {
    const ctx: common.UIAbilityContext | null = this.ctx;
    if (ctx === null) {
      return;
    }
    const transport: HdcTransport = createHdcTransport(ctx);
    const auth: AuthService = new AuthService(ctx, transport);
    this.transport = transport;
    this.auth = auth;
    await this.initAccount();
    await this.reconnectKnownDevice();
  }

  private async reconnectKnownDevice(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null) { return; }
    if (this.storageReady && this.loggedIn && this.address === '' && !this.busy) {
      try {
        const previous: string[] = JSON.parse(auth.getMeta('confirmed_target', '[]')) as string[];
        if (previous.length === 2 && typeof previous[0] === 'string' && /^[a-f0-9]{64}$/.test(previous[1])) {
          this.address = previous[0];
          await this.connect(previous[1]);
        }
      } catch (err) {
        // Remembering a device is optional. Manual connection is always available.
      }
    }
  }

  private storageBlockedMessage(fallback: string): string {
    return this.storageError !== '' ? this.storageError : fallback;
  }

  private rejectIfStorageUnavailable(settings: boolean): boolean {
    if (this.storageReady) {
      return false;
    }
    const s: AppStrings = this.strings();
    const message: string = this.storageBlockedMessage(s.refreshFailed);
    if (settings) {
      this.accountError = '';
      this.accountMessage = '';
      this.importError = message;
      this.importMessage = '';
    } else {
      this.error = message;
      this.message = '';
    }
    return true;
  }

  private markStorageUnavailable(err: Error): void {
    this.storageReady = false;
    this.storageError = this.errorText(err, this.strings().refreshFailed);
    this.signingReady = false;
    this.importedReady = false;
    this.loggedIn = false;
    this.waitingLogin = false;
    this.saConfigured = false;
    this.saKeyId = '';
    this.saSubAccount = '';
    this.saAppIdInput = '';
    this.oauthHasSecret = false;
    this.renewalStatus = 'none';
    this.renewalDays = 0;
    this.renewalSource = '';
    this.signingSource = '';
    this.profileExpiresAt = 0;
    this.legacyConflictMessage = '';
  }

  private getLegacyConflictView(): LegacyConflictView {
    return {
      pending: this.legacyConflictPending,
      keyId: this.legacyConflictKeyId,
      subAccount: this.legacyConflictSubAccount,
      previousAppId: this.legacyConflictPreviousAppId,
      appIdInput: this.legacyConflictAppIdInput,
      error: this.legacyConflictError,
      message: this.legacyConflictMessage,
      busy: this.accountBusy,
      canConfirm: this.legacyConflictPending && !this.accountBusy &&
        this.legacyConflictAppIdInput.trim() !== ''
    };
  }

  private async confirmLegacyRebind(): Promise<void> {
    if (this.accountBusy) {
      return;
    }
    const auth: AuthService | null = this.auth;
    if (auth === null || !this.legacyConflictPending) {
      return;
    }
    const s: AppStrings = this.strings();
    const appId: string = this.legacyConflictAppIdInput.trim();
    if (appId === '') {
      this.legacyConflictError = s.legacyRebindRequired;
      this.legacyConflictMessage = '';
      return;
    }
    this.accountBusy = true;
    this.legacyConflictError = '';
    this.legacyConflictMessage = '';
    this.accountError = '';
    this.accountMessage = '';
    this.error = '';
    this.message = '';
    try {
      await auth.confirmLegacyServiceAccountAppId(appId);
      // 确认成功不等于账号/签名可用：必须重新完成严格初始化与签名只读状态恢复。
      await this.initAccount();
      if (this.storageReady) {
        this.legacyConflictMessage = s.legacyRebindSuccess;
      }
    } catch (err) {
      // 失败保留 pending、用户输入与原凭据/材料，允许修改后再次确认。
      this.legacyConflictError = this.errorText(err as Error, s.legacyRebindFailed);
    } finally {
      this.accountBusy = false;
    }
  }

  private async retryStorage(): Promise<void> {
    if (this.accountBusy) {
      return;
    }
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    this.error = '';
    this.message = '';
    try {
      await this.initAccount();
    } finally {
      this.accountBusy = false;
    }
  }

  // 当前选材槽快照（P0-1）：p12/p7b/SA JSON 各占独立会话目录。
  private pendingSlots(): ImportSlots {
    return { p12: this.p12Path, p7b: this.p7bPath, saJson: this.saJsonPath };
  }

  private applySlotChange(slots: ImportSlots): void {
    this.p12Path = slots.p12;
    this.p7bPath = slots.p7b;
    this.saJsonPath = slots.saJson;
    if (slots.p12 === '') {
      this.p12Name = '';
    }
    if (slots.p7b === '') {
      this.p7bName = '';
    }
    if (slots.saJson === '') {
      this.saJsonName = '';
    }
  }

  private releaseSlotPaths(paths: string[]): void {
    for (let i = 0; i < paths.length; i++) {
      removeMaterial(paths[i]);
    }
  }

  // 按会话释放未导入的选材（P0-1）：导入成功/失败、取消、页面隐藏时调用。
  // which=signing 仅释放 p12/p7b，which=sa 仅释放 SA JSON，which=all 释放全部。
  private dropSlotFiles(which: string): void {
    const current: ImportSlots = this.pendingSlots();
    let scope: ImportSlots = { p12: '', p7b: '', saJson: '' };
    if (which === 'signing') {
      scope = { p12: current.p12, p7b: current.p7b, saJson: '' };
    } else if (which === 'sa') {
      scope = { p12: '', p7b: '', saJson: current.saJson };
    } else {
      scope = current;
    }
    const done = slotsReleased(scope);
    this.releaseSlotPaths(done.release);
    if (which === 'signing') {
      this.p12Path = '';
      this.p12Name = '';
      this.p7bPath = '';
      this.p7bName = '';
    } else if (which === 'sa') {
      this.saJsonPath = '';
      this.saJsonName = '';
    } else {
      this.applySlotChange(done.slots);
    }
  }

  private releasePendingSessions(): void {
    if (this.importBusy || this.accountBusy) {
      return;
    }
    this.dropSlotFiles('all');
  }

  // 统一导航：所有设置入口走这里，保证 activeTab 与 navPathStack 同步。
  private goSettings(): void {
    if (this.activeTab === 1) {
      return;
    }
    this.activeTab = 1;
    try {
      this.navPathStack.pushPath({ name: 'settings' });
    } catch (err) {
    }
  }

  private goMain(): void {
    try {
      this.navPathStack.pop();
    } catch (err) {
    }
    this.activeTab = 0;
  }

  onPageShow(): void {
    this.syncSystemTheme();
    if (this.localeMode === 'system') {
      this.locale = this.systemLocale();
    }
    this.updateSystemBars();
    this.scheduleSplashExit();
  }

  aboutToDisappear(): void {
    this.loginEpoch += 1;
    this.installEpoch += 1;
    this.installCancelRequested = true;
    try {
      if (this.splashHoldTimerId >= 0) {
        clearTimeout(this.splashHoldTimerId);
      }
      if (this.splashFadeTimerId >= 0) {
        clearTimeout(this.splashFadeTimerId);
      }
      if (this.toastTimerId >= 0) {
        clearTimeout(this.toastTimerId);
      }
    } catch (err) {
    }
    this.splashHoldTimerId = -1;
    this.splashFadeTimerId = -1;
    this.toastTimerId = -1;
    this.waitingLogin = false;
    if (this.auth !== null) {
      this.auth.cancelLogin();
    }
    if (this.transport !== null) {
      this.transport.disconnect().catch(() => {});
    }
    // 页面隐藏（换页/退出）时释放未导入的选材会话，避免 tmp-* 遗留。
    this.releasePendingSessions();
  }

  // 原生返回优先交由 Navigation/NavDestination 消费；仅启动页拦截。页签切换不再拦截返回。
  onBackPress(): boolean {
    if (this.splashVisible) {
      return true;
    }
    return false;
  }

  private readVersion(): void {
    try {
      const info = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT);
      if (info.versionName.length > 0) {
        this.appVersion = info.versionName;
      }
    } catch (err) {
      this.appVersion = '0.1.0';
    }
  }

  private versionLabel(): string {
    return `v${this.appVersion} · Dev`;
  }

  private preloadSettings(): void {
    this.loadSettings().catch(() => {
      // 资源加载失败不阻断启动页退出
    });
  }

  // 启动页非阻塞：preload 失败不阻断退出；定时器可清，避免后台回调。
  private scheduleSplashExit(): void {
    if (this.splashTimerStarted) {
      return;
    }
    this.splashTimerStarted = true;
    this.splashHoldTimerId = setTimeout(() => {
      this.splashLeaving = true;
      this.splashFadeTimerId = setTimeout(() => {
        this.splashVisible = false;
        this.splashFadeTimerId = -1;
      }, SPLASH_FADE_MS);
      this.splashHoldTimerId = -1;
    }, SPLASH_HOLD_MS);
  }

  private strings(): AppStrings {
    return getStrings(this.locale);
  }

  private palette(): Palette {
    const dark: boolean = this.themeMode === 'dark' ||
      (this.themeMode === 'system' && this.systemDark);
    return dark ? DARK_PALETTE : LIGHT_PALETTE;
  }

  private isDarkActive(): boolean {
    return this.themeMode === 'dark' || (this.themeMode === 'system' && this.systemDark);
  }

  private systemLocale(): string {
    const ctx: common.UIAbilityContext | null = this.ctx;
    if (ctx !== null) {
      const language: string | undefined = ctx.config.language;
      if (language !== undefined) {
        return language.toLowerCase().startsWith('zh') ? 'zh' : 'en';
      }
    }
    return 'zh';
  }

  private syncSystemTheme(): void {
    try {
      const mode: resourceManager.ColorMode = resourceManager.getSysResourceManager()
        .getConfigurationSync().colorMode;
      this.systemDark = mode === resourceManager.ColorMode.DARK;
      return;
    } catch (err) {
      // 读取系统资源失败时回退应用配置
    }
    const ctx: common.UIAbilityContext | null = this.ctx;
    if (ctx !== null) {
      this.systemDark = ctx.config.colorMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
    }
  }

  private async loadSettings(): Promise<void> {
    if (this.ctx === null) {
      return;
    }
    try {
      const prefs: preferences.Preferences = await preferences.getPreferences(this.ctx, 'yopu_settings');
      this.prefs = prefs;
      const savedTheme: string = String(await prefs.get('theme_mode', 'system'));
      if (savedTheme === 'system' || savedTheme === 'light' || savedTheme === 'dark') {
        this.themeMode = savedTheme;
      }
      const savedLocaleMode: string = String(await prefs.get('locale_mode', 'system'));
      if (savedLocaleMode === 'system' || savedLocaleMode === 'zh' || savedLocaleMode === 'en') {
        this.localeMode = savedLocaleMode;
        this.locale = savedLocaleMode === 'system' ? this.systemLocale() : savedLocaleMode;
      }
    } catch (err) {
      // 读取失败时沿用默认设置
    }
    this.syncSystemTheme();
    this.applyThemeToSystem(this.themeMode);
  }

  private persist(key: string, value: string): void {
    if (this.prefs === null) {
      return;
    }
    const prefs: preferences.Preferences = this.prefs;
    prefs.put(key, value).then(() => {
      prefs.flush().catch(() => {});
    }).catch(() => {});
  }

  private applyThemeToSystem(mode: string): void {
    if (this.ctx === null) {
      return;
    }
    let colorMode: ConfigurationConstant.ColorMode = ConfigurationConstant.ColorMode.COLOR_MODE_NOT_SET;
    if (mode === 'dark') {
      colorMode = ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
    } else if (mode === 'light') {
      colorMode = ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT;
    }
    try {
      this.ctx.getApplicationContext().setColorMode(colorMode);
      this.ctx.eventHub.emit('yopuThemeModeChanged', colorMode);
    } catch (err) {
      // 应用级配色设置失败时仍由调色板渲染
    }
    this.updateSystemBars();
  }

  // 系统栏唯一入口在 EntryAbility（2in1 跳过 immersive）：页面只发事件，不直写 window，避免重复调用与告警。
  private updateSystemBars(): void {
    if (this.ctx === null) {
      return;
    }
    try {
      const mode: number = this.isDarkActive() ?
        ConfigurationConstant.ColorMode.COLOR_MODE_DARK : ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT;
      this.ctx.eventHub.emit('yopuThemeModeChanged', mode);
    } catch (err) {
      // 事件发送失败时不阻塞页面渲染
    }
  }

  private showToast(message: string): void {
    if (message.length === 0) {
      return;
    }
    try {
      if (this.toastTimerId >= 0) {
        clearTimeout(this.toastTimerId);
      }
    } catch (err) {
    }
    this.toastMessage = message;
    this.toastTimerId = setTimeout(() => {
      this.toastMessage = '';
      this.toastTimerId = -1;
    }, 1800);
  }

  // 清除类操作统一确认框：AlertDialog 确认后才执行，避免误触。
  private confirmClear(title: string, onConfirm: () => void): void {
    const confirmText: string = this.locale === 'en' ? 'Confirm' : '确认';
    this.getUIContext().showAlertDialog({
      title: title,
      message: this.locale === 'en' ? 'This action cannot be undone.' : '清除后不可恢复，请确认。',
      autoCancel: true,
      alignment: DialogAlignment.Center,
      buttons: [
        {
          value: this.strings().cancel,
          action: () => {
          }
        },
        {
          value: confirmText,
          fontColor: Color.Red,
          action: () => {
            onConfirm();
          }
        }
      ]
    });
  }

  private setThemeMode(mode: string): void {
    this.themeMode = mode;
    if (mode === 'system') {
      this.syncSystemTheme();
    }
    this.persist('theme_mode', mode);
    this.applyThemeToSystem(mode);
  }

  private setLocaleMode(mode: string): void {
    this.localeMode = mode;
    this.locale = mode === 'system' ? this.systemLocale() : mode;
    this.persist('locale_mode', mode);
  }

  private appearanceMenuOptions(isTheme: boolean): AppearanceMenuOption[] {
    const labels: AppStrings = this.strings();
    if (isTheme) {
      return [
        { value: THEME_MODES[0], label: labels.themeSystem },
        { value: THEME_MODES[1], label: labels.themeLight },
        { value: THEME_MODES[2], label: labels.themeDark },
      ];
    }
    return [
      { value: LANGUAGE_MODES[0], label: labels.languageSystem },
      { value: LANGUAGE_MODES[1], label: labels.languageZh },
      { value: LANGUAGE_MODES[2], label: labels.languageEn },
    ];
  }

  private languageLabel(): string {
    const s: AppStrings = this.strings();
    if (this.localeMode === 'zh') {
      return s.languageZh;
    }
    if (this.localeMode === 'en') {
      return s.languageEn;
    }
    return s.languageSystem;
  }

  private themeLabel(): string {
    const s: AppStrings = this.strings();
    if (this.themeMode === 'light') {
      return s.themeLight;
    }
    if (this.themeMode === 'dark') {
      return s.themeDark;
    }
    return s.themeSystem;
  }

  private transportAvailable(): boolean {
    return this.transport !== null && this.transport.available;
  }

  private transportReason(): string {
    return this.transport !== null ? this.transport.unavailableReason : '';
  }

  private headerHeight(): number {
    return this.safeTop + HEADER_ROW_HEIGHT;
  }

  // STACK 标题覆盖真实滚动视口；状态栏让位只算在标题和滚动内容的首项内。
  private pageTopInset(): number {
    return this.headerHeight() + 8;
  }

  private titleOptions(): NavigationTitleOptions {
    return {
      barStyle: BarStyle.STACK,
      systemMaterial: titleMaterial(),
      scrollEffectOptions: { scrollEffectType: ScrollEffectType.GRADUAL_BLUR },
    };
  }

  private bottomInset(): number {
    return Math.max(24, this.safeBottom + 16);
  }

  private openExternal(url: string): void {
    const failed: string = this.locale === 'en' ? 'Failed to open link' : '外链打开失败，请稍后重试';
    if (this.ctx === null) {
      this.showToast(failed);
      return;
    }
    this.ctx.openLink(url).catch(() => {
      this.showToast(failed);
    });
  }

  private pillFallback(): ResourceColor {
    return immersiveSupported() ? Color.Transparent : this.palette().surface2;
  }

  private log(line: string): void {
    const now: Date = new Date();
    const stamp: string = `${pad2(now.getHours())}:${pad2(now.getMinutes())}:${pad2(now.getSeconds())}`;
    this.logs = this.logs.concat(`${stamp}  ${line}`);
    if (this.logs.length > 200) {
      this.logs = this.logs.slice(this.logs.length - 200);
    }
  }

  private visibleLogs(): string[] {
    return this.logs.length > 60 ? this.logs.slice(this.logs.length - 60) : this.logs;
  }

  private formatSize(bytes: number): string {
    return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  }

  private installHint(): string {
    const s: AppStrings = this.strings();
    if (this.connectedModel === '') {
      return s.installHintConnect;
    }
    if (this.targetStale) {
      return s.targetStaleHint;
    }
    if (this.hapPath === '') {
      return s.installHintPick;
    }
    return formatString(s.installHintReady, [this.hapName, this.connectedModel]);
  }

  private errorText(err: Error, fallback: string): string {
    return err.message !== '' ? err.message : fallback;
  }

  // 下拉刷新已移除：此前 Refresh 仅 sleep 300ms、无真实远端状态。
  // 如需刷新请用页面内按钮（连接/签名/续期），其 busy 状态即为真实状态。

  private refreshProfileMeta(): void {
    const auth: AuthService | null = this.auth;
    if (auth === null) {
      this.profileExpiresAt = 0;
      return;
    }
    if (this.signing !== null) {
      this.profileExpiresAt = this.signing.profileExpiresAt();
      return;
    }
    const raw: string = auth.getMeta('signing_profile_expires_at', '0');
    const value: number = Number.parseInt(raw, 10);
    this.profileExpiresAt = Number.isFinite(value) ? value : 0;
  }

  private refreshSigningState(): void {
    const auth: AuthService | null = this.auth;
    const signing: SigningService | null = this.signing;
    if (auth === null || signing === null || !this.storageReady) {
      return;
    }
    try {
      this.authMode = auth.getAuthMode();
      this.loggedIn = auth.hasHuaweiSession();
      this.usesIdeLogin = (auth.getClientId().trim() || this.bundledClientId()).startsWith('deveco.');
      this.huaweiLoginAvailable = auth.getClientId().trim() !== '' || this.bundledClientId() !== '';
      this.saKeyId = auth.getServiceAccountKeyId();
      this.saSubAccount = auth.getServiceAccountSubAccount();
      this.saConfigured = this.saKeyId !== '';
      this.saAppIdInput = auth.getAppId();
      this.oauthHasSecret = auth.hasClientSecret();
      this.importedReady = signing.isImportedReady();
      this.signingSource = signing.currentSource() === 'imported' ? 'imported' : 'online';
      this.signingReady = signing.hasCredentials();
      const renewal = signing.renewalStatus();
      this.renewalStatus = renewal.status;
      this.renewalDays = renewal.daysLeft;
      this.renewalSource = renewal.source;
      this.refreshProfileMeta();
    } catch (err) {
      this.markStorageUnavailable(err as Error);
    }
  }

  // 到期材料不可用于普通签装：导入材料引导重新导入，在线材料只保留明确的续签入口。
  private signingUsable(): boolean {
    return this.loggedIn && this.storageReady && this.signingReady && (this.signingSource !== 'imported' || this.renewalStatus !== 'expired');
  }

  private expiryGuideText(): string {
    const s: AppStrings = this.strings();
    return this.signingSource === 'imported' ?
      s.renewalExpired + ' ' + s.renewalHintImported : s.renewalExpired;
  }

  private accountSignedIn(): boolean {
    return this.loggedIn;
  }

  private async initAccount(): Promise<void> {
    const auth: AuthService | null = this.auth;
    const ctx: common.UIAbilityContext | null = this.ctx;
    const transport: HdcTransport | null = this.transport;
    if (auth === null || ctx === null || transport === null) {
      return;
    }
    // 恢复完成前不暴露任何旧登录/签名状态；归属冲突只在内存保留，不写入凭据或偏好。
    const clearConflict = (): void => {
      this.legacyConflictPending = false;
      this.legacyConflictKeyId = '';
      this.legacyConflictSubAccount = '';
      this.legacyConflictPreviousAppId = '';
      this.legacyConflictAppIdInput = '';
      this.legacyConflictError = '';
      this.legacyConflictMessage = '';
    };
    const refreshConflict = (): void => {
      // 只有 AuthService 明确报告归属冲突才进入确认流程；普通读取/存储错误仍走重试。
      try {
        const conflict = auth.getLegacyAppIdConflict();
        if (conflict !== null && conflict.required) {
          this.legacyConflictPending = true;
          this.legacyConflictKeyId = conflict.keyId;
          this.legacyConflictSubAccount = conflict.subAccount;
          this.legacyConflictPreviousAppId = conflict.previousAppId;
          this.legacyConflictAppIdInput = '';
          this.legacyConflictError = '';
          this.legacyConflictMessage = '';
          return;
        }
      } catch (ignored) {
      }
      clearConflict();
    };
    try {
      await auth.init();
      if (this.signing === null) {
        this.signing = new SigningService(ctx, transport, auth);
      }
      // 必须先等提交日志恢复、迁移与残留回收完成，再开放页面状态和签装按钮。
      await this.signing.initializeRecovery();
      try {
        const rows: RecentApp[] = JSON.parse(auth.getMeta('recent_installs', '[]')) as RecentApp[];
        this.recent = rows.filter((row: RecentApp) => /^[a-f0-9]{64}$/.test(row.device) &&
          /^hap-[0-9]+-[0-9]+[.]hap$/.test(row.file) && typeof row.bundle === 'string' &&
          typeof row.model === 'string' && Number.isFinite(row.expires)).slice(0, 20);
      } catch (err) {
        this.recent = [];
      }
      if (!this.storageCleanupDone) {
        try {
          // 仅在偏好存储确认就绪后清理历史残留会话；选材过程中不再全局清扫。
          cleanupStaleImports(ctx);
        } catch (err) {
        }
        this.storageCleanupDone = true;
      }
      this.storageReady = true;
      this.storageError = '';
      clearConflict();
      this.clientIdInput = auth.getClientId();
      this.redirectInput = auth.getRedirectUri();
      this.refreshSigningState();
      if (this.loggedIn) {
        try {
          await auth.requireHuaweiSession();
        } catch (err) {
          this.loggedIn = false;
          this.accountError = this.locale === 'en' ? 'Sign in again to continue.' : '请重新登录华为账号。';
        }
      }
    } catch (err) {
      this.markStorageUnavailable(err as Error);
      refreshConflict();
    }
  }

  private async saveAccountConfig(clearSecret: boolean = false): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy || this.busy) {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    const s: AppStrings = this.strings();
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      await auth.saveConfig(this.clientIdInput, this.redirectInput,
        clearSecret ? '' : this.oauthSecretInput, clearSecret);
      this.clientIdInput = auth.getClientId();
      this.redirectInput = auth.getRedirectUri();
      if (clearSecret) {
        this.oauthSecretInput = '';
      }
      this.refreshSigningState();
      this.accountMessage = s.configSaved;
    } catch (err) {
      this.accountError = this.errorText(err as Error, s.configMissing);
    } finally {
      this.accountBusy = false;
    }
  }

  private async switchAuthMode(mode: string): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy || this.busy) {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    this.accountError = '';
    this.accountMessage = '';
    try {
      await auth.setAuthMode(mode);
      this.refreshSigningState();
    } catch (err) {
      this.accountError = this.errorText(err as Error, this.strings().signInstallFailed);
    }
  }

  private async saveAgcAppId(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy || this.busy) {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    const s: AppStrings = this.strings();
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      await auth.saveAppId(this.saAppIdInput);
      this.refreshSigningState();
      this.accountMessage = s.configSaved;
    } catch (err) {
      this.accountError = this.errorText(err as Error, s.configMissing);
    } finally {
      this.accountBusy = false;
    }
  }

  private async pickServiceAccountJson(): Promise<void> {
    const ctx: common.UIAbilityContext | null = this.ctx;
    if (ctx === null) {
      return;
    }
    this.accountError = '';
    this.accountMessage = '';
    try {
      const picked: PickedMaterial | null = await pickMaterial(ctx, '.json', 'service-account.json');
      if (picked !== null) {
        // 只替换 SA 槽位并释放其旧会话，其他选材槽位不受影响。
        const change = slotReplaced(this.pendingSlots(), 'saJson', picked.path);
        this.releaseSlotPaths(change.release);
        this.applySlotChange(change.slots);
        this.saJsonName = picked.fileName;
      }
    } catch (err) {
      this.accountError = this.errorText(err as Error, this.strings().saPickFileFailed);
    }
  }

  private async importServiceAccount(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy || this.saJsonPath === '') {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    const s: AppStrings = this.strings();
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      const text: string = fs.readTextSync(this.saJsonPath);
      await auth.importServiceAccount(text, this.saAppIdInput);
      // 导入成功按会话释放 SA 暂存。
      this.dropSlotFiles('sa');
      this.refreshSigningState();
      this.accountMessage = s.saImportDone;
    } catch (err) {
      // 导入失败同样释放 SA 会话，避免损坏暂存残留；用户重选后再试。
      this.dropSlotFiles('sa');
      this.accountError = this.errorText(err as Error, s.saPickFileFailed);
    } finally {
      this.accountBusy = false;
    }
  }

  private async clearServiceAccount(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy || this.busy) {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    const s: AppStrings = this.strings();
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      await auth.clearServiceAccount();
      this.refreshSigningState();
      this.accountMessage = s.configSaved;
    } catch (err) {
      this.accountError = this.errorText(err as Error, s.signInstallFailed);
    } finally {
      this.accountBusy = false;
    }
  }

  private async pickImportP12(): Promise<void> {
    const ctx: common.UIAbilityContext | null = this.ctx;
    if (ctx === null) {
      return;
    }
    this.importError = '';
    this.importMessage = '';
    try {
      const picked: PickedMaterial | null = await pickMaterial(ctx, '.p12', 'source.p12');
      if (picked !== null) {
        // 只替换 p12 槽位并释放其旧会话，p7b 与 SA JSON 会话保留。
        const change = slotReplaced(this.pendingSlots(), 'p12', picked.path);
        this.releaseSlotPaths(change.release);
        this.applySlotChange(change.slots);
        this.p12Name = picked.fileName;
      }
    } catch (err) {
      this.importError = this.errorText(err as Error, this.strings().saPickFileFailed);
    }
  }

  private async pickImportP7b(): Promise<void> {
    const ctx: common.UIAbilityContext | null = this.ctx;
    if (ctx === null) {
      return;
    }
    this.importError = '';
    this.importMessage = '';
    try {
      const picked: PickedMaterial | null = await pickMaterial(ctx, '.p7b', 'source.p7b');
      if (picked !== null) {
        // 只替换 p7b 槽位并释放其旧会话，p12 与 SA JSON 会话保留。
        const change = slotReplaced(this.pendingSlots(), 'p7b', picked.path);
        this.releaseSlotPaths(change.release);
        this.applySlotChange(change.slots);
        this.p7bName = picked.fileName;
      }
    } catch (err) {
      this.importError = this.errorText(err as Error, this.strings().saPickFileFailed);
    }
  }

  private async importSigningMaterials(): Promise<void> {
    const signing: SigningService | null = this.signing;
    if (signing === null || this.importBusy) {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    const s: AppStrings = this.strings();
    if (this.p12Path === '' || this.p7bPath === '' || this.p12Password === '') {
      this.importError = s.importSigningMissing;
      return;
    }
    this.importBusy = true;
    this.importError = '';
    this.importMessage = '';
    try {
      await signing.importMaterials(this.p12Path, this.p12Password, this.p7bPath);
      // 导入成功按会话释放 p12/p7b 暂存（SA 槽位不受影响）。
      this.dropSlotFiles('signing');
      this.p12Password = '';
      this.refreshSigningState();
      this.importMessage = s.importSigningDone;
    } catch (err) {
      // 导入失败同样释放本次会话暂存：旧生效材料已由服务侧保留，重选后再试。
      this.dropSlotFiles('signing');
      this.importError = this.errorText(err as Error, s.signInstallFailed);
    } finally {
      this.importBusy = false;
    }
  }

  private async clearImportedSigning(): Promise<void> {
    const signing: SigningService | null = this.signing;
    if (signing === null || this.importBusy) {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    this.importBusy = true;
    this.importError = '';
    this.importMessage = '';
    try {
      await signing.clearImported();
      this.refreshSigningState();
    } catch (err) {
      this.importError = this.errorText(err as Error, this.strings().signInstallFailed);
    } finally {
      this.importBusy = false;
    }
  }

  private async switchSigningSource(useOnline: boolean): Promise<void> {
    const signing: SigningService | null = this.signing;
    if (signing === null || this.importBusy || this.busy) {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    this.importBusy = true;
    this.importError = '';
    this.importMessage = '';
    try {
      if (useOnline) {
        await signing.switchToOnline();
      } else {
        await signing.switchToImported();
      }
      this.refreshSigningState();
      this.importMessage = useOnline ? this.strings().sourceSwitchedOnline :
        this.strings().sourceSwitchedImported;
    } catch (err) {
      this.importError = this.errorText(err as Error, this.strings().signInstallFailed);
      this.refreshSigningState();
    } finally {
      this.importBusy = false;
    }
  }

  private bundledClientId(): string {
    try {
      const manager = this.getUIContext().getHostContext()?.resourceManager;
      const ide: string = manager?.getStringSync($r('app.string.deveco_app_id').id).trim() ?? '';
      const oauth: string = manager?.getStringSync($r('app.string.oauth_client_id').id).trim() ?? '';
      if (oauth !== '') { return oauth; }
      return /^[0-9]{1,64}$/.test(ide) ? 'deveco.' + ide : '';
    } catch (err) {
      return '';
    }
  }

  private async startHuaweiLogin(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy || this.busy || this.importBusy || this.waitingLogin || this.loggedIn) {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    const s: AppStrings = this.strings();
    const epoch: number = ++this.loginEpoch;
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      if (auth.getAuthMode() === AUTH_MODE_SERVICE_ACCOUNT) {
        await auth.setAuthMode('oauth');
        this.refreshSigningState();
      }
      if (auth.getClientId() === '') {
        const publicId: string = this.bundledClientId();
        if (publicId.trim() === '') {
          this.accountError = this.locale === 'en' ? 'Huawei sign-in is unavailable in this build.' : '此版本暂未开通华为登录，暂时无法安装应用。';
          return;
        }
        await auth.saveConfig(publicId, '');
        this.clientIdInput = auth.getClientId();
      }
      if (!loginResultIsCurrent(epoch, this.loginEpoch)) { return; }
      const mode: string = await auth.beginLogin();
      if (!loginResultIsCurrent(epoch, this.loginEpoch)) { return; }
      this.loginMode = mode;
      this.manualCode = '';
      if (mode === 'auto') {
        this.waitingLogin = true;
        this.loginDeadline = Date.now() + 180000;
        this.accountMessage = s.signingInWaiting;
        this.pollLoginLoop(this.loginEpoch);
      } else {
        this.waitingLogin = false;
        this.accountMessage = '';
      }
    } catch (err) {
      if (!loginResultIsCurrent(epoch, this.loginEpoch)) { return; }
      this.waitingLogin = false;
      this.loginMode = '';
      this.accountError = this.errorText(err as Error, s.configMissing);
    } finally {
      if (loginResultIsCurrent(epoch, this.loginEpoch)) { this.accountBusy = false; }
    }
  }

  private finishLogin(): void {
    this.waitingLogin = false;
    this.loginMode = '';
    this.manualCode = '';
    this.accountError = '';
    this.accountMessage = '';
    this.refreshSigningState();
    if (this.loggedIn) {
      this.showToast(this.strings().loginDone);
      this.reconnectKnownDevice();
    } else {
      this.accountError = this.strings().accountStatusLoggedOut;
    }
  }

  private async pollLoginLoop(epoch: number): Promise<void> {
    const s: AppStrings = this.strings();
    while (this.waitingLogin && loginResultIsCurrent(epoch, this.loginEpoch)) {
      await sleep(700);
      if (!this.waitingLogin || !loginResultIsCurrent(epoch, this.loginEpoch)) {
        break;
      }
      if (Date.now() >= this.loginDeadline) {
        this.cancelHuaweiLogin();
        this.accountError = this.locale === 'en' ? 'Authorization timed out. Sign in again when ready.' : '授权等待已超时，请准备好后重新登录。';
        break;
      }
      const auth: AuthService | null = this.auth;
      if (auth === null) {
        this.waitingLogin = false;
        break;
      }
      try {
        const outcome = await auth.pollLogin();
        if (!loginResultIsCurrent(epoch, this.loginEpoch)) { return; }
        if (outcome.kind === 'pending') {
          continue;
        }
        this.waitingLogin = false;
        if (outcome.kind === 'success') {
          this.finishLogin();
        } else {
          this.loginMode = '';
          this.accountError = outcome.message !== '' ? outcome.message : s.signInstallFailed;
          this.accountMessage = '';
        }
      } catch (err) {
        if (!loginResultIsCurrent(epoch, this.loginEpoch)) { return; }
        this.cancelHuaweiLogin();
        this.accountError = this.errorText(err as Error, s.signInstallFailed);
      }
    }
  }

  private cancelHuaweiLogin(): void {
    if (this.auth !== null && !this.auth.cancelLogin()) {
      this.accountMessage = this.locale === 'en' ? 'Finishing secure account storage…' : '正在安全保存登录结果，请稍候…';
      return;
    }
    this.loginEpoch += 1;
    this.manualCode = '';
    this.waitingLogin = false;
    this.loginMode = '';
    this.accountMessage = '';
    this.accountError = '';
  }

  private async submitManualCode(): Promise<void> {
    const auth: AuthService | null = this.auth;
    const code: string = this.manualCode.trim();
    if (auth === null || this.accountBusy || this.busy || code === '') {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    const s: AppStrings = this.strings();
    const epoch: number = this.loginEpoch;
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      await auth.submitCode(code);
      if (!loginResultIsCurrent(epoch, this.loginEpoch)) { return; }
      this.finishLogin();
    } catch (err) {
      if (!loginResultIsCurrent(epoch, this.loginEpoch)) { return; }
      this.accountError = this.errorText(err as Error, s.signInstallFailed);
    } finally {
      if (loginResultIsCurrent(epoch, this.loginEpoch)) { this.accountBusy = false; }
    }
  }

  private confirmSignOut(): void {
    this.getUIContext().showAlertDialog({
      title: this.strings().signOut,
      message: this.strings().signOutHint,
      alignment: DialogAlignment.Center,
      buttons: [
        { value: this.strings().cancel, action: () => {} },
        { value: this.strings().signOut, fontColor: this.palette().error, action: () => { this.logoutHuawei(); } }
      ]
    });
  }

  private async logoutHuawei(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy || this.busy) {
      return;
    }
    if (this.rejectIfStorageUnavailable(true)) {
      return;
    }
    const s: AppStrings = this.strings();
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      this.loginEpoch += 1;
      await auth.logout();
      this.connectEpoch += 1;
      this.connectedModel = '';
      this.connectedEndpoint = '';
      this.confirmedIdentity = '';
      this.address = '';
      this.targetStale = false;
      this.resetSelection();
      this.error = '';
      this.loggedIn = false;
      this.waitingLogin = false;
      this.loginMode = '';
      this.manualCode = '';
      this.profileExpiresAt = 0;
      this.accountMessage = '';
      this.showToast(s.logoutDone);
      this.refreshSigningState();
    } catch (err) {
      this.accountError = this.errorText(err as Error, s.signInstallFailed);
    } finally {
      this.accountBusy = false;
    }
  }

  private profileDate(): string {
    if (this.profileExpiresAt <= 0) {
      return '';
    }
    return new Date(this.profileExpiresAt * 1000).toLocaleDateString();
  }

  private handleSigningLog(event: string, detail: string): void {
    const phase = installPhase(event, this.locale === 'en');
    if (phase !== null) {
      this.installProgress = Math.max(this.installProgress, phase.percent);
      if (!this.installCancelRequested) { this.installStage = phase.label; }
    }
    const s: AppStrings = this.strings();
    if (event === 'reading_udid') {
      this.log(s.logReadingUdid);
    } else if (event === 'parsing_bundle') {
      this.log(formatString(s.logParsingBundle, [detail]));
    } else if (event === 'udid') {
      this.log(formatString(s.logUdid, [detail]));
    } else if (event === 'bundle') {
      this.log(formatString(s.logBundle, [detail]));
    } else if (event === 'request_device') {
      this.log(s.logRequestDevice);
    } else if (event === 'request_cert') {
      this.log(s.logRequestCert);
    } else if (event === 'request_profile') {
      this.log(s.logRequestProfile);
    } else if (event === 'profile_ready') {
      this.log(formatString(s.logProfileReady, [detail]));
    } else if (event === 'profile_cached') {
      this.log(s.logProfileCached);
    } else if (event === 'signing') {
      this.log(formatString(s.logSigning, [detail]));
    } else if (event === 'signed') {
      this.log(s.logSigned);
    } else if (event === 'output' && detail !== '') {
      this.log(detail);
    }
  }

  private resetSelection(): void {
    this.selectedForDevice = '';
    this.hapName = '';
    this.hapPath = '';
    this.hapBundle = '';
    this.hapDigest = '';
    this.hapSize = 0;
    this.installed = false;
    this.message = '';
    this.installStage = '';
    this.installProgress = 0;
  }

  private deviceReady(): boolean {
    return this.storageReady && this.loggedIn && this.transportAvailable() &&
      !this.targetStale && this.connectedModel !== '' && this.confirmedIdentity !== '' &&
      resolveInstallTarget(this.address, this.connectedEndpoint).ok;
  }

  private async pickHapFile(): Promise<void> {
    const transport: HdcTransport | null = this.transport;
    if (this.busy || this.accountBusy || this.ctx === null || transport === null ||
      !this.deviceReady() || this.auth === null || !this.auth.hasHuaweiSession()) {
      return;
    }
    const s: AppStrings = this.strings();
    this.installStage = '';
    this.installProgress = 0;
    this.busy = true;
    this.error = '';
    this.message = '';
    try {
      const identity: string = this.confirmedIdentity;
      const target: string = this.connectedEndpoint;
      try {
        const id: string = (await transport.udid(target)).trim();
        if (id === '' || sha256Hex(id) !== identity) {
          throw new Error(s.targetStaleHint);
        }
      } catch (err) {
        this.confirmedIdentity = '';
        this.connectedModel = '';
        this.connectedEndpoint = '';
        this.error = s.targetStaleHint;
        return;
      }
      if (!this.deviceReady() || this.confirmedIdentity !== identity) { return; }
      // 异步复制进度以日志呈现：大 HAP 复制期间 busy 保持，UI 不被同步阻塞。
      const info: HapInfo | null = await pickHap(this.ctx, (stage: HapCopyStage) => {
        this.log(stage === 'copying' ? this.strings().hapCopying : this.strings().hapVerifying);
      });
      if (info !== null && this.deviceReady() && this.confirmedIdentity === identity) {
        this.selectedForDevice = identity;
        this.hapName = info.fileName;
        this.hapPath = info.path;
        this.hapSize = info.size;
        this.hapDigest = info.sha256;
        this.hapBundle = '';
        this.installed = false;
        this.log(formatString(s.logSelected, [info.fileName, this.formatSize(info.size)]));
        try {
          this.hapBundle = await transport.hapBundleName(info.path);
        } catch (err) {
          this.hapBundle = '';
        }
      }
    } catch (err) {
      this.error = this.errorText(err as Error, s.readHapFailed);
    } finally {
      this.busy = false;
    }
  }

  private async connect(expected: string = ''): Promise<void> {
    const endpoint: string = this.address.trim();
    const transport: HdcTransport | null = this.transport;
    if (this.busy || !this.storageReady || !this.loggedIn || endpoint === '' || transport === null) {
      return;
    }
    const s: AppStrings = this.strings();
    this.installStage = '';
    this.installProgress = 0;
    this.busy = true;
    this.error = '';
    this.message = '';
    // 每次发起递增令牌，迟到返回用令牌鉴别后丢弃，不覆盖新目标。
    this.connectEpoch += 1;
    const token: number = this.connectEpoch;
    try {
      this.log(formatString(s.logConnecting, [endpoint]));
      this.confirmedIdentity = '';
      const model: string = (await transport.connect(endpoint)).trim() || endpoint;
      const id: string = (await transport.udid(endpoint)).trim();
      const identity: string = sha256Hex(id);
      if (id === '' || (expected !== '' && identity !== expected)) {
        throw new Error(this.locale === 'en' ? 'Device changed. Confirm the new connection.' : '设备已变化，请核对后重新连接。');
      }
      const applied = applyConnectResult(token, this.connectEpoch, true, endpoint, model);
      if (applied === null) {
        return;
      }
      if (this.selectedForDevice !== '' && this.selectedForDevice !== identity) {
        this.resetSelection();
      }
      this.confirmedIdentity = identity;
      if (this.auth !== null) {
        try {
          await this.auth.setMeta('confirmed_target', JSON.stringify([endpoint, identity]));
        } catch (err) {
          this.log(this.locale === 'en' ? 'Could not remember the device.' : '未能记住设备。');
        }
      }
      if (token !== this.connectEpoch) { return; }
      this.connectedModel = applied.model;
      this.connectedEndpoint = applied.endpoint;
      this.installed = applied.installed;
      this.targetStale = false;
      this.message = '';
      this.log(formatString(s.logConnected, [applied.model]));
    } catch (err) {
      const applied = applyConnectResult(token, this.connectEpoch, false, endpoint, '');
      if (applied === null) {
        return;
      }
      // 连接失败清旧可操作状态：目标/机型/完成标志/提示一并清空。
      this.connectedModel = applied.model;
      this.connectedEndpoint = applied.endpoint;
      this.installed = applied.installed;
      this.targetStale = false;
      this.message = '';
      this.error = this.errorText(err as Error, s.connectFailed);
    } finally {
      this.busy = false;
    }
  }

  private async saveRecent(rows: RecentApp[]): Promise<void> {
    if (this.auth === null) {
      return;
    }
    try {
      const list: RecentApp[] = rows.slice(0, 20);
      await this.auth.setMeta('recent_installs', JSON.stringify(list));
      this.recent = list;
    } catch (err) {
      this.log(this.locale === 'en' ? 'Could not save install history.' : '未能保存应用记录。');
    }
  }

  private cancelInstall(): void {
    if (!this.busy || this.installStage === '' || this.installProgress >= 85) { return; }
    this.installCancelRequested = true;
    this.installStage = this.locale === 'en' ? 'Stopping after the current safe step…' : '正在等待当前步骤安全收尾…';
  }

  private async signAndInstall(forceRenew: boolean = false, previous?: RecentApp): Promise<void> {
    const transport: HdcTransport | null = this.transport;
    const signing: SigningService | null = this.signing;
    const path: string = previous && this.ctx ? this.ctx.filesDir + '/hap/' + previous.file : this.hapPath;
    if (this.busy || path === '' || transport === null || signing === null) {
      return;
    }
    if (this.rejectIfStorageUnavailable(false)) {
      return;
    }
    // Legacy entries stay visible, but must never silently renew a replacement package/account.
    if (previous !== undefined && (previous.source !== 'online' || !/^[a-f0-9]{64}$/.test(previous.inputSha256 || '') ||
      !/^[a-f0-9]{64}$/.test(previous.sourceBinding || ''))) {
      this.error = this.locale === 'en' ? 'Select the original HAP again. This older record has no input/account binding.' :
        '此旧记录缺少原包或账号绑定，请重新选择原 HAP 后安装。';
      return;
    }
    // 调用前复核目标并锁定本次目标与来源：偏离或未连接直接返回。
    const check = resolveInstallTarget(this.address, this.connectedEndpoint);
    if (!check.ok) {
      this.installed = false;
      this.message = '';
      this.error = check.stale ? this.strings().targetStaleHint : this.strings().installHintConnect;
      return;
    }
    const target: string = check.target;
    const s: AppStrings = this.strings();
    // 点击时先重读真实来源；如果与用户刚才看到的来源不同，只更新页面并要求再次确认。
    const displayedSource: string = this.signingSource;
    this.refreshSigningState();
    if (this.rejectIfStorageUnavailable(false)) {
      return;
    }
    const confirmedSource: string = this.signingSource;
    if (confirmedSource === '' || confirmedSource !== displayedSource) {
      this.error = this.locale === 'en' ?
        'The signing source has changed. Review the updated source and click again to confirm.' :
        '签名材料来源已变更，请确认更新后的来源，再次点击签装以继续。';
      return;
    }
    if (!this.loggedIn || this.auth === null || !this.auth.hasHuaweiSession()) {
      this.error = s.signingNeedLogin;
      return;
    }
    const epoch: number = (Number.isSafeInteger(this.installEpoch) ? this.installEpoch : 0) + 1;
    this.installEpoch = epoch;
    this.installProgress = 0;
    this.installStage = '';
    this.installCancelRequested = false;
    this.installed = false;
    this.busy = true;
    this.error = '';
    this.message = '';
    try {
      if (this.confirmedIdentity === '' || sha256Hex((await transport.udid(target)).trim()) !== this.confirmedIdentity) {
        this.targetStale = true;
        this.confirmedIdentity = '';
        throw new Error(s.targetStaleHint);
      }
      if (forceRenew) {
        signing.invalidateProfile();
      }
      const eventLog: EventLog = (event: string, detail: string): void => {
        if (epoch === this.installEpoch) { this.handleSigningLog(event, detail); }
      };
      const result: SignResult = await signing.signAndInstall(
        target, this.connectedModel, path, previous ? previous.bundle : this.hapName, eventLog, confirmedSource,
        previous ? previous.device : '', previous ? previous.bundle : '',
        (): boolean => this.installCancelRequested || epoch !== this.installEpoch,
        previous ? (previous.inputSha256 || '') : this.hapDigest, previous ? (previous.sourceBinding || '') : '');
      if (epoch !== this.installEpoch) { return; }
      this.installed = previous === undefined;
      if (result.deviceId === '') {
        this.message = this.locale === 'en' ? 'Installed with the original signature.' : '已保留原签名安装。';
        return;
      }
      this.profileExpiresAt = result.expiresAt;
      const file: string = path.substring(path.lastIndexOf('/') + 1);
      if (result.deviceId && /^hap-[0-9]+-[0-9]+[.]hap$/.test(file)) {
        const row: RecentApp = { file: file, bundle: result.bundleName, model: this.connectedModel,
          device: result.deviceId, expires: result.expiresAt,
          inputSha256: result.inputSha256, sourceBinding: result.sourceBinding, source: confirmedSource };
        const items: RecentApp[] = this.recent.filter((item: RecentApp) =>
          item.device !== row.device || item.bundle !== row.bundle || item.source !== row.source);
        items.unshift(row);
        await this.saveRecent(items);
      }
      this.message = result.expiresAt > 0 ?
        (this.locale === 'en' ? 'Installed · Signed until ' : '安装成功 · 签名有效至 ') + this.profileDate() : s.signInstallDone;
      if (previous && result.expiresAt <= previous.expires) {
        this.message += this.locale === 'en' ? ' · Expiry did not extend.' : ' · 有效期未延长';
      }
      this.log(this.message);
    } catch (err) {
      if (epoch !== this.installEpoch) { return; }
      if ((err as Error).message === 'YHELPER_INSTALL_CANCELLED') {
        this.message = this.locale === 'en' ? 'Further signing and installation stopped. Completed materials are preserved.' : '已停止后续签名和安装，已完成的签名材料已保留。';
        this.error = '';
      } else { this.error = this.errorText(err as Error, s.signInstallFailed); }
    } finally {
      if (epoch === this.installEpoch) { this.busy = false; this.refreshSigningState(); }
    }
  }

  @Builder
  StorageGateBanner() {
    if (!this.storageReady) {
      Column({ space: 8 }) {
        Text(this.storageError !== '' ? this.storageError : this.strings().refreshFailed)
          .fontSize(12.5)
          .fontColor(this.palette().error)
          .lineHeight(18)
          .width('100%')
        Button(this.locale === 'en' ? 'Retry' : '重试')
          .enabled(!this.busy && !this.accountBusy)
          .width('100%')
          .height(38)
          .fontSize(13)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.palette().primary)
          .backgroundColor(this.palette().primaryContainer)
          .borderRadius(12)
          .onClick(() => {
            this.retryStorage();
          })
      }
      .alignItems(HorizontalAlign.Start)
      .width('100%')
      .padding(14)
      .backgroundColor(this.palette().surface)
      .borderRadius(18)
    }
  }

  @Builder
  LegacyRebindGate() {
    Column({ space: 12 }) {
      Text(this.strings().legacyRebindTitle)
        .fontSize(15)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.palette().fg)
        .width('100%')
      Text(this.storageError !== '' ? this.storageError : this.strings().refreshFailed)
        .fontSize(12.5)
        .fontColor(this.palette().error)
        .lineHeight(18)
        .width('100%')
      Text(this.strings().legacyRebindDescription)
        .fontSize(12.5)
        .fontColor(this.palette().muted)
        .lineHeight(19)
        .width('100%')
      Text(this.strings().legacyRebindIdentityLabel)
        .fontSize(12)
        .fontColor(this.palette().muted)
        .width('100%')
      Text(`${this.legacyConflictKeyId} / ${this.legacyConflictSubAccount}`)
        .fontSize(13.5)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.palette().fg)
        .width('100%')
      Text(this.strings().legacyRebindPreviousLabel)
        .fontSize(12)
        .fontColor(this.palette().muted)
        .lineHeight(18)
        .width('100%')
      Text(this.legacyConflictPreviousAppId !== '' ? this.legacyConflictPreviousAppId : '—')
        .fontSize(13)
        .fontColor(this.palette().muted)
        .width('100%')
      Text(this.strings().legacyRebindSafetyNote)
        .fontSize(12)
        .fontColor(this.palette().muted)
        .lineHeight(18)
        .width('100%')
      Text(this.strings().legacyRebindAppIdLabel)
        .fontSize(12.5)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.palette().fg)
        .width('100%')
      TextInput({ placeholder: this.strings().legacyRebindAppIdPlaceholder, text: this.legacyConflictAppIdInput })
        .onChange((value: string) => {
          this.legacyConflictAppIdInput = value;
          if (this.legacyConflictError !== '') {
            this.legacyConflictError = '';
          }
        })
        .enabled(!this.accountBusy)
        .width('100%')
        .height(44)
        .fontSize(14)
        .fontColor(this.palette().fg)
        .placeholderColor(this.palette().placeholder)
        .backgroundColor(this.palette().surface2)
        .borderRadius(12)
        .padding({ left: 14, right: 14 })
      Button(this.strings().legacyRebindConfirm)
        .enabled(!this.accountBusy && this.legacyConflictAppIdInput.trim() !== '')
        .width('100%')
        .height(40)
        .fontSize(13)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.palette().onPrimary)
        .backgroundColor(this.palette().primary)
        .borderRadius(12)
        .onClick(() => {
          this.confirmLegacyRebind();
        })
      if (this.legacyConflictError !== '') {
        Text(this.legacyConflictError)
          .fontSize(12)
          .fontColor(this.palette().error)
          .lineHeight(18)
          .width('100%')
      }
      if (this.legacyConflictMessage !== '') {
        Text(this.legacyConflictMessage)
          .fontSize(12)
          .fontColor(this.palette().primary)
          .lineHeight(18)
          .width('100%')
      }
    }
    .alignItems(HorizontalAlign.Start)
    .width('100%')
    .padding(16)
    .backgroundColor(this.palette().surface)
    .borderRadius(18)
  }

  @Builder
  IconAction(symbol: Resource, label: string, action: () => void) {
    Row() {
      SymbolGlyph(symbol)
        .fontSize(24)
        .fontColor([this.palette().fg])
        .renderingStrategy(SymbolRenderingStrategy.SINGLE)
    }
    .width(44)
    .height(44)
    .borderRadius(22)
    .justifyContent(FlexAlign.Center)
    .backgroundColor(this.pillFallback())
    .systemMaterial(controlMaterial())
    .focusable(true)
    .accessibilityRole(AccessibilityRoleType.BUTTON)
    .accessibilityText(label)
    .onClick(action)
  }

  // 路由表 Builder：settings 与 main 各包一层 NavDestination。
  // 设置被子页覆盖时保留父页状态，离开开发者选项时释放未导入的文件。
  @Builder
  PageMap(name: string, param: Object) {
    if (name === 'settings') {
      NavDestination() {
        this.SettingsPage()
      }
      .title({ builder: this.SettingsHeader, height: this.headerHeight() }, this.titleOptions())
      .hideBackButton(true)
      .backgroundColor(this.palette().bg)
      .onShown(() => { this.activeTab = 1; })
      .onDisAppear(() => { this.activeTab = 0; })
      .onBackPressed((): boolean => {
        this.activeTab = 0;
        return false;
      })
    } else if (name === 'developer') {
      NavDestination() {
        this.DeveloperPage()
      }
      .title({ builder: this.DeveloperHeader, height: this.headerHeight() }, this.titleOptions())
      .hideBackButton(true)
      .backgroundColor(this.palette().bg)
      .onDisAppear(() => { this.releasePendingSessions(); })
    } else {
      NavDestination() {
        this.MainPage()
      }
    }
  }

  @LocalBuilder
  HomeHeader() {
    Row({ space: 12 }) {
      Image($r('app.media.logo'))
        .width(44)
        .height(44)
        .objectFit(ImageFit.Contain)
      Column({ space: 2 }) {
        Text(this.strings().appName)
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor(this.palette().fg)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(this.strings().appSubtitle)
          .fontSize(12)
          .fontColor(this.palette().muted)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
      this.IconAction($r('sys.symbol.gearshape_fill'), this.strings().settings, () => {
        this.goSettings();
      })
    }
    .width('100%')
    .height(this.headerHeight())
    .padding({ left: 20 + this.safeLeft, right: 20 + this.safeRight, top: this.safeTop })
    .alignItems(VerticalAlign.Center)
  }

  // 设置标题固定绑定目标栈，不再切换根 Navigation 的标题；
  // 目标页转场时始终有自己的原生返回触点和滚动渐进模糊。
  @LocalBuilder
  DeveloperHeader() {
    this.SubpageHeader(this.strings().developerOptions, () => { this.navPathStack.pop(); })
  }

  @LocalBuilder
  SettingsHeader() {
    this.SubpageHeader(this.strings().settingsTitle, () => { this.goMain(); })
  }

  @Builder
  SubpageHeader(title: string, back: () => void) {
    Row({ space: 12 }) {
      this.IconAction($r('sys.symbol.chevron_left'), this.strings().back, back)
      Text(title)
        .fontSize(24)
        .fontWeight(FontWeight.Bold)
        .fontColor(this.palette().fg)
        .layoutWeight(1)
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
    }
    .width('100%')
    .height(this.headerHeight())
    .padding({ left: 20 + this.safeLeft, right: 20 + this.safeRight, top: this.safeTop })
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  LinkRow($$: LinkRowParams) {
    Row({ space: 12 }) {
      Column({ space: 3 }) {
        Text($$.label)
          .fontSize(15)
          .fontColor(this.palette().fg)
          .width('100%')
        Text($$.hint)
          .fontSize(12)
          .fontColor(this.palette().muted)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .width('100%')
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
      SymbolGlyph($r('sys.symbol.chevron_right'))
        .fontSize(16)
        .fontColor([this.palette().muted])
    }
    .width('100%')
    .constraintSize({ minHeight: 56 })
    .padding({ left: 16, right: 14, top: 10, bottom: 10 })
    .alignItems(VerticalAlign.Center)
    .onClick(() => {
      this.openExternal($$.url);
    })
  }

  @Builder
  SectionTitle($$: SectionTitleParams) {
    Text($$.title)
      .fontSize(12)
      .fontWeight(FontWeight.Medium)
      .fontColor(this.palette().muted)
      .width('100%')
      .margin({ bottom: 8 })
  }

  @Builder
  InfoRow($$: InfoRowParams) {
    Row({ space: 12 }) {
      Text($$.label)
        .fontSize(14)
        .fontColor(this.palette().fg)
      Text($$.value)
        .fontSize(14)
        .fontColor(this.palette().fg)
        .layoutWeight(1)
        .textAlign(TextAlign.End)
        .maxLines(2)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
    }
    .width('100%')
    .constraintSize({ minHeight: 48 })
    .padding({ top: 10, bottom: 10 })
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  HomeAccountCard() {
    Column({ space: 12 }) {
      Row({ space: 10 }) {
        SymbolGlyph(this.loggedIn ? $r('sys.symbol.checkmark_circle_fill') : $r('sys.symbol.info_circle_fill'))
          .fontSize(18)
          .fontColor([this.palette().primary])
        Text(this.loggedIn ? this.strings().accountStatusLoggedIn : this.strings().homeHuaweiId)
          .fontSize(17)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.palette().fg)
          .layoutWeight(1)
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)

      if (this.waitingLogin || this.loginMode === 'manual') {
        this.LoginProgress()
      } else if (!this.loggedIn) {
        if (this.huaweiLoginAvailable) {
          if (this.usesIdeLogin) {
            Text(this.strings().ideLoginNotice).fontSize(13).fontColor(this.palette().muted).width('100%')
          }
          Button(this.strings().signInHuawei)
            .enabled(!this.busy && !this.accountBusy)
            .width('100%')
            .height(46)
            .fontSize(15)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.palette().onPrimary)
            .backgroundColor(this.palette().primary)
            .borderRadius(14)
            .onClick(() => { this.startHuaweiLogin(); })
        } else {
          Text(this.strings().homeHuaweiSetupHint)
            .fontSize(13)
            .fontColor(this.palette().muted)
            .width('100%')
        }
      }

      if (!this.loggedIn && this.accountError !== '') {
        Text(this.accountError)
          .fontSize(12.5)
          .fontColor(this.palette().onErrorContainer)
          .width('100%')
          .padding(12)
          .backgroundColor(this.palette().errorContainer)
          .borderRadius(12)
      }
    }
    .alignItems(HorizontalAlign.Start)
    .width('100%')
    .padding(16)
    .backgroundColor(this.palette().surface)
    .borderRadius(20)
  }

  @Builder
  MainPage() {
    // 无真实远端列表可刷新：移除 Refresh，下拉不再做假等待；滚动位置由 mainScroller 保持。
    Scroll(this.mainScroller) {
      Column({ space: 24 }) {
          if (!this.storageReady) {
            this.StorageGateBanner()
          }
          if (!this.transportAvailable() || this.renewalStatus === 'due' || this.renewalStatus === 'expired' ||
            this.error !== '') {
            Column() {
              if (!this.transportAvailable()) {
                Column({ space: 6 }) {
                  Row({ space: 8 }) {
                    SymbolGlyph($r('sys.symbol.exclamationmark_circle'))
                      .fontSize(18)
                      .fontColor([this.palette().onErrorContainer])
                    Text(this.strings().hdcUnavailableTitle)
                      .fontSize(14)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().onErrorContainer)
                      .layoutWeight(1)
                  }
                  .width('100%')
                  Text(this.transportReason() !== '' ? this.transportReason() : this.strings().hdcUnavailableBody)
                    .fontSize(12)
                    .fontColor(this.palette().onErrorContainer)
                    .lineHeight(18)
                    .width('100%')
                }
                .alignItems(HorizontalAlign.Start)
                .width('100%')
                .padding(14)
                .backgroundColor(this.palette().errorContainer)
                .borderRadius(18)
                .margin({ bottom: 12 })
              }
              if (this.renewalStatus === 'due' || this.renewalStatus === 'expired') {
                Column({ space: 8 }) {
                  Text(this.renewalStatus === 'expired' ? this.strings().renewalExpired :
                    formatString(this.strings().renewalDue, [`${this.renewalDays}`]))
                    .fontSize(13.5)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().onErrorContainer)
                    .lineHeight(19)
                    .width('100%')
                  if (this.renewalSource === 'imported') {
                    Text(this.strings().renewalHintImported)
                      .fontSize(12)
                      .fontColor(this.palette().onErrorContainer)
                      .lineHeight(18)
                      .width('100%')
                    Button(this.strings().renewGoSettings)
                      .height(38)
                      .fontSize(13)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().onErrorContainer)
                      .backgroundColor(this.palette().surface)
                      .borderRadius(12)
                      .onClick(() => {
                        this.goSettings();
                    })
                  }
                }
                .alignItems(HorizontalAlign.Start)
                .width('100%')
                .padding(14)
                .backgroundColor(this.palette().errorContainer)
                .borderRadius(18)
                .margin({ bottom: 12 })
              }
              if (this.error !== '') {
                Text(this.error)
                  .fontSize(13)
                  .fontColor(this.palette().onErrorContainer)
                  .width('100%')
                  .padding(14)
                  .backgroundColor(this.palette().errorContainer)
                  .borderRadius(18)
                  .margin({ bottom: 12 })
              }
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
          }
          if (this.storageReady) {
            this.HomeAccountCard()
          }
          if (this.loggedIn) {
            Column() {
              Column({ space: 12 }) {
                Row({ space: 10 }) {
                  SymbolGlyph($r('sys.symbol.link'))
                    .fontSize(18)
                    .fontColor([this.palette().primary])
                  Text(this.strings().connectTitle)
                    .fontSize(17)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().fg)
                    .layoutWeight(1)
                }
                .width('100%')
                .alignItems(VerticalAlign.Center)
                Text(this.strings().connectDesc)
                  .fontSize(12.5)
                  .fontColor(this.palette().muted)
                  .lineHeight(19)
                  .width('100%')
                TextInput({ placeholder: this.strings().addressPlaceholder, text: this.address })
                  .onChange((value: string) => {
                    this.address = value;
                    // 地址偏离已确认目标即禁用安装类操作并清完成标志。
                    const edit = onAddressEdited(value, this.connectedEndpoint, this.installed, this.message);
                    this.targetStale = edit.stale || (this.connectedEndpoint !== '' && this.confirmedIdentity === '');
                    this.installed = edit.installed;
                    this.message = edit.message;
                  })
                  .enabled(!this.busy && this.transportAvailable())
                  .width('100%')
                  .height(46)
                  .fontSize(14)
                  .fontColor(this.palette().fg)
                  .placeholderColor(this.palette().placeholder)
                  .backgroundColor(this.palette().surface2)
                  .borderRadius(14)
                  .padding({ left: 14, right: 14 })
                Button(this.connectedModel === '' ? this.strings().connect : this.strings().reconnect)
                  .enabled(!this.busy && this.transportAvailable() && this.address.trim() !== '')
                  .width('100%')
                  .height(46)
                  .fontSize(15)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette().onPrimary)
                  .backgroundColor(this.palette().primary)
                  .borderRadius(14)
                  .onClick(() => {
                    this.connect();
                  })
                if (this.deviceReady()) {
                  Row({ space: 6 }) {
                    SymbolGlyph($r('sys.symbol.checkmark_circle_fill'))
                      .fontSize(16)
                      .fontColor([this.palette().primary])
                    Text(formatString(this.strings().connected, [this.connectedModel]))
                      .fontSize(13)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().primary)
                      .layoutWeight(1)
                  }
                  .width('100%')
                  .alignItems(VerticalAlign.Center)
                }
              }
              .alignItems(HorizontalAlign.Start)
              .width('100%')
              .padding(16)
              .backgroundColor(this.palette().surface)
              .borderRadius(20)
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)

            if (this.deviceReady()) {
              Column() {
                Column({ space: 12 }) {
                  Row({ space: 10 }) {
                    SymbolGlyph($r('sys.symbol.doc_text_fill'))
                      .fontSize(18)
                      .fontColor([this.palette().primary])
                    Text(this.strings().pickTitle)
                      .fontSize(17)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().fg)
                      .layoutWeight(1)
                  }
                  .width('100%')
                  .alignItems(VerticalAlign.Center)
                  Button(this.strings().pickButton)
                    .enabled(!this.busy && !this.accountBusy && this.deviceReady())
                    .width('100%')
                    .height(46)
                    .fontSize(15)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().primary)
                    .backgroundColor(this.palette().primaryContainer)
                    .borderRadius(14)
                    .onClick(() => {
                      this.pickHapFile();
                    })
                  if (this.hapName !== '') {
                    Row({ space: 10 }) {
                      SymbolGlyph($r('sys.symbol.doc_text'))
                        .fontSize(20)
                        .fontColor([this.palette().muted])
                      Column({ space: 3 }) {
                        Text(this.hapName)
                          .fontSize(14)
                          .fontColor(this.palette().fg)
                          .width('100%')
                          .maxLines(2)
                          .textOverflow({ overflow: TextOverflow.Ellipsis })
                        if (this.hapBundle !== '') {
                          Text(formatString(this.strings().logBundle, [this.hapBundle]))
                            .fontSize(12)
                            .fontColor(this.palette().muted)
                            .width('100%')
                            .maxLines(1)
                            .textOverflow({ overflow: TextOverflow.Ellipsis })
                        }
                        Text(this.formatSize(this.hapSize))
                          .fontSize(12)
                          .fontColor(this.palette().muted)
                          .width('100%')
                      }
                      .layoutWeight(1)
                      .alignItems(HorizontalAlign.Start)
                    }
                    .width('100%')
                    .padding(12)
                    .backgroundColor(this.palette().surface2)
                    .borderRadius(14)
                    .alignItems(VerticalAlign.Center)
                  }
                }
                .alignItems(HorizontalAlign.Start)
                .width('100%')
                .padding(16)
                .backgroundColor(this.palette().surface)
                .borderRadius(20)
              }
              .width('100%')
              .alignItems(HorizontalAlign.Start)
            }

            if (this.deviceReady() && (this.hapPath !== '' || (this.busy && this.installStage !== ''))) {
              Column() {
                Column({ space: 12 }) {
                  Row({ space: 10 }) {
                    SymbolGlyph($r('sys.symbol.download_fill'))
                      .fontSize(18)
                      .fontColor([this.palette().primary])
                    Text(this.strings().installTitle)
                      .fontSize(17)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().fg)
                      .layoutWeight(1)
                  }
                  .width('100%')
                  .alignItems(VerticalAlign.Center)
                  Text(this.installHint())
                    .fontSize(12.5)
                    .fontColor(this.palette().muted)
                    .lineHeight(19)
                    .width('100%')
                  Button((this.locale === 'en' ? 'Install on ' : '安装到 ') + (this.connectedModel || (this.locale === 'en' ? 'device' : '设备')))
                    .enabled(!this.busy && this.storageReady && this.transportAvailable() && this.loggedIn && !this.targetStale &&
                      this.connectedModel !== '' && this.hapPath !== '')
                    .width('100%')
                    .height(46)
                    .fontSize(15)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().onPrimary)
                    .backgroundColor(this.palette().primary)
                    .borderRadius(14)
                    .onClick(() => {
                      this.signAndInstall();
                    })
                  if (this.busy) {
                    Column({ space: 10 }) {
                      LoadingProgress().width(26).height(26).color(this.palette().primary)
                      if (this.installStage !== '') {
                        Text(this.installStage).fontSize(13).fontColor(this.palette().muted).textAlign(TextAlign.Center)
                        Progress({ value: this.installProgress, total: 100, type: ProgressType.Linear })
                          .width('90%').color(this.palette().primary)
                        if (this.installProgress < 85) {
                          Text(this.locale === 'en' ? 'Cancellation waits for the current materials transaction; no later signing or installation starts.' : '取消会等待当前材料事务安全收尾，不再开始后续签名或安装。')
                            .fontSize(11).fontColor(this.palette().muted).textAlign(TextAlign.Center)
                          Button(this.locale === 'en' ? 'Stop further installation' : '停止后续安装')
                            .enabled(!this.installCancelRequested).height(36).fontSize(12)
                            .fontColor(this.palette().primary).backgroundColor(this.pillFallback())
                            .systemMaterial(controlMaterial()).onClick(() => { this.cancelInstall(); })
                        }
                      }
                    }
                    .width('100%').alignItems(HorizontalAlign.Center)
                  }
                  if (this.message !== '') {
                    Row({ space: 6 }) {
                      SymbolGlyph($r('sys.symbol.checkmark_circle_fill'))
                        .fontSize(16)
                        .fontColor([this.palette().primary])
                      Text(this.message)
                        .fontSize(13)
                        .fontWeight(FontWeight.Medium)
                        .fontColor(this.palette().primary)
                    }
                    .width('100%')
                    .alignItems(VerticalAlign.Center)
                  }
                }
                .alignItems(HorizontalAlign.Start)
                .width('100%')
                .padding(16)
                .backgroundColor(this.palette().surface)
                .borderRadius(20)
              }
              .width('100%')
              .alignItems(HorizontalAlign.Start)
            }

            if (this.recent.length > 0 && this.storageReady) {
              Column({ space: 12 }) {
                this.SectionTitle({ title: this.locale === 'en' ? 'My apps' : '我的应用' })
                ForEach(this.recent, (item: RecentApp) => {
                  Column({ space: 8 }) {
                    Text(item.bundle).fontSize(16).fontWeight(FontWeight.Medium).fontColor(this.palette().fg)
                    Text(item.model + (this.locale === 'en' ? ' · Valid until ' : ' · 有效至 ') +
                      new Date(item.expires * 1000).toLocaleDateString()).fontSize(13).fontColor(this.palette().muted)
                    Row({ space: 8 }) {
                      if (item.source === 'online' && item.sourceBinding && item.inputSha256) {
                        Button(this.locale === 'en' ? 'Renew' : '一键续签')
                        .backgroundColor(this.palette().primary).fontColor(this.palette().onPrimary)
                        .enabled(!this.busy && this.signingUsable() && this.signingSource !== 'imported' &&
                          this.deviceReady())
                        .onClick(() => { this.signAndInstall(true, item); })
                      } else {
                        Text(this.locale === 'en' ? 'Select the package again to update.' : '更新时请重新选择安装包。')
                          .fontSize(12).fontColor(this.palette().muted)
                      }
                      Button(this.locale === 'en' ? 'Forget' : '移除记录')
                        .backgroundColor(Color.Transparent).fontColor(this.palette().muted).enabled(!this.busy)
                        .onClick(() => {
                          this.saveRecent(this.recent.filter((row: RecentApp) => row.file !== item.file || row.device !== item.device));
                        })
                    }
                  }.alignItems(HorizontalAlign.Start).width('100%').padding(16)
                  .backgroundColor(this.palette().surface).borderRadius(20)
                }, (item: RecentApp) => item.device + item.file + item.expires.toString())
              }.width('100%').alignItems(HorizontalAlign.Start)
            }
            if (this.logs.length > 0) {
              Column() {
                Column({ space: 6 }) {
                  Row({ space: 10 }) {
                    SymbolGlyph($r('sys.symbol.doc_text'))
                      .fontSize(18)
                      .fontColor([this.palette().muted])
                    Text(this.strings().logsTitle)
                      .fontSize(17)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().fg)
                      .layoutWeight(1)
                    SymbolGlyph($r('sys.symbol.chevron_right'))
                      .fontSize(16).fontColor([this.palette().muted])
                      .rotate({ angle: this.logsExpanded ? 90 : 0 })
                  }
                  .width('100%').constraintSize({ minHeight: 44 })
                  .alignItems(VerticalAlign.Center)
                  .focusable(true)
                  .accessibilityText(this.strings().logsTitle)
                  .onClick(() => { this.logsExpanded = !this.logsExpanded; })
                  if (this.logsExpanded) {
                    ForEach(this.visibleLogs(), (line: string, index: number) => {
                      Text(line)
                        .fontSize(11.5)
                        .fontColor(this.palette().logText)
                        .lineHeight(17)
                        .width('100%')
                    }, (line: string, index: number) => `${index}-${line}`)
                  }
                }
                .alignItems(HorizontalAlign.Start)
                .width('100%')
                .padding({ left: 16, right: 16, top: 6, bottom: this.logsExpanded ? 16 : 6 })
                .backgroundColor(this.palette().surface)
                .borderRadius(20)
              }
              .width('100%')
              .alignItems(HorizontalAlign.Start)
            }
          }
          Text(this.strings().footer)
            .fontSize(11.5)
            .fontColor(this.palette().muted)
            .lineHeight(17)
            .width('100%')
            .padding({ left: 4, right: 4 })
        }
        .width('100%')
        .padding({
          left: 20 + this.safeLeft,
          right: 20 + this.safeRight,
          top: this.pageTopInset(),
          bottom: this.bottomInset(),
        })
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      .height('100%')
      .align(Alignment.Top)
      .scrollBar(BarState.Off)
      .clipContent(ContentClipMode.BOUNDARY)
      .edgeEffect(EdgeEffect.Spring)
  }

  @Builder
  AppearanceMenu(isTheme: boolean) {
    Menu() {
      ForEach(this.appearanceMenuOptions(isTheme), (option: AppearanceMenuOption) => {
        MenuItem({ content: option.label })
          .selected(option.value === (isTheme ? this.themeMode : this.localeMode))
          .selectIcon(true)
          .onClick(() => {
            if (isTheme) {
              this.setThemeMode(option.value);
            } else {
              this.setLocaleMode(option.value);
            }
          })
      }, (option: AppearanceMenuOption) => option.value)
    }
  }

  // Use a plain Row trigger, not Select: the native Select retains a visible capsule on some devices.
  @Builder
  AppearanceChoice(isTheme: boolean) {
    Row() {
      Text(isTheme ? this.strings().theme : this.strings().language)
        .fontSize(15)
        .fontColor(this.palette().fg)
        .layoutWeight(1)
      Row({ space: 6 }) {
        Text(isTheme ? this.themeLabel() : this.languageLabel())
          .fontSize(13)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.palette().primary)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        SymbolGlyph($r('sys.symbol.arrowtriangle_down_fill'))
          .fontSize(8)
          .fontColor([this.palette().primary])
          .renderingStrategy(SymbolRenderingStrategy.SINGLE)
      }
      .height(44)
      .padding({ left: 8, right: 8 })
      .bindMenu(() => { this.AppearanceMenu(isTheme); }, {
        placement: Placement.BottomRight,
        systemMaterial: appearanceMenuMaterial(),
      })
      .focusable(true)
      .accessibilityGroup(true)
      .accessibilityRole(AccessibilityRoleType.BUTTON)
      .accessibilityText(isTheme ? this.strings().theme + ': ' + this.themeLabel() :
        this.strings().language + ': ' + this.languageLabel())
    }
    .width('100%')
    .constraintSize({ minHeight: 56 })
    .padding({ left: 16, right: 8 })
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  LoginProgress() {
    Column({ space: 12 }) {
      if (this.waitingLogin) {
        Text(this.strings().signingInWaiting).fontSize(13).fontColor(this.palette().muted).width('100%')
        Button(this.strings().cancel)
          .width('100%')
          .height(44)
          .backgroundColor(this.palette().surface2)
          .fontColor(this.palette().fg)
          .borderRadius(14)
          .onClick(() => { this.cancelHuaweiLogin(); })
      } else if (this.loginMode === 'manual') {
        Text(this.strings().manualCodeHint).fontSize(13).fontColor(this.palette().muted).width('100%')
        TextInput({ placeholder: this.strings().manualCodePlaceholder, text: this.manualCode })
          .width('100%')
          .height(44)
          .backgroundColor(this.palette().surface2)
          .fontColor(this.palette().fg)
          .onChange((value: string) => { this.manualCode = value; })
        Button(this.strings().confirmLogin)
          .enabled(!this.busy && !this.accountBusy && this.manualCode.trim() !== '')
          .width('100%')
          .height(46)
          .backgroundColor(this.palette().primary)
          .fontColor(this.palette().onPrimary)
          .borderRadius(14)
          .onClick(() => { this.submitManualCode(); })
        Button(this.strings().cancel)
          .enabled(!this.busy && !this.accountBusy)
          .width('100%')
          .height(44)
          .backgroundColor(this.palette().surface2)
          .fontColor(this.palette().fg)
          .borderRadius(14)
          .onClick(() => { this.cancelHuaweiLogin(); })
      }
    }
    .width('100%')
  }

  @Builder
  SettingsAccountRow() {
    Row({ space: 12 }) {
      Stack() {
        SymbolGlyph($r('sys.symbol.person_fill')).fontSize(21).fontColor([this.palette().primary])
      }
      .width(42).height(42).backgroundColor(this.palette().primaryContainer).borderRadius(21)
      Column({ space: 3 }) {
        Text(this.accountSignedIn() ? this.strings().homeHuaweiId : this.strings().signInHuawei)
          .fontSize(16).fontWeight(FontWeight.Medium).fontColor(this.palette().fg)
        if (this.loggedIn) {
          Text(this.strings().accountStatusValue)
            .fontSize(13).fontColor(this.palette().primary)
        }
      }
      .layoutWeight(1).alignItems(HorizontalAlign.Start)
      if (this.accountBusy || this.waitingLogin) {
        LoadingProgress().width(22).height(22).color(this.palette().primary)
      } else if (this.loggedIn) {
        Button({ type: ButtonType.Circle }) {
          SymbolGlyph($r('sys.symbol.arrow_right_and_square'))
            .fontSize(20).fontColor([this.palette().error])
        }
        .width(44).height(44).padding(0)
        .backgroundColor(this.palette().surface2)
        .accessibilityText(this.strings().signOut)
        .enabled(!this.busy && !this.importBusy && this.storageReady)
        .onClick(() => { this.confirmSignOut(); })
      } else if (this.huaweiLoginAvailable && this.loginMode !== 'manual') {
        SymbolGlyph($r('sys.symbol.chevron_right')).fontSize(16).fontColor([this.palette().muted])
      }
    }
    .width('100%').constraintSize({ minHeight: 64 })
    .alignItems(VerticalAlign.Center)
    .focusable(!this.loggedIn)
    .onClick(() => {
      if (!this.loggedIn && this.huaweiLoginAvailable && this.loginMode !== 'manual') {
        this.startHuaweiLogin();
      }
    })
  }

  @Builder
  DeveloperOptionsRow() {
    Row({ space: 12 }) {
      Text(this.strings().developerOptions)
        .fontSize(15).fontColor(this.palette().fg).layoutWeight(1)
      SymbolGlyph($r('sys.symbol.chevron_right')).fontSize(16).fontColor([this.palette().muted])
    }
    .width('100%').constraintSize({ minHeight: 56 })
    .padding({ left: 16, right: 14 })
    .alignItems(VerticalAlign.Center)
    .enabled(this.storageReady && !this.accountBusy && !this.busy && !this.waitingLogin && this.loginMode !== 'manual')
    .focusable(true)
    .onClick(() => { this.navPathStack.pushPath({ name: 'developer' }); })
  }

  @Builder
  DeveloperPage() {
    Scroll() {
      Column({ space: 24 }) {
          Column() {
            this.SectionTitle({ title: this.strings().authModeTitle })
            Column({ space: 12 }) {
              Row({ space: 8 }) {
                Button(this.strings().authModeService)
                  .enabled(!this.busy && !this.accountBusy && this.storageReady)
                  .layoutWeight(1)
                  .height(40)
                  .fontSize(12.5)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.authMode === AUTH_MODE_SERVICE_ACCOUNT ?
                    this.palette().onPrimary : this.palette().primary)
                  .backgroundColor(this.authMode === AUTH_MODE_SERVICE_ACCOUNT ?
                    this.palette().primary : this.palette().primaryContainer)
                  .borderRadius(12)
                  .onClick(() => {
                    this.switchAuthMode(AUTH_MODE_SERVICE_ACCOUNT);
                  })
                Button(this.strings().authModeOauth)
                  .enabled(!this.busy && !this.accountBusy && this.storageReady)
                  .layoutWeight(1)
                  .height(40)
                  .fontSize(12.5)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.authMode !== AUTH_MODE_SERVICE_ACCOUNT ?
                    this.palette().onPrimary : this.palette().primary)
                  .backgroundColor(this.authMode !== AUTH_MODE_SERVICE_ACCOUNT ?
                    this.palette().primary : this.palette().primaryContainer)
                  .borderRadius(12)
                  .onClick(() => {
                    this.switchAuthMode('oauth');
                  })
              }
              .width('100%')

              if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
                Text(this.strings().saHint)
                  .fontSize(12)
                  .fontColor(this.palette().muted)
                  .lineHeight(18)
                  .width('100%')
                if (this.saConfigured) {
                  Column() {
                    this.InfoRow({ label: this.strings().saKeyId, value: this.saKeyId })
                    Divider().color(this.palette().lineSoft)
                    this.InfoRow({ label: this.strings().saSubAccount, value: this.saSubAccount })
                  }
                  .width('100%')
                }
                Text(this.strings().saAppIdLabel)
                  .fontSize(12)
                  .fontColor(this.palette().muted)
                  .width('100%')
                TextInput({ placeholder: this.strings().saAppIdPlaceholder, text: this.saAppIdInput })
                  .onChange((value: string) => {
                    this.saAppIdInput = value;
                  })
                  .enabled(!this.busy && !this.accountBusy && this.storageReady)
                  .width('100%')
                  .height(44)
                  .fontSize(14)
                  .fontColor(this.palette().fg)
                  .placeholderColor(this.palette().placeholder)
                  .backgroundColor(this.palette().surface2)
                  .borderRadius(12)
                  .padding({ left: 14, right: 14 })
                if (this.saJsonName !== '') {
                  Text(formatString(this.strings().importSigningSelected, [this.saJsonName]))
                    .fontSize(12)
                    .fontColor(this.palette().muted)
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                    .width('100%')
                }
                Row({ space: 10 }) {
                  Button(this.strings().saveAppId)
                    .enabled(!this.busy && !this.accountBusy && this.saAppIdInput.trim() !== '' && this.storageReady)
                    .layoutWeight(1)
                    .height(42)
                    .fontSize(13)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().primary)
                    .backgroundColor(this.palette().primaryContainer)
                    .borderRadius(12)
                    .onClick(() => {
                      this.saveAgcAppId();
                    })
                  Button(this.strings().saPickJson)
                    .enabled(!this.busy && !this.accountBusy && this.storageReady)
                    .layoutWeight(1)
                    .height(42)
                    .fontSize(13)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().primary)
                    .backgroundColor(this.palette().primaryContainer)
                    .borderRadius(12)
                    .onClick(() => {
                      this.pickServiceAccountJson();
                    })
                }
                .width('100%')
                Row({ space: 10 }) {
                  Button(this.strings().saImport)
                    .enabled(!this.busy && !this.accountBusy && this.saJsonPath !== '' &&
                      this.saAppIdInput.trim() !== '')
                    .layoutWeight(1)
                    .height(42)
                    .fontSize(13)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().onPrimary)
                    .backgroundColor(this.palette().primary)
                    .borderRadius(12)
                    .onClick(() => {
                      this.importServiceAccount();
                    })
                  if (this.saConfigured) {
                    Button(this.strings().saClear)
                      .enabled(!this.busy && !this.accountBusy && this.storageReady)
                      .layoutWeight(1)
                      .height(42)
                      .fontSize(13)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().primary)
                      .backgroundColor(this.palette().primaryContainer)
                      .borderRadius(12)
                      .onClick(() => {
                        this.confirmClear(this.strings().saClear, () => {
                          this.clearServiceAccount();
                        });
                      })
                  }
                }
                .width('100%')
              } else {
                if (this.loggedIn) {
                  Text(this.strings().signOutToConfigure).fontSize(13).fontColor(this.palette().muted).width('100%')
                } else {
                  Text(this.strings().oauthClientIdLabel)
                    .fontSize(12)
                    .fontColor(this.palette().muted)
                    .width('100%')
                  TextInput({ placeholder: this.strings().oauthClientIdPlaceholder, text: this.clientIdInput })
                    .onChange((value: string) => {
                      this.clientIdInput = value;
                    })
                    .enabled(!this.busy && !this.accountBusy && this.storageReady)
                    .width('100%')
                    .height(44)
                    .fontSize(14)
                    .fontColor(this.palette().fg)
                    .placeholderColor(this.palette().placeholder)
                    .backgroundColor(this.palette().surface2)
                    .borderRadius(12)
                    .padding({ left: 14, right: 14 })
                  Text(this.strings().oauthRedirectLabel)
                    .fontSize(12)
                    .fontColor(this.palette().muted)
                    .width('100%')
                  TextInput({ placeholder: this.strings().oauthRedirectPlaceholder, text: this.redirectInput })
                    .onChange((value: string) => {
                      this.redirectInput = value;
                    })
                    .enabled(!this.busy && !this.accountBusy && this.storageReady)
                    .width('100%')
                    .height(44)
                    .fontSize(14)
                    .fontColor(this.palette().fg)
                    .placeholderColor(this.palette().placeholder)
                    .backgroundColor(this.palette().surface2)
                    .borderRadius(12)
                    .padding({ left: 14, right: 14 })
                  Text(this.strings().oauthClientSecretLabel)
                    .fontSize(12)
                    .fontColor(this.palette().muted)
                    .width('100%')
                  TextInput({ placeholder: this.strings().oauthClientSecretPlaceholder, text: this.oauthSecretInput })
                    .type(InputType.Password)
                    .onChange((value: string) => {
                      this.oauthSecretInput = value;
                    })
                    .enabled(!this.busy && !this.accountBusy && this.storageReady)
                    .width('100%')
                    .height(44)
                    .fontSize(14)
                    .fontColor(this.palette().fg)
                    .placeholderColor(this.palette().placeholder)
                    .backgroundColor(this.palette().surface2)
                    .borderRadius(12)
                    .padding({ left: 14, right: 14 })
                  if (this.oauthHasSecret) {
                    Button(this.strings().oauthClearSecret)
                      .enabled(!this.busy && !this.accountBusy && this.storageReady)
                      .width('100%')
                      .height(38)
                      .fontSize(12.5)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().primary)
                      .backgroundColor(this.palette().primaryContainer)
                      .borderRadius(12)
                      .onClick(() => {
                        this.saveAccountConfig(true);
                      })
                  }
                  Button(this.strings().saveConfig)
                    .enabled(!this.busy && !this.accountBusy && this.storageReady)
                    .width('100%')
                    .height(42)
                    .fontSize(13.5)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().primary)
                    .backgroundColor(this.palette().primaryContainer)
                    .borderRadius(12)
                    .onClick(() => {
                      this.saveAccountConfig(false);
                    })
                }
              }
              if (this.accountBusy) {
                Row() {
                  LoadingProgress()
                    .width(22)
                    .height(22)
                    .color(this.palette().primary)
                }
                .width('100%')
                .justifyContent(FlexAlign.Center)
              }
              if (this.accountError !== '') {
                Text(this.accountError)
                  .fontSize(12)
                  .fontColor(this.palette().error)
                  .lineHeight(18)
                  .width('100%')
              }
              if (this.accountMessage !== '') {
                Text(this.accountMessage)
                  .fontSize(12)
                  .fontColor(this.palette().primary)
                  .lineHeight(18)
                  .width('100%')
              }
              Divider()
                .color(this.palette().lineSoft)
              Row({ space: 10 }) {
                SymbolGlyph(this.transportAvailable() ?
                  $r('sys.symbol.checkmark_circle_fill') : $r('sys.symbol.exclamationmark_circle'))
                  .fontSize(20)
                  .fontColor([this.transportAvailable() ? this.palette().primary : this.palette().error])
                Column({ space: 3 }) {
                  Text(this.transportAvailable() ? this.strings().hdcEngineReady :
                    this.strings().hdcEngineUnavailable)
                    .fontSize(15)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().fg)
                    .width('100%')
                  Text(this.transportAvailable() ? this.strings().hdcEngineReadyDesc :
                    this.strings().hdcEngineUnavailableDesc)
                    .fontSize(12)
                    .fontColor(this.palette().muted)
                    .lineHeight(18)
                    .width('100%')
                }
                .layoutWeight(1)
                .alignItems(HorizontalAlign.Start)
              }
              .width('100%')
              .alignItems(VerticalAlign.Top)
              if (!this.transportAvailable() && this.transportReason() !== '') {
                Text(this.transportReason())
                  .fontSize(11.5)
                  .fontColor(this.palette().error)
                  .lineHeight(17)
                  .width('100%')
              }
            }
            .alignItems(HorizontalAlign.Start)
            .width('100%')
            .padding(16)
            .backgroundColor(this.palette().surface)
            .borderRadius(20)
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
          Column() {
            this.SectionTitle({ title: this.strings().importSigningTitle })
            Column({ space: 12 }) {
              Text(this.strings().importSigningHint)
                .fontSize(12)
                .fontColor(this.palette().muted)
                .lineHeight(18)
                .width('100%')
              if (this.importedReady) {
                Text(formatString(this.strings().importSigningStatus, [this.profileDate()]))
                  .fontSize(12.5)
                  .fontColor(this.palette().primary)
                  .lineHeight(18)
                  .width('100%')
              }
              if (this.signingReady) {
                Text(this.signingSource === 'imported' ? this.strings().signingSourceImportedLabel :
                  this.strings().signingSourceOnlineLabel)
                  .fontSize(12.5)
                  .fontColor(this.palette().primary)
                  .lineHeight(18)
                  .width('100%')
              }
              if (this.signingSource !== 'imported' && this.importedReady) {
                Button(this.strings().useImportedKeepOnline)
                  .enabled(!this.importBusy && !this.busy && this.storageReady)
                  .width('100%')
                  .height(40)
                  .fontSize(13)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette().primary)
                  .backgroundColor(this.palette().primaryContainer)
                  .borderRadius(12)
                  .onClick(() => {
                    this.switchSigningSource(false);
                  })
              }
              if (this.signingSource === 'imported') {
                Button(this.strings().useOnlineKeepImported)
                  .enabled(!this.importBusy && !this.busy && this.storageReady)
                  .width('100%')
                  .height(40)
                  .fontSize(13)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette().primary)
                  .backgroundColor(this.palette().primaryContainer)
                  .borderRadius(12)
                  .onClick(() => {
                    this.switchSigningSource(true);
                  })
              }
              Row({ space: 10 }) {
                Button(this.strings().importSigningPickP12)
                  .enabled(!this.importBusy && this.storageReady)
                  .layoutWeight(1)
                  .height(42)
                  .fontSize(13)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette().primary)
                  .backgroundColor(this.palette().primaryContainer)
                  .borderRadius(12)
                  .onClick(() => {
                    this.pickImportP12();
                  })
                Button(this.strings().importSigningPickP7b)
                  .enabled(!this.importBusy && this.storageReady)
                  .layoutWeight(1)
                  .height(42)
                  .fontSize(13)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette().primary)
                  .backgroundColor(this.palette().primaryContainer)
                  .borderRadius(12)
                  .onClick(() => {
                    this.pickImportP7b();
                  })
              }
              .width('100%')
              if (this.p12Name !== '') {
                Text(formatString(this.strings().importSigningSelected, [this.p12Name]))
                  .fontSize(12)
                  .fontColor(this.palette().muted)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                  .width('100%')
              }
              if (this.p7bName !== '') {
                Text(formatString(this.strings().importSigningSelected, [this.p7bName]))
                  .fontSize(12)
                  .fontColor(this.palette().muted)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                  .width('100%')
              }
              Text(this.strings().importSigningPasswordLabel)
                .fontSize(12)
                .fontColor(this.palette().muted)
                .width('100%')
              TextInput({ placeholder: this.strings().importSigningPasswordPlaceholder, text: this.p12Password })
                .type(InputType.Password)
                .onChange((value: string) => {
                  this.p12Password = value;
                })
                .enabled(!this.importBusy && this.storageReady)
                .width('100%')
                .height(44)
                .fontSize(14)
                .fontColor(this.palette().fg)
                .placeholderColor(this.palette().placeholder)
                .backgroundColor(this.palette().surface2)
                .borderRadius(12)
                .padding({ left: 14, right: 14 })
              Button(this.strings().importSigningButton)
                .enabled(!this.importBusy && this.p12Path !== '' && this.p7bPath !== '' &&
                  this.p12Password !== '')
                .width('100%')
                .height(42)
                .fontSize(14)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette().onPrimary)
                .backgroundColor(this.palette().primary)
                .borderRadius(12)
                .onClick(() => {
                  this.importSigningMaterials();
                })
              if (this.importedReady) {
                Button(this.strings().importSigningClear)
                  .enabled(!this.importBusy && this.storageReady)
                  .width('100%')
                  .height(40)
                  .fontSize(13)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette().primary)
                  .backgroundColor(this.palette().primaryContainer)
                  .borderRadius(12)
                  .onClick(() => {
                    this.confirmClear(this.strings().importSigningClear, () => {
                      this.clearImportedSigning();
                    });
                  })
              }
              if (this.importBusy) {
                Row() {
                  LoadingProgress()
                    .width(22)
                    .height(22)
                    .color(this.palette().primary)
                }
                .width('100%')
                .justifyContent(FlexAlign.Center)
              }
              if (this.importError !== '') {
                Text(this.importError)
                  .fontSize(12)
                  .fontColor(this.palette().error)
                  .lineHeight(18)
                  .width('100%')
              }
              if (this.importMessage !== '') {
                Text(this.importMessage)
                  .fontSize(12)
                  .fontColor(this.palette().primary)
                  .lineHeight(18)
                  .width('100%')
              }
            }
            .alignItems(HorizontalAlign.Start)
            .width('100%')
            .padding(16)
            .backgroundColor(this.palette().surface)
            .borderRadius(20)
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
        }
        .width('100%')
        .padding({
          left: 20 + this.safeLeft,
          right: 20 + this.safeRight,
          top: this.pageTopInset(),
          bottom: this.bottomInset(),
        })
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      .height('100%')
      .align(Alignment.Top)
      .scrollBar(BarState.Off)
      .clipContent(ContentClipMode.BOUNDARY)
      .edgeEffect(EdgeEffect.Spring)
  }

  @Builder
  SettingsPage() {
    // 同上：设置页无远端刷新语义，移除 Refresh；滚动位置由 settingsScroller 保持。
    Scroll(this.settingsScroller) {
        Column({ space: 24 }) {
          if (!this.storageReady) {
            if (this.legacyConflictPending) {
              this.LegacyRebindGate()
            } else {
              this.StorageGateBanner()
            }
          }
          if (this.legacyConflictMessage !== '') {
            Text(this.legacyConflictMessage)
              .fontSize(12.5)
              .fontColor(this.palette().primary)
              .lineHeight(18)
              .width('100%')
              .padding(14)
              .backgroundColor(this.palette().primaryContainer)
              .borderRadius(14)
          }
          Column() {
            this.SectionTitle({ title: this.strings().accountSection })
            Column({ space: 12 }) {
              this.SettingsAccountRow()
              if (!this.loggedIn) {
                if (this.waitingLogin || this.loginMode === 'manual') {
                  this.LoginProgress()
                } else if (!this.huaweiLoginAvailable) {
                  Text(this.strings().homeHuaweiSetupHint).fontSize(13).fontColor(this.palette().muted).width('100%')
                } else if (this.usesIdeLogin) {
                  Text(this.strings().ideLoginNotice).fontSize(13).fontColor(this.palette().muted).width('100%')
                }
              } else if (this.profileExpiresAt > 0) {
                Text(formatString(this.strings().profileValidUntil, [this.profileDate()]))
                  .fontSize(13).fontColor(this.palette().muted).width('100%')
              }
              if (this.renewalStatus === 'due' || this.renewalStatus === 'expired') {
                Text(this.renewalStatus === 'expired' ? this.strings().renewalExpired :
                  formatString(this.strings().renewalDue, [`${this.renewalDays}`]))
                  .fontSize(12)
                  .fontColor(this.palette().error)
                  .lineHeight(18)
                  .width('100%')
              }
              if (this.accountError !== '') {
                Text(this.accountError)
                  .fontSize(12)
                  .fontColor(this.palette().error)
                  .lineHeight(18)
                  .width('100%')
              }
            }
            .alignItems(HorizontalAlign.Start)
            .width('100%')
            .padding(16)
            .backgroundColor(this.palette().surface)
            .borderRadius(20)
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)

          Column() {
            this.SectionTitle({ title: this.strings().appearance })
            Column() {
              this.AppearanceChoice(true)
              Divider()
                .color(this.palette().lineSoft)
                .margin({ left: 16, right: 16 })
              this.AppearanceChoice(false)
            }
            .width('100%')
            .padding({ top: 4, bottom: 4 })
            .backgroundColor(this.palette().surface)
            .borderRadius(20)
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)

          Column() {
            this.SectionTitle({ title: this.strings().about })
            Column() {
              Row({ space: 12 }) {
                Image($r('app.media.logo'))
                  .width(56)
                  .height(56)
                  .objectFit(ImageFit.Contain)
                Column({ space: 3 }) {
                  Text(this.strings().appName)
                    .fontSize(17)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(this.palette().fg)
                    .width('100%')
                  Text(this.strings().appSubtitle)
                    .fontSize(12)
                    .fontColor(this.palette().muted)
                    .width('100%')
                }
                .layoutWeight(1)
                .alignItems(HorizontalAlign.Start)
              }
              .width('100%')
              .padding({ left: 16, right: 16, top: 16, bottom: 12 })
              .alignItems(VerticalAlign.Center)
              Divider()
                .color(this.palette().lineSoft)
                .margin({ left: 16, right: 16 })
              Column() {
                this.InfoRow({ label: this.strings().version, value: this.versionLabel() })
                Divider().color(this.palette().lineSoft)
                this.InfoRow({ label: this.strings().license, value: this.strings().licenseValue })
                Divider().color(this.palette().lineSoft)
                this.InfoRow({ label: this.strings().techStack, value: this.strings().techStackValue })
              }
              .width('100%')
              .padding({ left: 16, right: 16, bottom: 4 })
            }
            .width('100%')
            .backgroundColor(this.palette().surface)
            .borderRadius(20)
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)

          Column() {
            this.SectionTitle({ title: this.strings().projectSupport })
            Column() {
              this.DeveloperOptionsRow()
              Divider()
                .color(this.palette().lineSoft)
                .margin({ left: 16, right: 16 })
              this.LinkRow({ label: this.strings().githubLabel, hint: this.strings().githubHint, url: GITHUB_URL })
              Divider()
                .color(this.palette().lineSoft)
                .margin({ left: 16, right: 16 })
              this.LinkRow({ label: this.strings().donateLabel, hint: this.strings().donateHint, url: DONATE_URL })
              Divider()
                .color(this.palette().lineSoft)
                .margin({ left: 16, right: 16 })
              Column({ space: 8 }) {
                Text(this.strings().aboutDesc)
                  .fontSize(13)
                  .fontColor(this.palette().muted)
                  .lineHeight(20)
                  .width('100%')
                Text(this.strings().notices)
                  .fontSize(11.5)
                  .fontColor(this.palette().muted)
                  .lineHeight(17)
                  .width('100%')
              }
              .alignItems(HorizontalAlign.Start)
              .width('100%')
              .padding(16)
            }
            .width('100%')
            .backgroundColor(this.palette().surface)
            .borderRadius(20)
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
        }
        .width('100%')
        .padding({
          left: 20 + this.safeLeft,
          right: 20 + this.safeRight,
          top: this.pageTopInset(),
          bottom: this.bottomInset(),
        })
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      .height('100%')
      .align(Alignment.Top)
      .scrollBar(BarState.Off)
      .clipContent(ContentClipMode.BOUNDARY)
      .edgeEffect(EdgeEffect.Spring)
  }

  @Builder
  Body() {
    Column() {
      // 首页始终是 Navigation 的根内容；设置只由 NavDestination 渲染，避免同一路由双渲染。
      this.MainPage()
    }
    .width('100%')
    .height('100%')
    .backgroundColor(this.palette().bg)
  }

  @Builder
  SplashOverlay() {
    Stack() {
      Image($r('app.media.startup_logo'))
        .width(this.getUIContext().px2vp(SPLASH_ICON_PX))
        .height(this.getUIContext().px2vp(SPLASH_ICON_PX))
        .objectFit(ImageFit.Contain)

    }
    .width('100%')
    .height('100%')
    .alignContent(Alignment.Center)
    .backgroundColor(this.palette().bg)
    .opacity(this.splashLeaving ? 0 : 1)
    .animation({ duration: SPLASH_FADE_MS, curve: Curve.EaseOut })
    .hitTestBehavior(HitTestMode.Block)
    .onClick(() => {})
    // 安全区统一消费：仅根 Stack 消费 SYSTEM 上下边，Splash 不再重复消费，避免双倍内边距。
  }

  @Builder
  ToastLayer() {
    Column() {
      if (this.toastMessage !== '') {
        Text(this.toastMessage)
          .fontSize(13)
          .fontColor(this.palette().onPrimary)
          .backgroundColor(this.palette().primary)
          .padding({ left: 14, right: 14, top: 10, bottom: 10 })
          .borderRadius(12)
          .constraintSize({ maxWidth: '80%' })
          .textAlign(TextAlign.Center)
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Center)
    .padding({ top: '33%' })
    .hitTestBehavior(HitTestMode.Transparent)
  }

  build() {
    Stack() {
      if (this.splashLeaving || !this.splashVisible) {
        // 统一导航：NavPathStack 承载 main/settings，原生返回由 Navigation 消费；
        // 标题栏沉浸材质：支持时用 controlMaterial()，否则回退实色 surface2；
        // 安全区：Navigation 忽略上下 SYSTEM 边，内容经 headerHeight()/bottomInset() 单次消费。
        Navigation(this.navPathStack) {
          this.Body()
        }
        .title({ builder: this.HomeHeader, height: this.headerHeight() }, this.titleOptions())
        .titleMode(NavigationTitleMode.Mini)
        .hideBackButton(true)
        .hideToolBar(true)
        .mode(NavigationMode.Stack)
        .width(LayoutPolicy.matchParent)
        .height(LayoutPolicy.matchParent)
        .ignoreLayoutSafeArea()
        .backgroundColor(this.palette().bg)
        .navDestination(this.PageMap)
      }

      if (this.splashVisible) {
        this.SplashOverlay()
      }

      // 轻提示统一封装：居屏上三分之一，1.8s 自动消失。
      this.ToastLayer()
    }
    .width('100%')
    .height('100%')
    .backgroundColor(this.palette().bg)
    .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])
  }
}
