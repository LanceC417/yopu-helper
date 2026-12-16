import { bundleManager, common, ConfigurationConstant } from '@kit.AbilityKit';
import { preferences } from '@kit.ArkData';
import { LengthMetrics, uiMaterial, window } from '@kit.ArkUI';
import { resourceManager } from '@kit.LocalizationKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import { HapInfo, pickHap } from '../hap/HapStore';
import { HdcTransport, createHdcTransport } from '../hdc/HdcTransport';
import { AUTH_MODE_SERVICE_ACCOUNT, AuthService, DEFAULT_REDIRECT_URI } from '../services/AuthService';
import { PickedMaterial, pickMaterial, removeMaterial } from '../services/MaterialStore';
import { EventLog, SignResult, SigningService } from '../services/SigningService';
import { AppStrings, formatString, getStrings } from '../i18n/AppStrings';
import { Palette, LIGHT_PALETTE, DARK_PALETTE } from '../theme/Palette';
import { controlMaterial, immersiveSupported, SelectSurface } from '../theme/Material';

const SPLASH_HOLD_MS: number = 1000;
const SPLASH_FADE_MS: number = 200;
const SPLASH_ICON_PX: number = 256;
const HEADER_ROW_HEIGHT: number = 64;
const GITHUB_URL: string = 'https://github.com/LanceC417/youpu-helper';
const DONATE_URL: string = 'https://github.com/sponsors/LanceC417';
const THEME_MODES: string[] = ['system', 'light', 'dark'];
const LANGUAGE_MODES: string[] = ['system', 'zh', 'en'];

interface LinkRowParams {
  label: string;
  hint: string;
  url: string;
}

interface SectionTitleParams {
  title: string;
}

interface StepChipParams {
  number: string;
  label: string;
  active: boolean;
  done: boolean;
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
  @StorageLink('windowHeightPx') windowHeightPx: number = 0;
  @StorageLink('systemDark') systemDark: boolean = false;
  @State address: string = '';
  @State connectedModel: string = '';
  @State connectedEndpoint: string = '';
  @State hapName: string = '';
  @State hapPath: string = '';
  @State hapSize: number = 0;
  @State busy: boolean = false;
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
  @State importedReady: boolean = false;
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
  @State renewalSource: string = 'online';

  private transport: HdcTransport | null = null;
  private auth: AuthService | null = null;
  private signing: SigningService | null = null;
  private ctx: common.UIAbilityContext | null = null;
  private prefs: preferences.Preferences | null = null;
  private splashTimerStarted: boolean = false;

  aboutToAppear(): void {
    const host: common.Context | undefined = this.getUIContext().getHostContext();
    if (host !== undefined) {
      this.ctx = host as common.UIAbilityContext;
      this.transport = createHdcTransport(this.ctx);
      this.auth = new AuthService(this.ctx, this.transport);
      this.signing = new SigningService(this.ctx, this.transport, this.auth);
      this.initAccount();
    }
    this.readVersion();
    this.locale = this.systemLocale();
    this.syncSystemTheme();
    this.preloadSettings();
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
    this.waitingLogin = false;
    if (this.auth !== null) {
      this.auth.cancelLogin();
    }
    if (this.transport !== null) {
      this.transport.disconnect().catch(() => {});
    }
  }

  onBackPress(): boolean {
    if (this.splashVisible) {
      return true;
    }
    if (this.activeTab !== 0) {
      this.activeTab = 0;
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

  private scheduleSplashExit(): void {
    if (this.splashTimerStarted) {
      return;
    }
    this.splashTimerStarted = true;
    setTimeout(() => {
      this.splashLeaving = true;
      setTimeout(() => {
        this.splashVisible = false;
      }, SPLASH_FADE_MS);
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
      const prefs: preferences.Preferences = await preferences.getPreferences(this.ctx, 'youpu_settings');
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
      this.ctx.eventHub.emit('youpuThemeModeChanged', colorMode);
    } catch (err) {
      // 应用级配色设置失败时仍由调色板渲染
    }
    this.updateSystemBars();
  }

  private updateSystemBars(): void {
    if (this.ctx === null) {
      return;
    }
    const contentColor: string = this.isDarkActive() ? '#FFFFFF' : '#000000';
    window.getLastWindow(this.ctx).then((win: window.Window) => {
      win.setWindowSystemBarProperties({
        statusBarColor: '#00000000',
        navigationBarColor: '#00000000',
        statusBarContentColor: contentColor,
        navigationBarContentColor: contentColor,
      }).catch(() => {});
    }).catch(() => {});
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

  private themeIndex(): number {
    return Math.max(0, THEME_MODES.indexOf(this.themeMode));
  }

  private languageIndex(): number {
    return Math.max(0, LANGUAGE_MODES.indexOf(this.localeMode));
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

  private bottomInset(): number {
    return Math.max(24, this.safeBottom + 16);
  }

  private openExternal(url: string): void {
    if (this.ctx === null) {
      return;
    }
    this.ctx.openLink(url).catch(() => {});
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

  private stepDone(step: number): boolean {
    if (step === 1) {
      return this.connectedModel !== '';
    }
    if (step === 2) {
      return this.hapPath !== '';
    }
    return this.installed;
  }

  private currentStep(): number {
    if (!this.stepDone(1)) {
      return 1;
    }
    if (!this.stepDone(2)) {
      return 2;
    }
    return 3;
  }

  private installHint(): string {
    const s: AppStrings = this.strings();
    if (this.connectedModel === '') {
      return s.installHintConnect;
    }
    if (this.hapPath === '') {
      return s.installHintPick;
    }
    return formatString(s.installHintReady, [this.hapName, this.connectedModel]);
  }

  private errorText(err: Error, fallback: string): string {
    return err.message !== '' ? err.message : fallback;
  }

  private async refreshMain(): Promise<void> {
    try {
      this.syncSystemTheme();
      this.updateSystemBars();
      await new Promise<void>((resolve) => {
        setTimeout(() => resolve(), 300);
      });
    } finally {
      this.refreshingMain = false;
    }
  }

  private async refreshSettings(): Promise<void> {
    try {
      this.syncSystemTheme();
      await new Promise<void>((resolve) => {
        setTimeout(() => resolve(), 300);
      });
    } finally {
      this.refreshingSettings = false;
    }
  }

  private refreshProfileMeta(): void {
    const auth: AuthService | null = this.auth;
    if (auth === null) {
      this.profileExpiresAt = 0;
      return;
    }
    const raw: string = auth.getMeta('signing_profile_expires_at', '0');
    const value: number = Number.parseInt(raw, 10);
    this.profileExpiresAt = Number.isFinite(value) ? value : 0;
  }

  private refreshSigningState(): void {
    const auth: AuthService | null = this.auth;
    const signing: SigningService | null = this.signing;
    if (auth === null || signing === null) {
      return;
    }
    this.authMode = auth.getAuthMode();
    this.saKeyId = auth.getServiceAccountKeyId();
    this.saSubAccount = auth.getServiceAccountSubAccount();
    this.saConfigured = this.saKeyId !== '';
    this.saAppIdInput = auth.getAppId();
    this.oauthHasSecret = auth.hasClientSecret();
    this.importedReady = signing.isImportedReady();
    this.signingReady = signing.hasCredentials();
    const renewal = signing.renewalStatus();
    this.renewalStatus = renewal.status;
    this.renewalDays = renewal.daysLeft;
    this.renewalSource = renewal.source;
    this.refreshProfileMeta();
  }

  private signingStatusText(): string {
    const s: AppStrings = this.strings();
    if (!this.signingReady) {
      return s.signingNeedLogin;
    }
    if (this.importedReady) {
      return s.signingReadyImported;
    }
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      return s.signingReadyServiceAccount;
    }
    return s.signingReady;
  }

  private accountSignedIn(): boolean {
    if (this.importedReady) {
      return true;
    }
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      return this.saConfigured;
    }
    return this.loggedIn;
  }

  private accountStatusText(): string {
    const s: AppStrings = this.strings();
    if (this.importedReady) {
      return s.signingReadyImported;
    }
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      return this.saConfigured ? s.saStatusConfigured : s.saStatusNotConfigured;
    }
    return this.loggedIn ? s.accountStatusLoggedIn : s.accountStatusLoggedOut;
  }

  private async initAccount(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null) {
      return;
    }
    try {
      await auth.init();
      this.clientIdInput = auth.getClientId();
      this.redirectInput = auth.getRedirectUri();
      this.loggedIn = auth.isLoggedIn();
      this.refreshSigningState();
    } catch (err) {
      this.loggedIn = false;
    }
  }

  private async saveAccountConfig(clearSecret: boolean = false): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy) {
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
    if (auth === null || this.accountBusy) {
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
    if (auth === null || this.accountBusy) {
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
        this.saJsonPath = picked.path;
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
    const s: AppStrings = this.strings();
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      const text: string = fs.readTextSync(this.saJsonPath);
      await auth.importServiceAccount(text, this.saAppIdInput);
      removeMaterial(this.saJsonPath);
      this.saJsonPath = '';
      this.saJsonName = '';
      this.refreshSigningState();
      this.accountMessage = s.saImportDone;
    } catch (err) {
      this.accountError = this.errorText(err as Error, s.saPickFileFailed);
    } finally {
      this.accountBusy = false;
    }
  }

  private async clearServiceAccount(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy) {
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
        this.p12Path = picked.path;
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
        this.p7bPath = picked.path;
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
      removeMaterial(this.p12Path);
      removeMaterial(this.p7bPath);
      this.p12Path = '';
      this.p12Name = '';
      this.p7bPath = '';
      this.p7bName = '';
      this.p12Password = '';
      this.refreshSigningState();
      this.importMessage = s.importSigningDone;
    } catch (err) {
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

  private async startHuaweiLogin(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy) {
      return;
    }
    const s: AppStrings = this.strings();
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      const mode: string = await auth.beginLogin();
      this.loginMode = mode;
      this.manualCode = '';
      if (mode === 'auto') {
        this.waitingLogin = true;
        this.accountMessage = s.signingInWaiting;
        this.pollLoginLoop();
      } else {
        this.waitingLogin = false;
        this.accountMessage = '';
      }
    } catch (err) {
      this.waitingLogin = false;
      this.accountError = this.errorText(err as Error, s.configMissing);
    } finally {
      this.accountBusy = false;
    }
  }

  private async pollLoginLoop(): Promise<void> {
    const s: AppStrings = this.strings();
    while (this.waitingLogin) {
      await sleep(700);
      if (!this.waitingLogin) {
        break;
      }
      const auth: AuthService | null = this.auth;
      if (auth === null) {
        this.waitingLogin = false;
        break;
      }
      try {
        const outcome = await auth.pollLogin();
        if (outcome.kind === 'pending') {
          continue;
        }
        this.waitingLogin = false;
        if (outcome.kind === 'success') {
          this.loggedIn = true;
          this.loginMode = '';
          this.accountError = '';
          this.accountMessage = s.loginDone;
          this.refreshSigningState();
        } else if (outcome.kind === 'error') {
          this.accountError = outcome.message !== '' ? outcome.message : s.signInstallFailed;
          this.accountMessage = '';
        }
      } catch (err) {
        this.waitingLogin = false;
        this.accountError = this.errorText(err as Error, s.signInstallFailed);
      }
    }
  }

  private cancelHuaweiLogin(): void {
    this.waitingLogin = false;
    this.loginMode = '';
    this.accountMessage = '';
    this.accountError = '';
    if (this.auth !== null) {
      this.auth.cancelLogin();
    }
  }

  private async submitManualCode(): Promise<void> {
    const auth: AuthService | null = this.auth;
    const code: string = this.manualCode.trim();
    if (auth === null || this.accountBusy || code === '') {
      return;
    }
    const s: AppStrings = this.strings();
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      await auth.submitCode(code);
      this.loggedIn = true;
      this.loginMode = '';
      this.manualCode = '';
      this.accountMessage = s.loginDone;
      this.refreshSigningState();
    } catch (err) {
      this.accountError = this.errorText(err as Error, s.signInstallFailed);
    } finally {
      this.accountBusy = false;
    }
  }

  private async logoutHuawei(): Promise<void> {
    const auth: AuthService | null = this.auth;
    if (auth === null || this.accountBusy) {
      return;
    }
    const s: AppStrings = this.strings();
    this.accountBusy = true;
    this.accountError = '';
    this.accountMessage = '';
    try {
      await auth.logout();
      this.loggedIn = false;
      this.waitingLogin = false;
      this.loginMode = '';
      this.manualCode = '';
      this.profileExpiresAt = 0;
      this.accountMessage = s.logoutDone;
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
    return new Date(this.profileExpiresAt * 1000).toISOString().substring(0, 10);
  }

  private handleSigningLog(event: string, detail: string): void {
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

  private async pickHapFile(): Promise<void> {
    if (this.busy || this.ctx === null) {
      return;
    }
    const s: AppStrings = this.strings();
    this.busy = true;
    this.error = '';
    this.message = '';
    try {
      const info: HapInfo | null = await pickHap(this.ctx);
      if (info !== null) {
        this.hapName = info.fileName;
        this.hapPath = info.path;
        this.hapSize = info.size;
        this.hapBundle = '';
        this.installed = false;
        this.log(formatString(s.logSelected, [info.fileName, this.formatSize(info.size)]));
        const transport: HdcTransport | null = this.transport;
        if (transport !== null) {
          try {
            this.hapBundle = await transport.hapBundleName(info.path);
          } catch (err) {
            this.hapBundle = '';
          }
        }
      }
    } catch (err) {
      this.error = this.errorText(err as Error, s.readHapFailed);
    } finally {
      this.busy = false;
    }
  }

  private async connect(): Promise<void> {
    const endpoint: string = this.address.trim();
    const transport: HdcTransport | null = this.transport;
    if (this.busy || endpoint === '' || transport === null) {
      return;
    }
    const s: AppStrings = this.strings();
    this.busy = true;
    this.error = '';
    this.message = '';
    try {
      this.log(formatString(s.logConnecting, [endpoint]));
      const model: string = await transport.connect(endpoint);
      this.connectedModel = model;
      this.connectedEndpoint = endpoint;
      this.installed = false;
      this.log(formatString(s.logConnected, [model]));
    } catch (err) {
      this.connectedModel = '';
      this.connectedEndpoint = '';
      this.error = this.errorText(err as Error, s.connectFailed);
    } finally {
      this.busy = false;
    }
  }

  private async directInstall(): Promise<void> {
    const transport: HdcTransport | null = this.transport;
    if (this.busy || this.connectedEndpoint === '' || this.hapPath === '' || transport === null) {
      return;
    }
    const s: AppStrings = this.strings();
    this.busy = true;
    this.error = '';
    this.message = '';
    try {
      this.log(formatString(s.logInstalling, [this.hapName]));
      const output: string = await transport.install(this.connectedEndpoint, this.hapPath);
      if (output !== '') {
        this.log(output.trim());
      }
      this.installed = true;
      this.message = s.installDone;
      this.log(s.logInstallDone);
    } catch (err) {
      this.error = this.errorText(err as Error, s.installFailed);
    } finally {
      this.busy = false;
    }
  }

  private async signAndInstall(forceRenew: boolean = false): Promise<void> {
    const transport: HdcTransport | null = this.transport;
    const signing: SigningService | null = this.signing;
    if (this.busy || this.connectedEndpoint === '' || this.hapPath === '' ||
      transport === null || signing === null) {
      return;
    }
    const s: AppStrings = this.strings();
    this.refreshSigningState();
    if (!signing.hasCredentials()) {
      this.error = s.signingNeedLogin;
      this.activeTab = 1;
      return;
    }
    this.busy = true;
    this.error = '';
    this.message = '';
    try {
      if (forceRenew) {
        signing.invalidateProfile();
      }
      const eventLog: EventLog = (event: string, detail: string): void => {
        this.handleSigningLog(event, detail);
      };
      const result: SignResult = await signing.signAndInstall(
        this.connectedEndpoint, this.connectedModel, this.hapPath, this.hapName, eventLog);
      this.installed = true;
      this.profileExpiresAt = result.expiresAt;
      this.message = forceRenew ? s.renewDone : s.signInstallDone;
      this.log(this.message);
    } catch (err) {
      this.error = this.errorText(err as Error, s.signInstallFailed);
    } finally {
      this.busy = false;
      this.refreshSigningState();
    }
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
    .accessibilityText(label)
    .onClick(action)
  }

  @Builder
  Header() {
    Row({ space: 12 }) {
      if (this.activeTab === 0) {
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
          Text(this.strings().appSubtitle)
            .fontSize(12)
            .fontColor(this.palette().muted)
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .layoutWeight(1)
        .alignItems(HorizontalAlign.Start)
        this.IconAction($r('sys.symbol.gearshape_fill'), this.strings().settings, () => {
          this.activeTab = 1;
        })
      } else {
        Row({ space: 10 }) {
          this.IconAction($r('sys.symbol.chevron_left'), this.strings().back, () => {
            this.activeTab = 0;
          })
          Column({ space: 2 }) {
            Text(this.strings().settingsTitle)
              .fontSize(26)
              .fontWeight(FontWeight.Bold)
              .fontColor(this.palette().fg)
              .maxLines(1)
            Text(this.strings().appName)
              .fontSize(12)
              .fontColor(this.palette().muted)
              .maxLines(1)
          }
          .layoutWeight(1)
          .alignItems(HorizontalAlign.Start)
        }
        .layoutWeight(1)
        .alignItems(VerticalAlign.Center)
      }
    }
    .width('100%')
    .height(this.headerHeight())
    .padding({ left: 20, right: 20, top: this.safeTop })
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
  StepChip($$: StepChipParams) {
    Row({ space: 5 }) {
      Text($$.number)
        .fontSize(11)
        .fontWeight(FontWeight.Bold)
        .fontColor($$.active ? this.palette().onPrimary :
          ($$.done ? this.palette().primary : this.palette().muted))
      Text($$.label)
        .fontSize(12)
        .fontWeight($$.active ? FontWeight.Medium : FontWeight.Regular)
        .fontColor($$.active ? this.palette().onPrimary :
          ($$.done ? this.palette().primary : this.palette().muted))
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .layoutWeight(1)
        .textAlign(TextAlign.Center)
    }
    .layoutWeight(1)
    .height(40)
    .alignItems(VerticalAlign.Center)
    .justifyContent(FlexAlign.Center)
    .padding({ left: 6, right: 6 })
    .backgroundColor($$.active ? this.palette().primary :
      ($$.done ? this.palette().primaryContainer : this.palette().surface2))
    .borderRadius(12)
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
  MainPage() {
    Refresh({ refreshing: $$this.refreshingMain }) {
      Scroll() {
        Column({ space: 24 }) {
          Column() {
            this.SectionTitle({ title: this.strings().flowTitle })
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
                      this.activeTab = 1;
                  })
                } else {
                  if (this.connectedModel === '' || this.hapPath === '') {
                    Text(this.strings().renewNotReady)
                      .fontSize(12)
                      .fontColor(this.palette().onErrorContainer)
                      .lineHeight(18)
                      .width('100%')
                  }
                  Button(this.strings().renewNow)
                    .enabled(!this.busy && this.connectedModel !== '' && this.hapPath !== '')
                    .height(38)
                    .fontSize(13)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().onErrorContainer)
                    .backgroundColor(this.palette().surface)
                    .borderRadius(12)
                    .onClick(() => {
                      this.signAndInstall(true);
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
            Row({ space: 8 }) {
              this.StepChip({
                number: '1',
                label: this.strings().stepConnect,
                active: this.currentStep() === 1 && !this.stepDone(1),
                done: this.stepDone(1),
              })
              this.StepChip({
                number: '2',
                label: this.strings().stepPick,
                active: this.currentStep() === 2 && !this.stepDone(2),
                done: this.stepDone(2),
              })
              this.StepChip({
                number: '3',
                label: this.strings().stepInstall,
                active: this.currentStep() === 3 && !this.stepDone(3),
                done: this.stepDone(3),
              })
            }
            .width('100%')
            .padding(12)
            .backgroundColor(this.palette().surface)
            .borderRadius(20)
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)

          Row({ space: 8 }) {
            SymbolGlyph(this.signingReady ?
              $r('sys.symbol.checkmark_circle_fill') : $r('sys.symbol.info_circle_fill'))
              .fontSize(16)
              .fontColor([this.signingReady ? this.palette().primary : this.palette().muted])
            Text(this.signingStatusText())
              .fontSize(12.5)
              .fontColor(this.palette().muted)
              .lineHeight(18)
              .layoutWeight(1)
          }
          .width('100%')
          .padding({ left: 4, right: 4 })
          .alignItems(VerticalAlign.Center)
          .onClick(() => {
            if (!this.signingReady) {
              this.activeTab = 1;
            }
          })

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
              if (this.connectedModel !== '') {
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
                .enabled(!this.busy)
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
              Button(this.strings().signAndInstall)
                .enabled(!this.busy && this.transportAvailable() && this.signingReady &&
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
              Button(this.strings().directInstall)
                .enabled(!this.busy && this.transportAvailable() &&
                  this.connectedModel !== '' && this.hapPath !== '')
                .width('100%')
                .height(42)
                .fontSize(13.5)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.palette().primary)
                .backgroundColor(this.palette().primaryContainer)
                .borderRadius(14)
                .onClick(() => {
                  this.directInstall();
                })
              if (this.busy) {
                Row() {
                  LoadingProgress()
                    .width(26)
                    .height(26)
                    .color(this.palette().primary)
                }
                .width('100%')
                .justifyContent(FlexAlign.Center)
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
              }
              .width('100%')
              .alignItems(VerticalAlign.Center)
              if (this.logs.length === 0) {
                Text(this.strings().noLogs)
                  .fontSize(12.5)
                  .fontColor(this.palette().muted)
                  .width('100%')
              } else {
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
            .padding(16)
            .backgroundColor(this.palette().surface)
            .borderRadius(20)
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)

          Text(this.strings().footer)
            .fontSize(11.5)
            .fontColor(this.palette().muted)
            .lineHeight(17)
            .width('100%')
            .padding({ left: 4, right: 4 })
        }
        .width('100%')
        .padding({
          left: 20,
          right: 20,
          top: this.headerHeight() + 8,
          bottom: this.bottomInset(),
        })
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      .height('100%')
      .scrollBar(BarState.Off)
      .edgeEffect(EdgeEffect.Spring)
    }
    .width('100%')
    .height('100%')
    .onRefreshing(() => {
      this.refreshMain();
    })
  }

  @Builder
  SettingsPage() {
    Refresh({ refreshing: $$this.refreshingSettings }) {
      Scroll() {
        Column({ space: 24 }) {
          Column() {
            this.SectionTitle({ title: this.strings().appearance })
            Column() {
              Row() {
                Text(this.strings().theme)
                  .fontSize(15)
                  .fontColor(this.palette().fg)
                  .layoutWeight(1)
                Select([
                  { value: this.strings().themeSystem },
                  { value: this.strings().themeLight },
                  { value: this.strings().themeDark },
                ])
                  .selected(this.themeIndex())
                  .value(this.themeLabel())
                  .font({ size: 14 })
                  .fontColor(this.palette().muted)
                  .height(40)
                  .attributeModifier(new SelectSurface(this.palette().surface2))
                  .onSelect((index: number) => {
                    if (index >= 0 && index < THEME_MODES.length) {
                      this.setThemeMode(THEME_MODES[index]);
                    }
                  })
              }
              .width('100%')
              .height(60)
              .padding({ left: 16, right: 10 })
              .alignItems(VerticalAlign.Center)
              Divider()
                .color(this.palette().lineSoft)
                .margin({ left: 16, right: 16 })
              Row() {
                Text(this.strings().language)
                  .fontSize(15)
                  .fontColor(this.palette().fg)
                  .layoutWeight(1)
                Select([
                  { value: this.strings().languageSystem },
                  { value: this.strings().languageZh },
                  { value: this.strings().languageEn },
                ])
                  .selected(this.languageIndex())
                  .value(this.languageLabel())
                  .font({ size: 14 })
                  .fontColor(this.palette().muted)
                  .height(40)
                  .attributeModifier(new SelectSurface(this.palette().surface2))
                  .onSelect((index: number) => {
                    if (index >= 0 && index < LANGUAGE_MODES.length) {
                      this.setLocaleMode(LANGUAGE_MODES[index]);
                    }
                  })
              }
              .width('100%')
              .height(60)
              .padding({ left: 16, right: 10 })
              .alignItems(VerticalAlign.Center)
            }
            .width('100%')
            .padding({ top: 4, bottom: 4 })
            .backgroundColor(this.palette().surface)
            .borderRadius(20)
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)

          Column() {
            this.SectionTitle({ title: this.strings().accountSection })
            Column({ space: 12 }) {
              Row({ space: 10 }) {
                SymbolGlyph(this.accountSignedIn() ?
                  $r('sys.symbol.checkmark_circle_fill') : $r('sys.symbol.info_circle_fill'))
                  .fontSize(20)
                  .fontColor([this.accountSignedIn() ? this.palette().primary : this.palette().warn])
                Column({ space: 3 }) {
                  Text(this.accountStatusText())
                    .fontSize(15)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().fg)
                    .width('100%')
                  if (this.profileExpiresAt > 0) {
                    Text(formatString(this.strings().profileValidUntil, [this.profileDate()]))
                      .fontSize(12)
                      .fontColor(this.palette().muted)
                      .lineHeight(18)
                      .width('100%')
                  } else {
                    Text(this.strings().accountSetupHint)
                      .fontSize(12)
                      .fontColor(this.palette().muted)
                      .lineHeight(18)
                      .width('100%')
                  }
                }
                .layoutWeight(1)
                .alignItems(HorizontalAlign.Start)
              }
              .width('100%')
              .alignItems(VerticalAlign.Top)
              if (this.renewalStatus === 'due' || this.renewalStatus === 'expired') {
                Text(this.renewalStatus === 'expired' ? this.strings().renewalExpired :
                  formatString(this.strings().renewalDue, [`${this.renewalDays}`]))
                  .fontSize(12)
                  .fontColor(this.palette().error)
                  .lineHeight(18)
                  .width('100%')
              }
              Text(this.strings().authModeTitle)
                .fontSize(12)
                .fontColor(this.palette().muted)
                .width('100%')
              Row({ space: 8 }) {
                Button(this.strings().authModeService)
                  .enabled(!this.accountBusy)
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
                  .enabled(!this.accountBusy)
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
                  .enabled(!this.accountBusy)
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
                    .enabled(!this.accountBusy && this.saAppIdInput.trim() !== '')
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
                    .enabled(!this.accountBusy)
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
                    .enabled(!this.accountBusy && this.saJsonPath !== '' &&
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
                      .enabled(!this.accountBusy)
                      .layoutWeight(1)
                      .height(42)
                      .fontSize(13)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().primary)
                      .backgroundColor(this.palette().primaryContainer)
                      .borderRadius(12)
                      .onClick(() => {
                        this.clearServiceAccount();
                      })
                  }
                }
                .width('100%')
              } else {
                if (this.loggedIn) {
                  Button(this.strings().signOut)
                    .enabled(!this.accountBusy)
                    .width('100%')
                    .height(42)
                    .fontSize(14)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(this.palette().primary)
                    .backgroundColor(this.palette().primaryContainer)
                    .borderRadius(12)
                    .onClick(() => {
                      this.logoutHuawei();
                    })
                } else {
                  Text(this.strings().oauthClientIdLabel)
                    .fontSize(12)
                    .fontColor(this.palette().muted)
                    .width('100%')
                  TextInput({ placeholder: this.strings().oauthClientIdPlaceholder, text: this.clientIdInput })
                    .onChange((value: string) => {
                      this.clientIdInput = value;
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
                  Text(this.strings().oauthRedirectLabel)
                    .fontSize(12)
                    .fontColor(this.palette().muted)
                    .width('100%')
                  TextInput({ placeholder: this.strings().oauthRedirectPlaceholder, text: this.redirectInput })
                    .onChange((value: string) => {
                      this.redirectInput = value;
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
                  Text(this.strings().oauthClientSecretLabel)
                    .fontSize(12)
                    .fontColor(this.palette().muted)
                    .width('100%')
                  TextInput({ placeholder: this.strings().oauthClientSecretPlaceholder, text: this.oauthSecretInput })
                    .type(InputType.Password)
                    .onChange((value: string) => {
                      this.oauthSecretInput = value;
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
                  if (this.oauthHasSecret) {
                    Button(this.strings().oauthClearSecret)
                      .enabled(!this.accountBusy)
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
                  Row({ space: 10 }) {
                    Button(this.strings().saveConfig)
                      .enabled(!this.accountBusy)
                      .layoutWeight(1)
                      .height(42)
                      .fontSize(13.5)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().primary)
                      .backgroundColor(this.palette().primaryContainer)
                      .borderRadius(12)
                      .onClick(() => {
                        this.saveAccountConfig(false);
                      })
                    Button(this.strings().signInHuawei)
                      .enabled(!this.accountBusy && !this.waitingLogin)
                      .layoutWeight(1)
                      .height(42)
                      .fontSize(13.5)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().onPrimary)
                      .backgroundColor(this.palette().primary)
                      .borderRadius(12)
                      .onClick(() => {
                        this.startHuaweiLogin();
                      })
                  }
                  .width('100%')
                  if (this.waitingLogin) {
                    Row({ space: 10 }) {
                      LoadingProgress()
                        .width(20)
                        .height(20)
                        .color(this.palette().primary)
                      Text(this.strings().signingInWaiting)
                        .fontSize(12.5)
                        .fontColor(this.palette().muted)
                        .lineHeight(18)
                        .layoutWeight(1)
                      Button(this.strings().cancel)
                        .height(34)
                        .fontSize(12)
                        .fontWeight(FontWeight.Medium)
                        .fontColor(this.palette().fg)
                        .backgroundColor(this.palette().surface2)
                        .borderRadius(10)
                        .onClick(() => {
                          this.cancelHuaweiLogin();
                        })
                    }
                    .width('100%')
                    .alignItems(VerticalAlign.Center)
                  } else if (this.loginMode === 'manual') {
                    Text(this.strings().manualCodeHint)
                      .fontSize(12)
                      .fontColor(this.palette().muted)
                      .lineHeight(18)
                      .width('100%')
                    TextInput({ placeholder: this.strings().manualCodePlaceholder, text: this.manualCode })
                      .onChange((value: string) => {
                        this.manualCode = value;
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
                    Button(this.strings().confirmLogin)
                      .enabled(!this.accountBusy && this.manualCode.trim() !== '')
                      .width('100%')
                      .height(42)
                      .fontSize(14)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(this.palette().onPrimary)
                      .backgroundColor(this.palette().primary)
                      .borderRadius(12)
                      .onClick(() => {
                        this.submitManualCode();
                      })
                  }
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
              Row({ space: 10 }) {
                Button(this.strings().importSigningPickP12)
                  .enabled(!this.importBusy)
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
                  .enabled(!this.importBusy)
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
                .enabled(!this.importBusy)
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
                  .enabled(!this.importBusy)
                  .width('100%')
                  .height(40)
                  .fontSize(13)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(this.palette().primary)
                  .backgroundColor(this.palette().primaryContainer)
                  .borderRadius(12)
                  .onClick(() => {
                    this.clearImportedSigning();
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
              .padding({ left: 16, right: 16 })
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
          left: 20,
          right: 20,
          top: this.headerHeight() + 8,
          bottom: this.bottomInset(),
        })
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      .height('100%')
      .scrollBar(BarState.Off)
      .edgeEffect(EdgeEffect.Spring)
    }
    .width('100%')
    .height('100%')
    .onRefreshing(() => {
      this.refreshSettings();
    })
  }

  @Builder
  Body() {
    Column() {
      if (this.activeTab === 0) {
        this.MainPage()
      } else {
        this.SettingsPage()
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor(this.palette().bg)
  }

  @Builder
  SplashOverlay() {
    Stack() {
      Image($r('app.media.start_window_icon'))
        .width(this.getUIContext().px2vp(SPLASH_ICON_PX))
        .height(this.getUIContext().px2vp(SPLASH_ICON_PX))
        .objectFit(ImageFit.Contain)
      Column({ space: 4 }) {
        Text(this.strings().appName)
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor(this.palette().fg)
        Text(this.strings().appSubtitle)
          .fontSize(12)
          .fontColor(this.palette().muted)
      }
      .width('100%')
      .alignItems(HorizontalAlign.Center)
      .position({
        x: 0,
        y: this.getUIContext().px2vp(this.windowHeightPx) / 2 +
          this.getUIContext().px2vp(SPLASH_ICON_PX) / 2 + 18
      })
    }
    .width('100%')
    .height('100%')
    .alignContent(Alignment.Center)
    .backgroundColor(this.palette().bg)
    .opacity(this.splashLeaving ? 0 : 1)
    .animation({ duration: SPLASH_FADE_MS, curve: Curve.EaseOut })
    .hitTestBehavior(HitTestMode.Block)
    .onClick(() => {})
    .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])
  }

  build() {
    Stack() {
      if (this.splashLeaving || !this.splashVisible) {
        Navigation() {
          this.Body()
        }
        .title({ builder: this.Header, height: this.headerHeight() }, {
          barStyle: BarStyle.STACK,
          backgroundColor: Color.Transparent,
          systemMaterial: uiMaterial.Material.empty,
          scrollEffectOptions: {
            scrollEffectType: ScrollEffectType.GRADUAL_BLUR,
            blurEffectiveStartOffset: LengthMetrics.vp(0),
            blurEffectiveEndOffset: LengthMetrics.vp(96),
          },
        })
        .titleMode(NavigationTitleMode.Mini)
        .hideBackButton(true)
        .hideToolBar(true)
        .mode(NavigationMode.Stack)
        .width('100%')
        .height('100%')
        .ignoreLayoutSafeArea([LayoutSafeAreaType.SYSTEM], [LayoutSafeAreaEdge.TOP, LayoutSafeAreaEdge.BOTTOM])
        .backgroundColor(this.palette().bg)
      }

      if (this.splashVisible) {
        this.SplashOverlay()
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor(this.palette().bg)
    .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])
  }
}
