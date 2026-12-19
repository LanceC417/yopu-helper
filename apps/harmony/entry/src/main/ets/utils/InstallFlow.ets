/** Real operation checkpoints, not elapsed-time or transfer-byte estimates. */
export interface InstallPhase { percent: number; label: string; }
export function installPhase(event: string, english: boolean): InstallPhase | null {
  if (event === 'prepare') { return { percent: 5, label: english ? 'Checking package and storage…' : '正在检查安装包与本机存储…' }; }
  if (event === 'reading_udid') { return { percent: 10, label: english ? 'Verifying connected device…' : '正在核对连接设备…' }; }
  if (event === 'parsing_bundle') { return { percent: 15, label: english ? 'Reading app information…' : '正在读取应用信息…' }; }
  if (event === 'request_device') { return { percent: 25, label: english ? 'Checking device registration…' : '正在核对设备登记…' }; }
  if (event === 'request_cert') { return { percent: 35, label: english ? 'Preparing debug certificate…' : '正在准备调试证书…' }; }
  if (event === 'request_profile') { return { percent: 45, label: english ? 'Requesting device Profile…' : '正在申请当前设备的 Profile…' }; }
  if (event === 'profile_ready' || event === 'profile_cached') { return { percent: 55, label: english ? 'Verifying signing materials…' : '正在校验签名材料…' }; }
  if (event === 'signing') { return { percent: 65, label: english ? 'Signing locally…' : '正在本机签名…' }; }
  if (event === 'signed') { return { percent: 75, label: english ? 'Rechecking device and materials…' : '正在再次核对设备与签名材料…' }; }
  if (event === 'installing') { return { percent: 85, label: english ? 'Transferring and installing…' : '正在传输并安装到设备…' }; }
  if (event === 'installed') { return { percent: 100, label: english ? 'Installation confirmed' : '已确认安装成功' }; }
  return null;
}
export function loginResultIsCurrent(captured: number, current: number): boolean { return captured === current; }
