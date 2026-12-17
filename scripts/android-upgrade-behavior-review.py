#!/usr/bin/env python3
"""仓库内 Android 签名升级行为复核入口。

从仓库根目录或任意目录运行均可：
    python3 scripts/android-upgrade-behavior-review.py

脚本不读取真实账号、真实签名材料或外部验收脚本。它先核对导致第三轮问题的
生产接线，再调用相对路径的 Gradle Wrapper 运行正式 JUnit 回归，并解析 JUnit
XML 确认每个必需行为用例都真实执行、通过且没有被跳过。
"""
from __future__ import annotations

import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "apps/android"
TEST_CLASS = "com.yopu.helper.service.Round3RegressionTest"
RESULT_XML = ANDROID / "app/build/test-results/testDebugUnitTest" / f"TEST-{TEST_CLASS}.xml"

EXPECTED_TESTS = {
    # P0 冷启动迁移、归属证据、失败保留与重试。
    "legacyImportedIsMigratedBeforeFirstReadAndPreservesSourceAndExpiry",
    "legacyOnlineIsMigratedWithoutEndorsingCurrentPrincipalAndNeverUsedAsCache",
    "unknownSourceLegacyControlKeepsMetadataAndFilesAcrossReadsAndRestarts",
    "accountSwitchAfterUpgradeDoesNotReuseOnlineMaterialOwnedByPreviousPrincipal",
    "successfulImportedMigrationIsIdempotentAcrossConsecutiveStarts",
    "incompleteLegacyRetainsMetadataAndMigratesAfterRestartWithRestoredProfile",
    "metadataReadFailureKeepsLegacyThenRetriesOnRestart",
    "interruptedMigrationKeepsLegacyAndMetadataThenRetriesOnRestart",
    "restartAfterPublishedMigrationCleansOnlyVerifiedDuplicateLegacyAndReconcilesDisplay",
    "restartKeepsDifferentLegacyBytesEvenWhenVersionAlreadyExists",
    # P1 使用时重验选中 Profile（导入件与在线缓存）。
    "importedMaterialValidJustBeforeBoundarySignsOnceWithoutChangingMaterial",
    "importedProfileAtExactBoundaryAndAfterExpiryFailsBeforeSigning",
    "importedDamagedProfileFailsBeforeSigningAndKeepsBytes",
    "importedMaterialBindingFailureIsReportedInChineseWithoutSigningOrInstall",
    "importedProfileWhoseParsedExpiryIsEarlierThanMetadataIsRejected",
    "ownedOnlineCacheValidJustBeforeBoundaryIsReusedWithoutNetworkOrMaterialChange",
    "ownedOnlineCacheAtBoundaryAndPastExpiryFailsBeforeSigningOrNetwork",
    "damagedOnlineCacheProfileFailsBeforeSigningOrNetwork",
    "onlineCacheBindingFailureIsReportedInChineseWithoutSigningOrNetwork",
    "onlineCacheProfileWhoseParsedExpiryPassedFailsEvenIfMetadataIsFuture",
    # P2 显式非破坏来源切换与回退。
    "importedOnlyUserCanSelectOnlineApplyAndRetainImportedMaterial",
    "onlineApplicationFailureKeepsImportedThenExplicitFallbackSignsOffline",
    "switchingBackToOnlineNeedsNoOldOnlineCacheAndNeverDeletesEitherKind",
    "clearingImportedKeepsOwnedOnlineAndAllowsFallbackSigningFromCache",
    "clearingOnlineKeepsImportedAndFallsBackToOfflineMaterial",
}


def read_repo_file(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def review_source_contracts() -> list[str]:
    service = read_repo_file("apps/android/app/src/main/java/com/yopu/helper/service/SigningService.kt")
    policy = read_repo_file("apps/android/app/src/main/java/com/yopu/helper/service/SigningSourcePolicy.kt")
    settings = read_repo_file("apps/android/app/src/main/java/com/yopu/helper/ui/SettingsScreen.kt")

    # P0：构造期先迁移再校准；迁移读旧元数据，先提交并回读，再删除旧件。
    migrated = service.index("migrateLegacyIfNeeded()\n            reconcileBeforeRead()")
    init_at = service.index("    init {")
    require(init_at < migrated, "SigningService 必须先迁移/校准再允许首次读取")
    migrate_fn = service.index("private fun migrateLegacyIfNeeded()")
    migrate_end = service.index("private suspend fun ensureOnlineReady()", migrate_fn)
    migrate = service[migrate_fn:migrate_end]
    require(migrate.index("auth.getMeta(META_PROFILE_EXPIRES_AT") < migrate.index("versions.commitFiles("),
            "迁移必须在任何展示元数据写回前读取旧有效期")
    require("val verified = versions.current()" in migrate and migrate.index("val verified = versions.current()") < migrate.rindex("key.delete()"),
            "旧件只能在提交版本再次读取成功之后回收")
    cleanup_at = migrate.index("if (sameCommittedCopy) {")
    require(cleanup_at < migrate.index("key.delete()") < migrate.rindex("key.delete()") and
            "key.readBytes().contentEquals(alreadyCommitted.files.keyFile.readBytes())" in migrate,
            "指针已切换的重复旧根只能在逐字节核对后回收，不同内容必须保留")
    require("principal = if (isOnline) \"\" else principalNow()" in migrate,
            "旧在线材料不得被补写为当前登录主体的缓存")
    require("if (hasLegacyArtifacts()) return" in service, "未迁移/不完整旧件存在时读取不得覆盖旧展示键")

    # P1：签名/安装前对最终选中材料重新解析及校验，再调用 signHap 和 install。
    verify_fn = service.index("private suspend fun verifyMaterialAtUse")
    sign_fn = service.index("suspend fun signAndInstall(")
    verify_body = service[verify_fn:sign_fn]
    require(verify_body.index("transport.profileExpiry(") < verify_body.index("transport.verifyMaterial("),
            "使用前必须先重验 Profile 有效期，再校验密钥/证书")
    require("ref.meta.expiresAt <= now || parsedExpiry <= now" in verify_body,
            "到期边界必须按 <= now 拒绝")
    sign_body = service[sign_fn:]
    require(sign_body.index("verifyMaterialAtUse(selected, SOURCE_IMPORTED)") < sign_body.index("transport.signHap("),
            "导入材料必须在签名前重验")
    require(sign_body.index("verifyMaterialAtUse(cachedOnline, SOURCE_ONLINE)") < sign_body.index("ensureOnlineReady()"),
            "有效且归属当前账号的在线缓存必须在网络操作或签名前重验")
    require(sign_body.index("verifyMaterialAtUse(issued, SOURCE_ONLINE)") < sign_body.index("transport.signHap("),
            "新申请/复用的在线材料必须在签名前重验")
    require("请重新导入" in verify_body and "请重新申请" in verify_body,
            "失败提示须分别明确要求重新导入或重新申请")

    # P2 / Settings：来源偏好是下一次签名选择，不要求旧在线缓存；导入卡片展示独立有效期。
    require("SOURCE_ONLINE -> ActiveMaterial(SOURCE_ONLINE, SOURCE_ONLINE, online)" in policy,
            "显式 online 偏好不得在没有缓存时静默落回 imported")
    require("if (activeSource == SOURCE_IMPORTED) {" in settings,
            "仅持有导入材料时也必须显示申请在线的切换入口")
    require("if (onlineReady && activeSource == SOURCE_IMPORTED)" not in settings,
            "在线切换入口不得再依赖旧在线缓存存在")
    require("if (importedReady && activeSource != SOURCE_IMPORTED) {" in settings,
            "在线待申请或申请失败后必须仍显示切回离线入口")
    require("signing.importedProfileExpiresAt()" in settings and
            "Instant.ofEpochSecond(importedProfileExpiresAt)" in settings,
            "导入卡片必须显示导入版本自己的有效期，不能用当前在线有效期代替")
    return [
        "PASS source: 冷启动先保存旧来源/有效期，无可用新版本不覆盖；新版可读后才回收",
        "PASS source: 旧在线迁移不背书当前主体；导入与在线缓存均在 signHap/install 前重验",
        "PASS source: 仅导入可显式选在线并回退；导入卡片有效期独立于生效在线来源",
    ]


def run_formal_suite() -> list[str]:
    env = os.environ.copy()
    if not env.get("JAVA_HOME"):
        bundled_jdk = Path("/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home")
        if bundled_jdk.is_dir():
            env["JAVA_HOME"] = str(bundled_jdk)
    command = [
        str(ANDROID / "gradlew"), "-p", "apps/android",
        "testDebugUnitTest", "--tests", TEST_CLASS, "--console=plain",
    ]
    # Gradle 对相对路径的项目目录执行；不修改任何配置或外部验收文件。
    completed = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True)
    if completed.returncode != 0:
        sys.stderr.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        raise AssertionError(f"正式 JUnit 回归退出码 {completed.returncode}")

    require(RESULT_XML.is_file(), f"缺少目标 JUnit 报告: {RESULT_XML.relative_to(ROOT)}")
    root = ET.parse(RESULT_XML).getroot()
    cases = root.findall("testcase")
    seen: dict[str, int] = {}
    for case in cases:
        name = case.attrib["name"]
        seen[name] = seen.get(name, 0) + 1
        failed = case.find("failure") is not None or case.find("error") is not None or case.find("skipped") is not None
        require(not failed, f"正式用例未通过或被跳过: {name}")
    missing = sorted(EXPECTED_TESTS - seen.keys())
    duplicate = sorted(name for name, count in seen.items() if count != 1)
    require(not missing, f"缺少必需行为用例: {missing}")
    require(not duplicate, f"用例未唯一执行: {duplicate}")
    require(int(root.attrib.get("failures", "0")) == 0 and int(root.attrib.get("errors", "0")) == 0
            and int(root.attrib.get("skipped", "0")) == 0,
            "JUnit 报告包含失败、错误或跳过")
    return [f"PASS junit: {TEST_CLASS} tests={len(cases)} failures=0 errors=0 skipped=0"]


def main() -> int:
    try:
        lines = review_source_contracts()
        lines += run_formal_suite()
    except (AssertionError, OSError, ET.ParseError, KeyError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
