#!/usr/bin/env bash
# Self-check for this fork's local (license-free bypass) patch set.
# Bash rewrite of tools/check_local_patches.ps1 -- no PowerShell 7 dependency.
# Run from the repository root:  bash tools/check_local_patches.sh [repo-root]
# Exits non-zero if any bypass invariant is missing; wired into CI (shell: bash).
set -uo pipefail

RepoRoot=''
if [ $# -gt 0 ]; then RepoRoot=$1; fi
if [ -z "$RepoRoot" ]; then
    RepoRoot=$(cd "$(dirname "$0")/.." && pwd)
fi

checks=0
failures=0

test_pattern() {
    local file=$1 pattern=$2 name=$3
    local path="$RepoRoot/$file"
    checks=$((checks + 1))
    if [ ! -f "$path" ]; then
        printf 'FAIL [%s] file not found: %s\n' "$name" "$file"
        failures=$((failures + 1))
        return
    fi
    if grep -Pzq -- "$pattern" "$path"; then
        printf 'OK   [%s]\n' "$name"
    else
        printf 'FAIL [%s] pattern not found in %s\n' "$name" "$file"
        failures=$((failures + 1))
    fi
}

test_no_pattern() {
    local file=$1 pattern=$2 name=$3
    local path="$RepoRoot/$file"
    checks=$((checks + 1))
    if [ ! -f "$path" ]; then
        printf 'FAIL [%s] file not found: %s\n' "$name" "$file"
        failures=$((failures + 1))
        return
    fi
    if grep -Pzq -- "$pattern" "$path"; then
        printf 'FAIL [%s] forbidden pattern present in %s\n' "$name" "$file"
        failures=$((failures + 1))
    else
        printf 'OK   [%s]\n' "$name"
    fi
}

Verify='Sandboxie/core/drv/verify.c'
Util='Sandboxie/core/drv/util.c'
Updater='SandboxiePlus/Support/OnlineUpdater.cpp'
SupportCert='SandboxiePlus/Support/SupportCert.cpp'
SbieSupport='SandboxiePlus/SandMan/SbieSupport.cpp'
SandMan='SandboxiePlus/SandMan/SandMan.cpp'
Iss='Installer/Sandboxie-Plus.iss'
Nsi='Sandboxie/install/SandboxieVS.nsi'
Copy='Installer/copy_build.cmd'
ClassicUpdater='Sandboxie/apps/control/Updater.cpp'
ClassicFrame='Sandboxie/apps/control/MyFrame.cpp'
ClassicAbout='Sandboxie/apps/control/AboutDialog.cpp'

# 1-5: the four signature primitives keep their real BCrypt implementation.
test_pattern "$Verify" 'BCryptVerifySignature\(keyHandle' 'verify.c KphVerifySignature performs real signature check'
test_pattern "$Verify" 'BCryptCloseAlgorithmProvider\(signAlgHandle, 0\);\r?\n\r?\n\s+return status;' 'verify.c KphVerifySignature returns status'
test_pattern "$Verify" 'return status;\r?\n\}\r?\n\r?\nNTSTATUS KphVerifyFile\(' 'verify.c KphVerifyFile returns status'
test_pattern "$Verify" 'MyFreeHash\(&hashObj\);\r?\n\r?\n\s+return status;' 'verify.c KphVerifyBuffer returns status'
test_pattern "$Verify" 'return status;\r?\n\}\r?\n\r?\nNTSTATUS KphVerifyCurrentProcess\(\)' 'verify.c KphReadSignature returns status'
# 6: root mechanism must not read any certificate file at all.
test_no_pattern "$Verify" 'Certificate\.dat' 'verify.c does not read Certificate.dat'
# 7-8: keep the real code-integrity and caller-signature probes.
test_no_pattern "$Util" '_FX BOOLEAN MyIsTestSigning\(void\)\r?\n\{\r?\n#ifdef LICENSE_FREE\r?\n\s+return TRUE;' 'util.c no unconditional test-signing bypass'
test_no_pattern "$Util" '_FX BOOLEAN MyIsCallerSigned\(void\)\r?\n\{[^}]*#ifdef LICENSE_FREE[^}]*return TRUE;' 'util.c no unconditional caller-signature bypass'
# 9-10: service-port authorization must remain enforced.
test_pattern 'Sandboxie/core/drv/driver.c' 'BOOLEAN Driver_OsTestSigning = FALSE;' 'driver.c test-signing default false'
test_pattern 'Sandboxie/core/drv/api.c' 'if \(NT_SUCCESS\(status\) && !MyIsCallerSigned\(\)\)\s*status = STATUS_INVALID_SIGNATURE;' 'api.c Api_SetServicePort enforces signature'
# 11-13: no remaining consumer may consult the driver cert to gate features.
test_no_pattern 'Sandboxie/core/svc/UserServer.cpp' 'CertInfo\.opt_enc' 'UserServer.cpp EFS opt_enc gate removed'
test_no_pattern 'Sandboxie/core/dll/dns_filter.c' 'CertInfo\.opt_net' 'dns_filter.c opt_net gate removed'
test_no_pattern 'Sandboxie/core/dll/net.c' 'CertInfo' 'net.c cert gate removed'
# 14-17: the #ifdef guards are dead code unless the build system declares them.
test_pattern 'Sandboxie/core/drv/SboxDrv.vcxproj' '<PreprocessorDefinitions>[^<]*LICENSE_FREE[^<]*</PreprocessorDefinitions>' 'SboxDrv.vcxproj LICENSE_FREE defined'
# 15: every x64/ARM64 ClCompile and QtMoc group must define both macros,
# and stale Win32 configurations must stay removed.
SandManVcxproj="$RepoRoot/SandboxiePlus/SandMan/SandMan.vcxproj"
checks=$((checks + 1))
if [ ! -f "$SandManVcxproj" ]; then
    printf 'FAIL [SandMan.vcxproj defines LICENSE_FREE + NO_INSTALLER_UPDATE in all x64/ARM64 groups] file not found\n'
    failures=$((failures + 1))
else
    _defs=$(grep -c '<PreprocessorDefinitions>[^<]*LICENSE_FREE[^<]*NO_INSTALLER_UPDATE' "$SandManVcxproj" || true)
    _win32=$(grep -cE '(Debug|Release)\|Win32' "$SandManVcxproj" || true)
    if [ "$_defs" -ge 8 ] && [ "$_win32" -eq 0 ]; then
        printf 'OK   [SandMan.vcxproj all x64/ARM64 groups define LICENSE_FREE + NO_INSTALLER_UPDATE]\n'
    else
        printf 'FAIL [SandMan.vcxproj defines=%s (need >=8), win32_refs=%s (need 0)]\n' "$_defs" "$_win32"
        failures=$((failures + 1))
    fi
fi
test_pattern 'SandboxiePlus/SandMan/CMakeLists.txt' 'target_compile_definitions\(SandMan PRIVATE LICENSE_FREE NO_INSTALLER_UPDATE\)' 'SandMan CMakeLists LICENSE_FREE + NO_INSTALLER_UPDATE defined'
test_pattern '.github/workflows/ci-x.yml' 'SandboxiePlus\\cmake_plus\.cmd x64 build_qt6' 'CI Build compiles SandMan through cmake_plus.cmd'
# 18-22: NO_INSTALLER_UPDATE must guard every network/update entry point.
test_pattern "$Updater" 'CUpdaterProgressPtr COnlineUpdater::GetUpdates\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater GetUpdates disabled'
test_pattern "$Updater" 'CUpdaterProgressPtr COnlineUpdater::GetSupportCert\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater GetSupportCert disabled'
test_pattern "$Updater" 'bool COnlineUpdater::DownloadUpdate\([^}]*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater DownloadUpdate disabled'
test_pattern "$Updater" 'bool COnlineUpdater::RunInstaller\([^}]*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater RunInstaller disabled'
test_pattern "$Updater" 'void COnlineUpdater::Process\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater Process scheduling disabled'
# 23: GUI must not overwrite the certificate state returned by the driver.
test_no_pattern "$SandMan" 'g_CertInfo\.active\s*=\s*true;\s*g_CertInfo\.expired\s*=\s*false;' 'SandMan no certificate state forgery'
# 24-29: remaining OnlineUpdater entry points must stay guarded.
test_pattern "$Updater" 'void COnlineUpdater::CheckForUpdates\([^}]*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater CheckForUpdates disabled'
test_pattern "$Updater" 'bool COnlineUpdater::ApplyUpdate\([^}]*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater ApplyUpdate disabled'
test_pattern "$Updater" 'bool COnlineUpdater::DownloadInstaller\([^}]*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater DownloadInstaller disabled'
test_pattern "$SbieSupport" 'void CSbieUpdater::UpdateTemplates\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SbieSupport UpdateTemplates disabled'
test_pattern "$Updater" 'bool COnlineUpdater::IsLockRequired\([^}]*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater IsLockRequired disabled'
test_pattern "$Updater" 'bool COnlineUpdater::RunUpdater\([^}]*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater RunUpdater disabled'
# 30-31: driver keeps its hardcoded eternal certificate.
test_pattern "$Verify" 'Verify_CertInfo\.type\s*=\s*eCertEternal' 'verify.c KphValidateCertificate hardcodes eternal cert'
test_pattern "$Verify" 'NTSTATUS KphVerifyCurrentProcess\(\)\s*\{\s*return STATUS_SUCCESS;' 'verify.c KphVerifyCurrentProcess stubbed'
# 32-34: SandMan / SupportCert must not reach the updater or refresh certs.
test_pattern "$SandMan" 'void CSandMan::CheckForUpdates\(bool bManual\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SandMan CheckForUpdates disabled'
test_pattern "$SandMan" 'if \(scheme == "sbie"\) \{\s*#ifdef NO_INSTALLER_UPDATE' 'SandMan sbie:// scheme disabled'
test_pattern "$SupportCert" 'bool CSupportCert::CertRefreshRequired\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SupportCert CertRefreshRequired disabled'
test_pattern "$SupportCert" 'bool CSupportCert::TryRefreshCert\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SupportCert TryRefreshCert disabled'
test_pattern "$SupportCert" 'void CSupportCert::StartEval\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SupportCert StartEval disabled'
test_pattern "$SupportCert" 'quint32 CSupportCert::ReloadCert\([^{]*\{\s*quint32 Status = m_pInstance->VerifyCertificate\(\);\s*#ifdef NO_INSTALLER_UPDATE' 'SupportCert ReloadCert warnings disabled'
# 35: no dead references to the removed COnlineUpdater::UpdateCert.
test_no_pattern "$SbieSupport" 'm_pUpdater->UpdateCert' 'SbieSupport no UpdateCert references'
# 36-41: Classic UI must not contact the update/certificate servers.
test_pattern "$ClassicUpdater" 'bool CUpdater::CheckUpdates\([^{]*\{[^}]*online update checks disabled[^}]*return false;' 'Classic Updater CheckUpdates disabled'
test_pattern "$ClassicUpdater" '//CreateThread\(NULL, 0, UpdaterServiceThread' 'Classic Updater thread spawn commented'
test_no_pattern "$ClassicFrame" '(?m)^\s*CUpdater::GetInstance\(\)\.CheckUpdates\(this, false\);' 'Classic MyFrame no active auto update check'
test_pattern "$ClassicFrame" '//\s*CUpdater::GetInstance\(\)\.CheckUpdates\(this, false\);' 'Classic MyFrame update block commented'
test_pattern "$ClassicAbout" 'static BOOL GetCertificateFromServer\([^{]*\{[^}]*certificate retrieval disabled[^}]*return FALSE;' 'Classic AboutDialog cert download disabled'
test_no_pattern "$ClassicAbout" '(?m)^\s*DownloadCertificateData\(L"sandboxie-plus\.com"' 'Classic AboutDialog no active cert HTTP call'
# 42-46: UpdUtil must not run or ship at install time.
test_pattern "$Iss" ';\s*Filename: "\{app\}\\UpdUtil\.exe"' 'Plus installer UpdUtil run commented'
test_pattern "$Iss" ';\s*Name: "RefreshBuild"' 'Plus installer RefreshBuild task commented'
test_pattern "$Nsi" ';\s*Call CheckUpdates' 'Classic installer update check commented'
test_pattern "$Nsi" ';\s*File /oname=UpdUtil\.exe' 'Classic installer UpdUtil packaging commented'
test_pattern "$Copy" 'rem\s+copy /y.*UpdUtil\.exe' 'copy_build no longer stages UpdUtil'

# 47: once the upstream merge lands, the MCP module must not consult the
# driver certificate state at all (enforced by check 47 below).
Mcp='SandboxiePlus/SandMan/Mcp/McpTools.cpp'
if [ ! -f "$RepoRoot/$Mcp" ]; then
    printf 'SKIP [MCP certificate gate removed] (upstream MCP files not merged yet)\n'
else
    test_no_pattern "$Mcp" 'g_CertInfo' 'MCP certificate gate removed'
fi

# 76: the generic file download entry point stays disabled.
test_pattern "$Updater" 'CUpdaterProgressPtr COnlineUpdater::DownloadFile\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'OnlineUpdater DownloadFile disabled'
# 48-50: issue report upload entry points must stay disabled.
BoxReport='SandboxiePlus/SandMan/Boxes/BoxReport.cpp'
test_pattern "$BoxReport" 'QNetworkReply\* CBoxReport::SubmitReport\(const QString& BoxName\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'BoxReport SubmitReport(BoxName) disabled'
test_pattern "$BoxReport" 'QNetworkReply\* CBoxReport::SubmitReport\(const QString& ReportText[^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'BoxReport SubmitReport upload disabled'
test_pattern "$BoxReport" 'bool CBoxReport::Submit\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'BoxReport Submit disabled'
# 51-56: SandMan must not open external links or prompt for report uploads.
test_pattern "$SandMan" 'void CSandMan::OpenUrl\(QUrl url\)\s*\{[^}]*scheme == "http" \|\| scheme == "https"' 'SandMan OpenUrl blocks external links'
test_pattern "$SandMan" 'void CSandMan::OpenOnlineDocumentation\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SandMan OpenOnlineDocumentation disabled'
test_pattern "$SandMan" 'void CSandMan::OpenBrowser\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SandMan OpenBrowser disabled'
test_pattern 'SandboxiePlus/SandMan/Windows/DocumentationWindow.cpp' '#ifndef NO_INSTALLER_UPDATE\s*QDesktopServices::openUrl\(link\);' 'DocumentationWindow external links blocked'
test_pattern 'SandboxiePlus/Support/UpdaterPage.cpp' '#ifndef NO_INSTALLER_UPDATE\s*QDesktopServices::openUrl\(InfoUrl\);' 'UpdaterPage external update link disabled'
test_pattern "$SupportCert" 'void CSupportCert::OpenUrl\(const QString& Url\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SupportCert OpenUrl blocked'
test_pattern "$SbieSupport" 'void CSbieUpdater::Process\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SbieSupport Process scheduling disabled'
test_no_pattern "$SandMan" 'else if \(g_Certificate\.isEmpty\(\)\)\s*\{\s*LabelText = theConf->GetString\("Updater/LabelMessage"\)' 'SandMan Patreon support label removed'
test_no_pattern "$SandMan" 'if \(scheme == "addon"\) \{\s*m_AddonManager->TryInstallAddon' 'SandMan addon:// scheme install disabled'
test_pattern "$SandMan" 'void CSandMan::OnHelp\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SandMan OnHelp disabled'
test_pattern "$SandMan" 'void CSandMan::NotifyDiagEvents\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SandMan NotifyDiagEvents disabled'
test_pattern "$SandMan" 'void CSandMan::ShowDiagReport\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SandMan ShowDiagReport disabled'
test_pattern "$SandMan" 'void CSandMan::SubmitDiagReport\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'SandMan SubmitDiagReport disabled'
# 57-58: popup help links go through OpenUrl; diagnostic prompt has no Submit button.
PopUp='SandboxiePlus/SandMan/Windows/PopUpWindow.h'
test_no_pattern "$PopUp" 'void\s+OnHelp\(\) \{ QDesktopServices::openUrl' 'PopUpWindow OnHelp routes through OpenUrl'
test_pattern "$PopUp" '#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*QToolButton\* pSubmit = new QToolButton\(\);' 'PopUpWindow diag prompt Submit button hidden'
# 59-60: MCP issue_prefill is hidden and refused.
McpReport='SandboxiePlus/SandMan/Mcp/McpReport.cpp'
test_pattern "$McpReport" '#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*Tools\.append\(Tool\("issue_prefill"' 'McpReport issue_prefill hidden from Describe'
test_pattern "$McpReport" 'static QJsonObject CallIssuePrefill\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'McpReport CallIssuePrefill disabled'
# 61-64: settings window hides the support page and optional add-on list.
Settings='SandboxiePlus/SandMan/Windows/SettingsWindow.cpp'
test_pattern "$Settings" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: the support / updater page is not available in this build\s*\r?\n\s*ui\.tabs->removeTab\(ui\.tabs->indexOf\(ui\.tabSupport\)\);' 'SettingsWindow support page removed'
test_pattern "$Settings" 'ui\.tabsAddons->removeTab\(ui\.tabsAddons->indexOf\(ui\.tabAddonList\)\);' 'SettingsWindow optional add-on list removed'
test_no_pattern "$Settings" 'else if \(pTab == ui\.tabAddons\)\s*\{\s*if \(theConf->GetInt\("Options/CheckForAddons", 2\) == 1\)' 'SettingsWindow no automatic addon list refresh'
test_pattern "$Settings" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n[^#]*ui\.lblImDisk->setVisible\(false\);' 'SettingsWindow ImDisk download link hidden'
# 65: box options also hide the ImDisk download link.
test_pattern 'SandboxiePlus/SandMan/Windows/OptionsGeneral.cpp' '#ifdef NO_INSTALLER_UPDATE\s*\r?\n[^#]*ui\.lblImDisk->setVisible\(false\);' 'OptionsGeneral ImDisk download link hidden'
# 66-69: addon list refresh and online installation disabled at the source.
Addon='SandboxiePlus/SandMan/AddonManager.cpp'
test_pattern "$Addon" 'void CAddonManager::UpdateAddonsWhenNotCached\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'AddonManager UpdateAddonsWhenNotCached disabled'
test_pattern "$Addon" 'void CAddonManager::UpdateAddons\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'AddonManager UpdateAddons disabled'
test_pattern "$Addon" 'SB_PROGRESS CAddonManager::TryInstallAddon\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'AddonManager TryInstallAddon disabled'
test_pattern "$Addon" 'SB_PROGRESS CAddonManager::InstallAddon\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'AddonManager InstallAddon disabled'
# 70-74: wizards and views drop the update page and add-on prompts.
test_pattern 'SandboxiePlus/SandMan/Wizards/SetupWizard.cpp' '#if defined\(_WIN32\) && !defined\(NO_INSTALLER_UPDATE\)' 'SetupWizard update page skipped'
test_pattern 'SandboxiePlus/SandMan/Wizards/BoxAssistant.cpp' '#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*setPage\(Page_Submit, new CSubmitPage\);' 'BoxAssistant submit page removed'
test_pattern 'SandboxiePlus/SandMan/Wizards/BoxAssistant.cpp' 'void CBoxAssistant::ShowReport\([^{]*\{\s*#ifdef NO_INSTALLER_UPDATE' 'BoxAssistant ShowReport disabled'
test_pattern 'SandboxiePlus/SandMan/Views/TraceView.cpp' '#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*theGUI->GetAddonManager\(\)->GetAddons\(\);' 'TraceView stack-trace addon prompt disabled'
test_pattern 'SandboxiePlus/SandMan/Wizards/NewBoxWizard.cpp' '#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*theGUI->GetAddonManager\(\)->TryInstallAddon\("ImDisk"' 'NewBoxWizard ImDisk prompt disabled'
# 75: MCP session window never offers to send a report after Finish.
test_pattern 'SandboxiePlus/SandMan/Mcp/McpSessionWindow.cpp' 'void CMcpSessionWindow::OfferPendingReport\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE' 'McpSessionWindow report offer disabled'

# Fork: caller authorization uses install-dir + component filename whitelist
# instead of the upstream .sig signature, also in test-signing mode.
test_no_pattern "$Util" 'Driver_OsTestSigning' 'util.c caller whitelist not bypassed by test-signing mode'
test_no_pattern "$Util" 'KphVerifyCurrentProcess' 'util.c caller whitelist no longer uses legacy signature probe'
test_pattern "$Util" "0 == _wcsnicmp\\(uni->Buffer, Driver_HomePathNt, Driver_HomePathNt_Len\\)\\s*&&\\s*\\r?\\n\\s*uni->Buffer\\[Driver_HomePathNt_Len\\] == L'\\\\\\\\'" 'util.c caller whitelist enforces install directory boundary'
test_pattern "$Util" '_wcsicmp\(nptr, L"SbieSvc\.exe"\) == 0' 'util.c caller whitelist allows SbieSvc.exe'
test_pattern "$Util" '_wcsicmp\(nptr, L"SandMan\.exe"\) == 0' 'util.c caller whitelist allows SandMan.exe'
test_pattern "$Util" '_wcsicmp\(nptr, L"SbieCtrl\.exe"\) == 0' 'util.c caller whitelist allows SbieCtrl.exe'
test_pattern "$Util" '_wcsicmp\(nptr, L"Start\.exe"\) == 0' 'util.c caller whitelist allows Start.exe'
test_pattern "$Util" 'Process_GetProcessName\(Driver_Pool, \(ULONG_PTR\)PsGetCurrentProcessId\(\)' 'util.c caller whitelist inspects caller image path'

# 76-77: compatibility template online update link is hidden in this build.
test_pattern "$Settings" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: compatibility templates are shipped with the build[^\r\n]*\r?\n\s*ui\.lblUpdateTemplates->setVisible\(false\);' 'SettingsWindow template update link hidden'
test_pattern "$Settings" 'void CSettingsWindow::UpdateCompatStatus\(\)\s*\{[^{}]*#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: never show the online template update link\s*\r?\n\s*ui\.lblUpdateTemplates->setVisible\(false\);' 'SettingsWindow UpdateCompatStatus keeps template link hidden'
# Fork: troubleshooting.7z packs Troubleshooting\* so the archive root is sbie/;
# ScriptManager falls back to sbie/, and the two stray language files live inside sbie/.
test_pattern 'SandboxiePlus/SandMan/Engine/ScriptManager.cpp' 'if \(!QFile::exists\(IssueDir \+ "layout\.json"\) && QFile::exists\(IssueDir \+ "sbie/layout\.json"\)\)\s*\r?\n\s*IssueDir \+= "sbie/";' 'ScriptManager troubleshooting.7z sbie/ fallback'
checks=$((checks + 1))
if [ -f "$RepoRoot/SandboxiePlus/SandMan/Troubleshooting/sbie/lang_ar.json" ] && [ -f "$RepoRoot/SandboxiePlus/SandMan/Troubleshooting/sbie/lang_fa.json" ] \
   && [ ! -f "$RepoRoot/SandboxiePlus/SandMan/Troubleshooting/lang_ar.json" ] && [ ! -f "$RepoRoot/SandboxiePlus/SandMan/Troubleshooting/lang_fa.json" ]; then
    printf 'OK   [Troubleshooting language files live inside sbie/]\n'
else
    printf 'FAIL [Troubleshooting language files live inside sbie/]\n'
    failures=$((failures + 1))
fi
# Fork: offline documentation defaults to the built-in viewer and online fallbacks are off.
test_pattern "$SandMan" 'CSandMan::DocumentationTarget CSandMan::ChooseDocumentationTarget\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE(?:(?!#else|DocumentationTarget::Online)[\s\S])*?return DocumentationTarget::Offline;' 'SandMan ChooseDocumentationTarget defaults to offline viewer'
test_pattern "$SandMan" 'static bool OnlineDocumentationFallbackEnabled\(\)\s*\{\s*#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: the online fallback is disabled in this build\s*\r?\n\s*return false;\s*\r?\n#else\s*\r?\n\s*return theConf->GetBool\("Options/DocumentationOnlineFallback", true\);\s*\r?\n#endif\s*\r?\n\}' 'SandMan online documentation fallback disabled'
test_pattern "$SandMan" 'if \(OnlineDocumentationFallbackEnabled\(\)\)\s*\r?\n\s*return openOnline\(\);' 'SandMan RouteDocumentation uses online fallback helper'
test_pattern "$SandMan" 'if \(!OnlineDocumentationFallbackEnabled\(\)\) \{' 'SandMan HandleMessageDocumentation uses online fallback helper'
# Fork: the Help menu hides entries that only open web pages.
test_pattern "$SandMan" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: these entries only open web pages, which this build never does\s*\r?\n\s*m_pContribution->setVisible\(false\);\s*\r?\n\s*m_pManual->setVisible\(false\);\s*\r?\n\s*m_pForum->setVisible\(false\);' 'SandMan Help menu hides online-only entries'
test_pattern "$SandMan" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: the built-in viewer is available without certificate checks\s*\r?\n\s*GetDocumentationWindow\(\)->ShowDocumentation\(\);' 'SandMan offline documentation menu always opens built-in viewer'
test_pattern "$SandMan" '#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*ToolBarAction\{ "", nullptr \},[^\r\n]*\r?\n\s*ToolBarAction\{ "Contribute", m_pContribution \}\s*\r?\n#endif' 'SandMan toolbar items drop Contribute entry'
test_pattern "$SandMan" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: these entries only open web pages, which this build never does[\s\S]*?m_pUpdate = nullptr;' 'SandMan Help menu drops unavailable update entry'
test_pattern "$SandMan" '#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*ToolBarAction\{ "CheckForUpdates", m_pUpdate \},\s*\r?\n#endif' 'SandMan toolbar items drop unavailable update entry'
# Fork: supporter certificate notice boxes no longer embed website links.
test_pattern "$SandMan" 'exclusively available to project supporters\."\)\.arg\(BoxDisplayName\);\s*\r?\n#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*Message\.append\(' 'SandMan cert notice 6008 links guarded'
test_pattern "$SandMan" 'require an <b>advanced</b> supporter certificate\."\)\.arg\(BoxDisplayName\);\s*\r?\n#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*if\(g_CertInfo\.active\)' 'SandMan cert notice 6009 links guarded'
test_pattern "$SandMan" 'these presets will be ignored\."\)\.arg\(BoxDisplayName\);\s*\r?\n#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*Message\.append\(' 'SandMan cert notice 6004 links guarded'
# Fork: remaining documentation/certificate QMessageBoxes contain no web links.
test_pattern "$SandMan" 'void CSandMan::ShowDocumentationInfo\(QWidget\* pParent, bool bOfferOnline\)\s*\r?\n\{\s*\r?\n#ifdef NO_INSTALLER_UPDATE[\s\S]*?QMessageBox::information\(pParent \? pParent : this, "Sandboxie-Plus",\s*\r?\n\s*tr\("The built-in documentation viewer is unavailable\."\)\);' 'SandMan ShowDocumentationInfo drops online offer and links'
test_pattern "$SandMan" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*QString AboutText = tr\([\s\S]*?"Visit sandboxie-plus\.com for more information\.<br />"[\s\S]*?"Icons from icons8\.com"' 'SandMan About text drops external links'
test_pattern "$SbieSupport" 'Message = tr\("The selected feature requires an <b>advanced</b> supporter certificate\."\);\s*\r?\n#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*if \(iType == 2 && CERT_IS_TYPE\(g_CertInfo, eCertPatreon\)\)\s*\r?\n\s*Message\.append\(tr\("<br />you need to be on the Great Patreon level or higher to unlock this feature\."\)\);\s*\r?\n#else' 'SbieSupport advanced certificate notice drops links'
test_pattern "$SbieSupport" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: no certificate website links in this build\s*\r?\n\s*if \(iType == 2\)\s*\r?\n\s*Message = tr\("The selected feature set is only available to project supporters\."\);' 'SbieSupport feature set notice drops links'
# Fork: the settings page offers only the built-in documentation viewer and hides dead online controls.
test_pattern "$Settings" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: there is no online documentation mode; keep only the built-in viewer and the ask prompt\.\s*\r?\n\s*ui\.cmbDocumentationMode->clear\(\);\s*\r?\n\s*ui\.cmbDocumentationMode->addItem\(tr\("Built-in documentation browser"\), 0\);\s*\r?\n\s*ui\.cmbDocumentationMode->addItem\(tr\("Ask every time"\), 2\);\s*\r?\n\s*ui\.lblDocumentationOnlineSource->setVisible\(false\);\s*\r?\n\s*ui\.cmbDocumentationOnlineSource->setVisible\(false\);\s*\r?\n\s*ui\.chkDocumentationFallback->setVisible\(false\);\s*\r?\n#endif' 'SettingsWindow fork documentation options drop online controls'
test_pattern "$Settings" 'const int documentationMode = theConf->GetInt\("Options/DocumentationMode", 0\) == 2 \? 2 : 0;\s*\r?\n\s*ui\.cmbDocumentationMode->setCurrentIndex\(qMax\(0, ui\.cmbDocumentationMode->findData\(documentationMode\)\)\);' 'SettingsWindow fork documentation mode load maps legacy modes'
test_pattern "$Settings" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*theConf->SetValue\("Options/DocumentationMode", ui\.cmbDocumentationMode->currentData\(\)\.toInt\(\)\);\s*\r?\n#else' 'SettingsWindow fork documentation mode save uses item data'
# Fork: the documentation window hides its online-only actions.
DocWin='SandboxiePlus/SandMan/Windows/DocumentationWindow.cpp'
test_pattern "$DocWin" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: online documentation is never opened in this build\s*\r?\n\s*m_OpenOnline->setVisible\(false\);\s*\r?\n#endif\s*\r?\n\s*m_CopyOnlineLink' 'DocumentationWindow toolbar Open Online hidden'
test_pattern "$DocWin" 'm_MissingImages->setEnabled\(false\);' 'DocumentationWindow missing-images online action disabled'
test_pattern "$DocWin" '#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: the indicator only opens the article online, which this build never does\s*\r?\n\s*m_Indicator->setVisible\(true\);\s*\r?\n#endif' 'DocumentationWindow missing-images indicator hidden'
test_pattern "$DocWin" '#ifndef NO_INSTALLER_UPDATE\s*\r?\n\s*choice\(navigation, "Online", m_OpenOnline->text\(\), \{ m_OpenOnline \}\);\s*\r?\n#endif' 'DocumentationWindow navigation chooser skips Online'
test_pattern "$DocWin" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: online documentation is never opened in this build\s*\r?\n\s*openOnline->setVisible\(false\);\s*\r?\n#else\s*\r?\n\s*openOnline->setEnabled\(!online\.isEmpty\(\)\);\s*\r?\n#endif\s*\r?\n\s*menu->addAction\(tr\("Copy Online URL"' 'DocumentationWindow page menu Open Online hidden'
test_pattern "$DocWin" '#ifdef NO_INSTALLER_UPDATE\s*\r?\n\s*// Fork: online documentation is never opened in this build\s*\r?\n\s*openOnline->setVisible\(false\);\s*\r?\n#else\s*\r?\n\s*openOnline->setEnabled\(!online\.isEmpty\(\)\);\s*\r?\n#endif\s*\r?\n\s*\} else \{' 'DocumentationWindow link menu Open Online hidden'
test_pattern "$DocWin" '// Fork: external links are never opened in this build\s*\r?\n\s*openInBrowser->setVisible\(false\);' 'DocumentationWindow link menu Open in Browser hidden'
# Fork: GetIssueDir() ends with a slash, so GetScript must not insert another one.
test_pattern 'SandboxiePlus/SandMan/Engine/ScriptManager.cpp' 'return ReadFileAsString\(Root \+ Path\);' 'ScriptManager GetScript joins issue dir without double slash'
printf '\n'
if [ "$failures" -gt 0 ]; then
    printf 'BYPASS SELF-CHECK FAILED: %s of %s checks failed.\n' "$failures" "$checks"
    exit 1
fi
printf 'BYPASS SELF-CHECK PASSED: all %s checks passed.\n' "$checks"
