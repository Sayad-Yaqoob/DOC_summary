$ErrorActionPreference = "SilentlyContinue"
$AppName = "PKCERT Report Generator"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\$AppName"
$StartMenuLnk = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$AppName.lnk"
$DesktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "$AppName.lnk"

Remove-Item $StartMenuLnk -Force
Remove-Item $DesktopLnk -Force
if (Test-Path $InstallDir) {
    Remove-Item $InstallDir -Recurse -Force
}
Write-Host "$AppName has been uninstalled from $InstallDir and shortcuts removed."
