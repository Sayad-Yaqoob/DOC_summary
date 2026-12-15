<#
.SYNOPSIS
    One-click installer for PKCERT Report Generator on Windows.
.DESCRIPTION
    1. Ensures a local .venv exists and installs dependencies (if needed to build).
    2. Builds "PKCERT Report Generator.exe" in the repository root (unless already built or -Rebuild is passed).
    3. Installs the application to %LOCALAPPDATA%\Programs\PKCERT Report Generator\.
    4. Creates Desktop and Start Menu shortcuts named "PKCERT Report Generator".
#>
param(
    [switch]$Rebuild,
    [switch]$SkipShortcuts
)

$ErrorActionPreference = "Stop"

$AppName = "PKCERT Report Generator"
$ExeName = "$AppName.exe"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

function Resolve-BasePython {
    foreach ($cmd in @(
        @("py", "-3.12"),
        @("py", "-3.11"),
        @("py", "-3.13"),
        @("py", "-3"),
        @("python")
    )) {
        $exe = $cmd[0]
        $args = if ($cmd.Count -gt 1) { $cmd[1..($cmd.Count - 1)] } else { @() }
        if (Get-Command $exe -ErrorAction SilentlyContinue) {
            try {
                $verOut = & $exe @args -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
                if ($LASTEXITCODE -eq 0 -and $verOut) {
                    $parts = $verOut.Trim().Split(".")
                    if ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 11) {
                        return @{ Exe = $exe; Args = $args; Version = $verOut.Trim() }
                    }
                }
            } catch {
                continue
            }
        }
    }
    throw "Python 3.11+ is required to build from source. Install Python 3.12 from https://www.python.org/downloads/ and re-run install.bat."
}

$RootExe = Join-Path $RepoRoot $ExeName
$DistExe = Join-Path $RepoRoot "dist\$ExeName"

if ($Rebuild -or (-not (Test-Path $RootExe) -and -not (Test-Path $DistExe))) {
    $VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (-not (Test-Path $VenvPython)) {
        $py = Resolve-BasePython
        Write-Host "Creating Python $($py.Version) virtual environment in .venv..."
        & $py.Exe @($py.Args) -m venv (Join-Path $RepoRoot ".venv")
    }

    Write-Host "Installing application dependencies and PyInstaller..."
    $UvCmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($UvCmd) {
        & $UvCmd.Source pip install --python $VenvPython -r (Join-Path $RepoRoot "requirements.txt") pyinstaller
    } else {
        & $VenvPython -m pip install --upgrade pip
        & $VenvPython -m pip install -r (Join-Path $RepoRoot "requirements.txt") pyinstaller
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Dependency installation failed."
    }

    Write-Host "Building standalone executable ($ExeName)..."
    & (Join-Path $RepoRoot "build_exe.ps1")
} elseif ((-not (Test-Path $RootExe)) -and (Test-Path $DistExe)) {
    Copy-Item -Path $DistExe -Destination $RootExe -Force
}

if (-not (Test-Path $RootExe)) {
    throw "Expected executable not found at $RootExe."
}

# Install into standard per-user Windows Applications folder (no admin privileges required)
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\$AppName"
$InstallConfigDir = Join-Path $InstallDir "config"
$InstallAssetsDir = Join-Path $InstallDir "assets"
$InstallOutputDir = Join-Path $InstallDir "output"
$InstallInputDir = Join-Path $InstallDir "input"

Write-Host "Installing $AppName to $InstallDir..."
New-Item -ItemType Directory -Force -Path $InstallDir, $InstallConfigDir, $InstallAssetsDir, $InstallOutputDir, $InstallInputDir | Out-Null

Copy-Item -Path $RootExe -Destination (Join-Path $InstallDir $ExeName) -Force
Copy-Item -Path (Join-Path $RepoRoot "assets\logo.png") -Destination (Join-Path $InstallAssetsDir "logo.png") -Force
Copy-Item -Path (Join-Path $RepoRoot ".env.example") -Destination (Join-Path $InstallDir ".env.example") -Force

if (-not (Test-Path (Join-Path $InstallConfigDir "settings.json"))) {
    Copy-Item -Path (Join-Path $RepoRoot "config\settings.json") -Destination (Join-Path $InstallConfigDir "settings.json") -Force
}
Copy-Item -Path (Join-Path $RepoRoot "config\metadata_template.json") -Destination (Join-Path $InstallConfigDir "metadata_template.json") -Force

# Ensure icon exists for shortcuts
$IconDest = Join-Path $InstallDir "pkcert.ico"
$BuildIcon = Join-Path $RepoRoot "build\pkcert.ico"
if (Test-Path $BuildIcon) {
    Copy-Item -Path $BuildIcon -Destination $IconDest -Force
} elseif (Test-Path (Join-Path $RepoRoot ".venv\Scripts\python.exe")) {
    & (Join-Path $RepoRoot ".venv\Scripts\python.exe") -c "from PIL import Image; Image.open(r'$($RepoRoot)\assets\logo.png').save(r'$IconDest', format='ICO', sizes=[(256,256),(64,64),(32,32),(16,16)])"
}

foreach ($uFile in @("uninstall.ps1", "uninstall.bat")) {
    $srcU = Join-Path $RepoRoot $uFile
    if (Test-Path $srcU) {
        Copy-Item -Path $srcU -Destination (Join-Path $InstallDir $uFile) -Force
    }
}

if (-not $SkipShortcuts) {
    $WshShell = New-Object -ComObject WScript.Shell
    $InstalledExe = Join-Path $InstallDir $ExeName

    $StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    $DesktopDir = [Environment]::GetFolderPath("Desktop")

    foreach ($ShortcutDir in @($StartMenuDir, $DesktopDir)) {
        if ($ShortcutDir -and (Test-Path $ShortcutDir)) {
            $LnkPath = Join-Path $ShortcutDir "$AppName.lnk"
            $Shortcut = $WshShell.CreateShortcut($LnkPath)
            $Shortcut.TargetPath = $InstalledExe
            $Shortcut.WorkingDirectory = $InstallDir
            $Shortcut.Description = "PKCERT Cybersecurity Assessment Report Generator"
            if (Test-Path $IconDest) {
                $Shortcut.IconLocation = "$IconDest,0"
            }
            $Shortcut.Save()
            Write-Host "Created shortcut: $LnkPath"
        }
    }
}

Write-Host ""
Write-Host "Installation complete!" -ForegroundColor Green
Write-Host "  1. Run directly from repo root: $RootExe"
Write-Host "  2. Run installed app from Desktop / Start Menu: $AppName"
Write-Host "  3. Installed directory: $InstallDir"
