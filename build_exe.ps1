# Build standalone Windows executable: "PKCERT Report Generator.exe"
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

$PythonExe = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    throw "Virtual environment not found at .\.venv\. Run .\install.bat or create .venv and install requirements.txt + pyinstaller first."
}

New-Item -ItemType Directory -Force -Path "build" | Out-Null

Write-Host "Generating application icon from assets/logo.png..."
& $PythonExe -c "from PIL import Image; img = Image.open('assets/logo.png'); img.save('build/pkcert.ico', format='ICO', sizes=[(256,256),(128,128),(64,64),(48,48),(32,32),(16,16)])"

Write-Host "Building standalone executable via PyInstaller..."
& $PythonExe -m PyInstaller --noconfirm --clean PKCERT_Report_Generator.spec

$DistExe = Join-Path $RootDir "dist\PKCERT Report Generator.exe"
$RootExe = Join-Path $RootDir "PKCERT Report Generator.exe"
if (-not (Test-Path $DistExe)) {
    throw "Build finished without producing $DistExe"
}

# Remove legacy underscored executable name if present
Remove-Item (Join-Path $RootDir "dist\PKCERT_Report_Generator.exe") -ErrorAction SilentlyContinue
Remove-Item (Join-Path $RootDir "PKCERT_Report_Generator.exe") -ErrorAction SilentlyContinue

Copy-Item -Path $DistExe -Destination $RootExe -Force

Write-Host "Built successfully:"
Write-Host "  - $RootExe"
Write-Host "  - $DistExe"
