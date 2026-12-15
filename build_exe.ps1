# Build standalone Windows executable: dist\PKCERT_Report_Generator.exe
$ErrorActionPreference = "Stop"

$PythonExe = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    throw "Virtual environment not found at .\.venv\. Create it and install requirements.txt + pyinstaller first."
}

New-Item -ItemType Directory -Force -Path "build" | Out-Null

Write-Host "Generating application icon from assets/logo.png..."
& $PythonExe -c "from PIL import Image; img = Image.open('assets/logo.png'); img.save('build/pkcert.ico', format='ICO', sizes=[(256,256),(128,128),(64,64),(48,48),(32,32),(16,16)])"

Write-Host "Building standalone executable via PyInstaller..."
& $PythonExe -m PyInstaller --noconfirm --clean PKCERT_Report_Generator.spec

if (-not (Test-Path "dist\PKCERT_Report_Generator.exe")) {
    throw "Build finished without producing dist\PKCERT_Report_Generator.exe"
}

Write-Host "Built successfully: dist\PKCERT_Report_Generator.exe"
