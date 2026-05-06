# AIProtect EC2 Bootstrap Script
# Runs as userdata on first boot - installs all prerequisites for kernel driver testing
# Log: C:\aiprotect-bootstrap.log

Start-Transcript -Path "C:\aiprotect-bootstrap.log" -Append

Write-Host "=== AIProtect EC2 Bootstrap ==="

# 1. Install Chocolatey
Write-Host "--- Installing Chocolatey ---"
Set-ExecutionPolicy Bypass -Scope Process -Force
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
Invoke-Expression ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))

# Refresh PATH
$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")

# 2. Install Python
Write-Host "--- Installing Python ---"
choco install python312 -y --no-progress
$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")

# 3. Install Visual Studio Build Tools + WDK
Write-Host "--- Installing VS Build Tools ---"
choco install visualstudio2022buildtools -y --no-progress --package-parameters "--add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.Tools.x86.x64 --add Microsoft.VisualStudio.Component.Windows11SDK.22621"

Write-Host "--- Installing WDK ---"
choco install windowsdriverkit11 -y --no-progress

# 4. Install Git (for cloning/transferring project)
Write-Host "--- Installing Git ---"
choco install git -y --no-progress

# 5. Enable test signing (takes effect after reboot)
Write-Host "--- Enabling test signing ---"
bcdedit /set testsigning on

# 6. Install signtool dependencies (Windows SDK)
Write-Host "--- Installing Windows SDK ---"
choco install windows-sdk-10-version-2004-windbg -y --no-progress 2>$null

# 7. Create project directory
Write-Host "--- Creating project directory ---"
New-Item -ItemType Directory -Force -Path "C:\aiprotect"

# 8. Install Python dependencies
Write-Host "--- Installing Python packages ---"
$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
& python -m pip install --upgrade pip 2>$null
& python -m pip install rich psutil watchdog boto3 python-dotenv 2>$null

# 9. Create a flag file so we know bootstrap completed
Write-Host "=== Bootstrap complete ==="
"Bootstrap completed at $(Get-Date)" | Out-File "C:\aiprotect-bootstrap-done.txt"

Stop-Transcript

# Reboot to activate test signing
Write-Host "Rebooting to activate test signing..."
Restart-Computer -Force
