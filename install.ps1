# mcp-guard installer for Windows (PowerShell).
#   irm https://raw.githubusercontent.com/amanvicky/mcp-guard/main/install.ps1 | iex
$ErrorActionPreference = "Stop"
$Dest = Join-Path $env:LOCALAPPDATA "mcp-guard"
$Repo = "https://raw.githubusercontent.com/amanvicky/mcp-guard/main"
New-Item -ItemType Directory -Force $Dest | Out-Null
foreach ($f in "mcpguard.py","proxy.py","http_proxy.py") {
  if (Test-Path $f) { Copy-Item $f (Join-Path $Dest $f) -Force }
  else {
    try { Invoke-WebRequest "$Repo/$f" -OutFile (Join-Path $Dest $f) }
    catch { Write-Host "download failed for $f - check your connection/proxy, then re-run."; exit 1 }
  }
}
$py = (Get-Command python -ErrorAction SilentlyContinue) -or (Get-Command py -ErrorAction SilentlyContinue)
if (-not $py) { Write-Host "note: Python not found. Install Python 3.10+ from python.org (tick 'Add to PATH'), then re-run." }
Set-Content (Join-Path $Dest "mcp-guard.cmd") "@echo off`r`npython `"$Dest\mcpguard.py`" %*"
$userPath = [Environment]::GetEnvironmentVariable("Path","User")
if ($userPath -notlike "*$Dest*") {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$Dest", "User")
  Write-Host "added $Dest to your user PATH - open a new terminal for it to take effect."
}
Write-Host "installed mcp-guard to $Dest"
Write-Host "next:  mcp-guard --init --yes   then   mcp-guard --sample injection-refund"
