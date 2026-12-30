# Removes the Windows install. Your policy/audit files stay where they are.
$Dest = Join-Path $env:LOCALAPPDATA "mcp-guard"
if (Test-Path $Dest) { Remove-Item $Dest -Recurse -Force }
$userPath = [Environment]::GetEnvironmentVariable("Path","User")
[Environment]::SetEnvironmentVariable("Path", (($userPath -split ";") | Where-Object { $_ -and $_ -ne $Dest }) -join ";", "User")
Write-Host "removed mcp-guard (pip version: pip uninstall mcp-guard)"
