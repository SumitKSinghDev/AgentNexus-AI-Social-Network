# Launch AgentNexus AI Vite Frontend
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$FrontendDir = Resolve-Path (Join-Path $ScriptDir "..\frontend")
Set-Location $FrontendDir
npm.cmd run dev
