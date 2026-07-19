# tmon'ni administrator huquqi bilan ishga tushiradi.
# Foydalanish:  .\run.ps1            yoki    .\run.ps1 -n 0.5 -s total

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot

$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "Administrator huquqi so'ralmoqda..." -ForegroundColor Yellow
    $argLine = @("-NoExit", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"") + $args
    Start-Process powershell -Verb RunAs -ArgumentList $argLine
    exit
}

Set-Location $root
python -m tmon @args
