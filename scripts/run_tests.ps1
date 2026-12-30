<#
.SYNOPSIS
Executa todos os testes do workspace temporal-leak-bench usando o toolchain GNU.
#>

$repoRoot = 'C:\Users\kaike\Desktop\temporal-leak-bench'
$cargoExe = 'C:\Users\kaike\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin\cargo.exe'

Set-Location $repoRoot
Write-Host "Executando testes do workspace..."
$exitCode = 0
try {
    & $cargoExe test --workspace
} catch {
    $exitCode = $_.Exception.HResult
    Write-Error "Testes falharam com código $exitCode"
}
exit $exitCode