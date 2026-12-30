# Script para formatar o código Rust do projeto temporal-leak-bench usando o toolchain GNU.
$repoRoot = 'C:\Users\kaike\Desktop\temporal-leak-bench'
$cargoExe = 'C:\Users\kaike\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin\cargo.exe'

Set-Location $repoRoot
Write-Host "Executando: $cargoExe fmt --all"
& $cargoExe fmt --all
Write-Host "Formatação concluída."