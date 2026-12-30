# Script para fazer cargo check no workspace (compila sem gerar binários).
# Nota: este ambiente tem problema de linker (dlltool) após `cargo clean`; o check
# ainda compila as crates e pode falhar se o linker não estiver configurado.
# Use apenas se as crates já estiverem compiladas.

$repoRoot = 'C:\Users\kaike\Desktop\temporal-leak-bench'
$cargoExe = 'C:\Users\kaike\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin\cargo.exe'

Set-Location $repoRoot
Write-Host "Executando: cargo check --workspace ..."
& $cargoExe check --workspace 2>&1 | Out-Host
Write-Host "Check concluído (próximo ao fim se não houver erros de linker)."