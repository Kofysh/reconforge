# Script de démarrage PowerShell pour Windows
# Copie la config d'exemple si nécessaire et lance le serveur

if (-not (Test-Path "reconforge.toml")) {
    Copy-Item "reconforge.example.toml" "reconforge.toml"
    Write-Host "Configuration d'exemple copiée vers reconforge.toml"
}

Write-Host "Lancement de ReconForge..."
cargo run -p recon-api
