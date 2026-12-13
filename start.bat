@echo off
REM Script de démarrage pour Windows
REM Copie la config d'exemple si nécessaire et lance le serveur

if not exist reconforge.toml (
    copy reconforge.example.toml reconforge.toml
    echo Configuration d'exemple copiee vers reconforge.toml
)

echo Lancement de ReconForge...
cargo run -p recon-api
