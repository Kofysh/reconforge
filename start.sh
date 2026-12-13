#!/bin/bash
# Script de démarrage pour la présentation
# Copie la config d'exemple si nécessaire et lance le serveur

if [ ! -f reconforge.toml ]; then
  cp reconforge.example.toml reconforge.toml
  echo "Configuration d'exemple copiée vers reconforge.toml"
fi

echo "Lancement de ReconForge..."
cargo run -p recon-api
