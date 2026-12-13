# Construit l'interface et démarre ReconForge sur Windows avec la cible GNU.
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    if (-not (Test-Path -LiteralPath 'reconforge.toml')) {
        Copy-Item -LiteralPath 'reconforge.example.toml' -Destination 'reconforge.toml'
        Write-Host 'Configuration locale créée : reconforge.toml'
    }

    & pnpm --dir frontend install --frozen-lockfile
    if ($LASTEXITCODE -ne 0) { throw 'Installation des dépendances frontend échouée.' }

    & pnpm --dir frontend build
    if ($LASTEXITCODE -ne 0) { throw 'Compilation du frontend échouée.' }

    $env:SQLX_OFFLINE = 'true'
    & rustup run 1.100.0-x86_64-pc-windows-gnu cargo build -p recon-api --features embed-ui --target x86_64-pc-windows-gnu
    if ($LASTEXITCODE -ne 0) { throw 'Compilation Windows GNU du serveur échouée.' }

    & '.\target\x86_64-pc-windows-gnu\debug\recon-api.exe'
    if ($LASTEXITCODE -ne 0) { throw "ReconForge s'est arrêté avec le code $LASTEXITCODE." }
} finally {
    Pop-Location
}
