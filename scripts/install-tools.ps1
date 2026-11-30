# Installe Trivy et Syft sous Windows : versions épinglées, empreintes SHA-256 vérifiées.
#
#   powershell -ExecutionPolicy Bypass -File scripts\install-tools.ps1
#
# Les exécutables vont dans %LOCALAPPDATA%\agentguard\bin, ajouté au PATH de l'utilisateur.
# Les versions 0.69.4, 0.69.5 et 0.69.6 de Trivy sont refusées (piégées en mars 2026, CVE-2026-33634).
param(
    [string]$Dest = "$env:LOCALAPPDATA\agentguard\bin",
    [string]$TrivyVersion = "0.71.0",
    [string]$SyftVersion = "1.57.1"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # accélère Invoke-WebRequest
# Windows PowerShell 5.1 n'active pas toujours TLS 1.2, exigé par GitHub
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

if ($TrivyVersion -in @("0.69.4", "0.69.5", "0.69.6")) {
    throw "Trivy $TrivyVersion est compromis (CVE-2026-33634) : choisir une autre version."
}

New-Item -ItemType Directory -Force -Path $Dest | Out-Null
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("agentguard-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null

$tools = @(
    @{ Name = "trivy.exe"
       Zip  = "trivy_${TrivyVersion}_windows-64bit.zip"
       Base = "https://github.com/aquasecurity/trivy/releases/download/v$TrivyVersion"
       Sums = "trivy_${TrivyVersion}_checksums.txt" },
    @{ Name = "syft.exe"
       Zip  = "syft_${SyftVersion}_windows_amd64.zip"
       Base = "https://github.com/anchore/syft/releases/download/v$SyftVersion"
       Sums = "syft_${SyftVersion}_checksums.txt" }
)

try {
    foreach ($t in $tools) {
        $zip = Join-Path $tmp $t.Zip
        $sums = Join-Path $tmp $t.Sums
        Write-Host "Téléchargement de $($t.Zip)..."
        Invoke-WebRequest -Uri "$($t.Base)/$($t.Zip)" -OutFile $zip -UseBasicParsing
        Invoke-WebRequest -Uri "$($t.Base)/$($t.Sums)" -OutFile $sums -UseBasicParsing

        # empreinte attendue = ligne "<sha256>  <fichier>" du fichier checksums de la release
        $line = Select-String -Path $sums -Pattern ([regex]::Escape($t.Zip) + '\s*$') | Select-Object -First 1
        if (-not $line) { throw "Pas d'empreinte publiée pour $($t.Zip) : vérifier le nom du fichier sur la page de la release." }
        $expected = ($line.Line -split '\s+')[0].ToLower()
        $actual = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLower()
        if ($expected -ne $actual) { throw "Empreinte invalide pour $($t.Zip) : attendu $expected, obtenu $actual" }

        $out = Join-Path $tmp ($t.Name + ".d")
        Expand-Archive -Path $zip -DestinationPath $out -Force
        $exe = Get-ChildItem -Path $out -Recurse -Filter $t.Name | Select-Object -First 1
        if (-not $exe) { throw "$($t.Name) introuvable dans l'archive $($t.Zip)" }
        Copy-Item $exe.FullName (Join-Path $Dest $t.Name) -Force
        Write-Host "  OK  sha256 $actual"
    }
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

# Ajout au PATH de l'utilisateur (une seule fois)
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
if (($userPath -split ';') -notcontains $Dest) {
    [Environment]::SetEnvironmentVariable("Path", ($userPath.TrimEnd(';') + ";" + $Dest), "User")
    Write-Host "Ajouté au PATH : $Dest  (fermer puis rouvrir le terminal VS Code)"
}
$env:Path = "$env:Path;$Dest"

& (Join-Path $Dest "trivy.exe") --version
& (Join-Path $Dest "syft.exe") version
