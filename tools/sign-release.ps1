<#
  Firma las huellas SHA-256 de una version de ClamGuard.

  ClamGuard solo se autoactualiza si el archivo SHA256SUMS.txt de la version
  publicada en GitHub va acompanado de SHA256SUMS.txt.sig firmado con la clave
  privada de tools\new-release-key.ps1. Asi, aunque alguien consiguiera subir
  un paquete a GitHub, no podria instalarlo en los equipos sin esa clave.

  Uso:
    .\tools\sign-release.ps1                      # firma dist\SHA256SUMS.txt
    .\tools\sign-release.ps1 -Sums ruta\SHA256SUMS.txt

  Una version publicada por GitHub Actions se vuelve a compilar alli, asi que sus
  archivos no son los de dist\. Descarga su ZIP y su SHA256SUMS.txt en una carpeta
  y firma ese SHA256SUMS.txt (ClamGuard.exe se comprueba dentro del ZIP):
    .\tools\sign-release.ps1 -Sums C:\ruta\v1.3.0\SHA256SUMS.txt

  Crea <Sums>.sig (firma RSA-SHA256 en Base64). Subela a la version de GitHub
  (pagina de la version > Edit > adjuntar archivo, o con gh):
    gh release upload v1.3.0 C:\ruta\v1.3.0\SHA256SUMS.txt.sig
#>
param(
    [string]$Sums,
    [string]$Key = (Join-Path $env:USERPROFILE '.clamguard\release-signing-key.xml')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $Sums) { $Sums = Join-Path $root 'dist\SHA256SUMS.txt' }
if (-not (Test-Path $Sums)) { throw "No existe $Sums. Compila antes con .\build.ps1." }
if (-not (Test-Path $Key)) { throw "No existe la clave privada $Key. Creala con .\tools\new-release-key.ps1." }

# Solo se firma si las huellas son de los archivos que hay junto a ellas: el
# ejecutable y el paquete de esta version. Firmar huellas equivocadas haria que
# ningun equipo pudiera actualizarse.
$dir = Split-Path -Parent $Sums
$entries = @{}
foreach ($line in Get-Content $Sums) {
    if ($line -match '^([0-9a-fA-F]{64})\s+\*?(\S.*)$') { $entries[$Matches[2].Trim()] = $Matches[1].ToLowerInvariant() }
}
$zipName = @($entries.Keys | Where-Object { $_ -like 'ClamGuard-*-win.zip' })
if (-not $entries.ContainsKey('ClamGuard.exe') -or $zipName.Count -ne 1) {
    throw "$Sums debe incluir ClamGuard.exe y un unico ClamGuard-<version>-win.zip."
}
# La version publicada por GitHub Actions solo trae el ZIP y SHA256SUMS.txt: si
# ClamGuard.exe no esta al lado, se comprueba el que va dentro del ZIP.
$exeFile = Join-Path $dir 'ClamGuard.exe'
$tempExe = $null
if (-not (Test-Path $exeFile) -and (Test-Path (Join-Path $dir $zipName[0]))) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead((Join-Path $dir $zipName[0]))
    try {
        $entry = $archive.Entries | Where-Object { $_.FullName -eq 'ClamGuard.exe' } | Select-Object -First 1
        if (-not $entry) { throw "El ZIP no contiene ClamGuard.exe." }
        $tempExe = Join-Path ([IO.Path]::GetTempPath()) ('cg-sign-' + [Guid]::NewGuid().ToString('N') + '.exe')
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $tempExe)
        $exeFile = $tempExe
    } finally { $archive.Dispose() }
}
try {
foreach ($name in @('ClamGuard.exe', $zipName[0])) {
    $file = if ($name -eq 'ClamGuard.exe') { $exeFile } else { Join-Path $dir $name }
    if (-not (Test-Path $file)) { throw "No existe $file para comprobar su huella." }
    $actual = (Get-FileHash $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $entries[$name]) { throw "La huella de $name no coincide con el archivo de $dir." }
}
$exeVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($exeFile).FileVersion
if ($zipName[0] -notlike ("ClamGuard-" + ($exeVersion -replace '\.0$', '') + "-win.zip")) {
    throw "La version de ClamGuard.exe ($exeVersion) no coincide con el paquete $($zipName[0])."
}
} finally {
    if ($tempExe) { Remove-Item $tempExe -Force -ErrorAction SilentlyContinue }
}

Write-Host "Contenido que se va a firmar ($Sums):"
Get-Content $Sums | ForEach-Object { Write-Host "  $_" }

$csp = New-Object System.Security.Cryptography.CspParameters 24
$csp.Flags = [System.Security.Cryptography.CspProviderFlags]::CreateEphemeralKey
$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider $csp
try {
    $rsa.FromXmlString([IO.File]::ReadAllText($Key))
    $data = [IO.File]::ReadAllBytes($Sums)
    $sig = $rsa.SignData($data, 'SHA256')
    if (-not $rsa.VerifyData($data, 'SHA256', $sig)) { throw 'La firma recien creada no se verifica.' }
    $out = $Sums + '.sig'
    [IO.File]::WriteAllText($out, [Convert]::ToBase64String($sig))
    Write-Host "Firma creada: $out"
} finally {
    $rsa.Dispose()
}
