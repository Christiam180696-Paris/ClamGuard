<#
  Crea la clave con la que se firman las versiones de ClamGuard.

  La clave privada se guarda FUERA del repositorio, en
  %USERPROFILE%\.clamguard\release-signing-key.xml, con permisos solo para el
  usuario actual. Guarda una copia de seguridad: sin ella no se pueden firmar
  nuevas versiones y ClamGuard dejaria de autoactualizarse.

  Imprime la clave publica, que va en src\ReleaseSignature.cs (PublicKeyXml).

  Uso: .\tools\new-release-key.ps1 [-Force]
#>
param([switch]$Force)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:USERPROFILE '.clamguard'
$keyFile = Join-Path $dir 'release-signing-key.xml'
if ((Test-Path $keyFile) -and -not $Force) {
    throw "Ya existe $keyFile. Usa -Force solo si quieres sustituirla (las versiones firmadas con la anterior dejaran de valer)."
}
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }

$csp = New-Object System.Security.Cryptography.CspParameters 24   # PROV_RSA_AES (SHA-256)
$csp.Flags = [System.Security.Cryptography.CspProviderFlags]::CreateEphemeralKey
$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider 3072, $csp
try {
    [IO.File]::WriteAllText($keyFile, $rsa.ToXmlString($true))
    # Solo el usuario actual puede leer la clave privada.
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -Path $keyFile -AclObject $acl
    Write-Host "Clave privada: $keyFile (haz una copia de seguridad en lugar seguro)"
    Write-Host ''
    Write-Host 'Clave publica para src\ReleaseSignature.cs:'
    Write-Host $rsa.ToXmlString($false)
} finally {
    $rsa.Dispose()
}
