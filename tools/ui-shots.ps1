# Capturas de la interfaz: compila dist\ClamGuard.Shots.Test.exe con src\*.cs y
# tools\UiShots.cs y guarda PNG del Panel, Ajustes, Cortafuegos, Cuarentena, IOC, Auditoria, Historial (con la lista Inicio de Windows), Herramientas y Acerca de (es-ES y en, escala 1.0
# y 1.5, y con el DPI real de la pantalla). Usa una carpeta de datos temporal y
# no pide permisos de administrador: no despliega, no instala ni arranca servicios.
param(
    [string]$Out
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $Out) { $Out = Join-Path $root 'dist\shots' }
$Out = [IO.Path]::GetFullPath($Out)

$fw = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$csc = Join-Path $fw 'csc.exe'
if (-not (Test-Path $csc)) { throw "No se encontro el compilador de .NET Framework 4.x: $csc" }

$dist = Join-Path $root 'dist'
if (-not (Test-Path $dist)) { New-Item -ItemType Directory -Path $dist | Out-Null }
$exe = Join-Path $dist 'ClamGuard.Shots.Test.exe'

$references = @(
    'System.dll', 'System.Core.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll',
    'System.ServiceProcess.dll', 'System.Runtime.Serialization.dll', 'System.Security.dll',
    'System.Web.Extensions.dll', 'System.Configuration.Install.dll', 'System.Management.dll',
    'System.IO.Compression.dll'
)
$arguments = @('/nologo', '/target:exe', '/platform:anycpu', '/optimize+', '/codepage:65001',
    "/out:$exe", '/main:ClamGuard.UiShots', "/win32icon:$(Join-Path $root 'app.ico')")
foreach ($reference in $references) {
    $path = Join-Path $fw $reference
    if (Test-Path $path) { $arguments += "/r:$path" }
}
$arguments += (Get-ChildItem (Join-Path $root 'src\*.cs') | ForEach-Object { $_.FullName })
$arguments += (Join-Path $root 'tools\UiShots.cs')
foreach ($lf in (Get-ChildItem (Join-Path $root 'lang\*.json') -ErrorAction SilentlyContinue)) {
    $arguments += "/resource:$($lf.FullName),ClamGuard.lang.$($lf.BaseName).json"
}

Write-Host "Compilando el arnes de capturas..."
& $csc $arguments
if ($LASTEXITCODE -ne 0) { throw "La compilacion fallo con codigo $LASTEXITCODE." }

if (-not (Test-Path $Out)) { New-Item -ItemType Directory -Path $Out | Out-Null }
# Solo se borran las capturas que genera esta herramienta, no otros PNG de la carpeta.
foreach ($pattern in @('panel-*.png', 'ajustes-*.png', 'cortafuegos-*.png', 'cuarentena-*.png', 'ioc-*.png', 'auditoria-*.png', 'historial-*.png', 'herramientas-*.png', 'acerca-*.png')) {
    Get-ChildItem (Join-Path $Out $pattern) -ErrorAction SilentlyContinue | Remove-Item -Force
}

$data = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardShots-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $data | Out-Null
$oldData = $env:CLAMGUARD_DATA
$oldElevate = $env:CLAMGUARD_NO_ELEVATE
try {
    $env:CLAMGUARD_DATA = $data
    $env:CLAMGUARD_NO_ELEVATE = '1'
    & $exe $Out
    $code = $LASTEXITCODE
    # Segunda pasada con el DPI real de la pantalla (como la aplicacion, que es dpiAware).
    if ($code -eq 0) {
        & $exe $Out --dpi-aware
        $code = $LASTEXITCODE
    }
} finally {
    $env:CLAMGUARD_DATA = $oldData
    $env:CLAMGUARD_NO_ELEVATE = $oldElevate
    Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue
}
if ($code -ne 0) { throw "El arnes de capturas termino con codigo $code." }

$count = @(Get-ChildItem (Join-Path $Out 'panel-*.png')).Count + @(Get-ChildItem (Join-Path $Out 'ajustes-*.png')).Count + @(Get-ChildItem (Join-Path $Out 'cortafuegos-*.png')).Count + @(Get-ChildItem (Join-Path $Out 'cuarentena-*.png')).Count + @(Get-ChildItem (Join-Path $Out 'ioc-*.png')).Count + @(Get-ChildItem (Join-Path $Out 'auditoria-*.png')).Count + @(Get-ChildItem (Join-Path $Out 'historial-*.png')).Count + @(Get-ChildItem (Join-Path $Out 'herramientas-*.png')).Count + @(Get-ChildItem (Join-Path $Out 'acerca-*.png')).Count
Write-Host "Capturas guardadas en ${Out}: $count PNG"
