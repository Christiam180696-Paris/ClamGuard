# Anti-ransomware (archivos trampa) — Plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Objetivo:** que el servicio residente de ClamGuard detecte un ransomware por su comportamiento (archivos trampa y ráfagas de renombrados), corte al culpable cuando la identificación sea fiable y avise en los demás casos.

**Arquitectura:**
- La lógica pura (nombres y estado de las trampas, reglas de decisión, ventanas de actividad, elección del mayor escritor, filtro de confianza) va en clases públicas que `tools\test.ps1` puede probar cargando `dist\ClamGuard.Test.exe`.
- Un orquestador, `RansomwareGuard`, con sus propios `FileSystemWatcher` (independientes de `clamd`), une esa lógica con la reacción: cortar, cuarentena y registro.
- Se engancha en `ClamGuardService` como los demás componentes.

**Tecnologías:** C# 5, .NET Framework 4.8 compilado con `csc.exe` (`build.ps1`), P/Invoke a `rstrtmgr.dll` / `kernel32.dll`; pruebas en PowerShell (`tools\test.ps1`).

**Spec:** `docs/superpowers/specs/2026-12-07-anti-ransomware-design.md`

## Restricciones globales

- **Código:** C# 5 sin NuGet. Las referencias son solo las de `build.ps1:24-34`; no se añade ninguna.
- **Interfaz:** los textos nuevos van en español en el código, con su traducción exacta en `lang\en.json`. La prueba "Todas las entradas se traducen exactamente" debe seguir pasando.
- **Nombres de amenaza:**
  - `Heuristics.ClamGuard.Ransomware.Canary` (corte);
  - `Heuristics.ClamGuard.Ransomware.Suspected` (aviso sin corte);
  - `Heuristics.ClamGuard.Ransomware.Burst` (ráfaga).
- **Nombres de las trampas:** `!!!ClamGuard-no-tocar-<EQUIPO>.docx` y `~~~ClamGuard-no-tocar-<EQUIPO>.xlsx`. `<EQUIPO>` es `Environment.MachineName` con los caracteres fuera de `[A-Za-z0-9-]` sustituidos por `-`. Atributo `Hidden` y no `System`.
- **Dónde van las trampas:** solo en las raíces de `AppPaths.EffectiveMonitorPaths` cuyo último segmento no sea `Temp`.
- **Umbrales:**
  - ráfaga: ≥ 20 renombrados con cambio de extensión en 10 s por raíz;
  - aviso de ráfaga: como máximo uno por raíz cada 10 min;
  - "actividad" al borrar una trampa: ≥ 5 eventos ajenos a las trampas en ±10 s en la raíz;
  - mayor escritor: ≥ 2 MB/s y ≥ 3× el segundo, en una ventana de ~1 s;
  - verificación periódica de las trampas: cada 5 min.
- **Nunca se corta:**
  - imágenes en `C:\Windows`, `C:\Program Files` o `C:\Program Files (x86)`;
  - cualquier firma Authenticode válida;
  - ClamGuard, ClamAV, `explorer.exe` y OneDrive;
  - lo que está en `AllowList`.
- **Ajuste:** `AntiRansomwareEnabled`, `[DataMember(Order = 26)]`, `true` en `ApplyDefaults`.
- **En la interfaz y el README** se habla de "detección y respuesta", nunca de "bloqueo".
- **Verificación de cada tarea:** `.\build.ps1 -Test` y `.\tools\test.ps1` terminan con `0 fallidas`. La línea base es de 136 correctas.

## Foco de revisión

1. **OneDrive tocando una trampa sin cambiar su contenido** (sincronizar o deshidratar): no debe dar alarma. Prueba en la tarea 3: `Decide` con `Unchanged` → `Ignore`.
2. **El usuario borra una trampa a mano** sin otra actividad: recrear en silencio. Pruebas en las tareas 3 y 5.
3. **Una trampa de otro equipo** aparece en una carpeta sincronizada: ignorarla siempre. Pruebas en las tareas 2 y 5.
4. **El servicio arranca con una carpeta vigilada que no existe o sin permiso de escritura:** se registra un aviso y el resto sigue funcionando. Prueba en la tarea 2: `Ensure` con una raíz inexistente no lanza y devuelve el resto.
5. **Un proceso firmado o del sistema** escribe mucho mientras se toca una trampa: nunca se corta. Pruebas en la tarea 4: `IsTrustedImage` y `PickTopWriter` con un candidato no elegible.

---

### Tarea 1: Ajuste `AntiRansomwareEnabled` y reinicio de `clamd` al cambiar `clamd.conf`

**Archivos:**
- Modificar: `src\AppSettings.cs:45` (campo nuevo tras `MonitorAllProfiles`) y `ApplyDefaults` (`:61-73`)
- Modificar: `src\ClamGuardService.cs:174-206` (`ReloadSettingsIfChanged`)
- Pruebas: `tools\test.ps1`, nueva `Section 'Anti-ransomware: ajustes'` antes del resumen final

**Interfaces:**
- Produce: `public bool AntiRansomwareEnabled` en `AppSettings`.

- [ ] **Paso 1: escribir las pruebas que fallan**

```powershell
Section 'Anti-ransomware: ajustes'
$s = New-Object ClamGuard.AppSettings
Check 'Anti-ransomware activado por defecto' ($s.AntiRansomwareEnabled -eq $true)
$json = '{"ClamdPort":3310,"OnAccessEnabled":true}'
$path = Join-Path $env:CLAMGUARD_DATA 'settings.json'
[IO.File]::WriteAllText($path, $json)
$loaded = [ClamGuard.AppSettings]::Load()
Check 'Una configuracion antigua sin el campo queda activada' ($loaded.AntiRansomwareEnabled -eq $true)
Remove-Item $path
```

- [ ] **Paso 2: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera que la compilación termine bien y que las dos pruebas nuevas den `[FAIL]` (la propiedad no existe → `$null`).

- [ ] **Paso 3: implementar.**
  - **Ajuste:** añadir el campo con `/// <summary>Protección anti-ransomware por archivos trampa.</summary>` y `AntiRansomwareEnabled = true;` en `ApplyDefaults`.
  - **`ReloadSettingsIfChanged`:**
    - leer `AppPaths.ClamdConf` como texto (o `""` si no existe) antes de `ClamAv.WriteConfigs(fresh)` y otra vez después;
    - si el texto cambió y no se reinicia ya por `portChanged`, registrar `AppLog.Info("La configuración del motor cambió; se reinicia clamd.")` y llamar a `_clamd.Restart()`;
    - unificar los dos reinicios en uno.

- [ ] **Paso 4: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `0 fallidas`.

- [ ] **Paso 5: commit.**

```powershell
git add src\AppSettings.cs src\ClamGuardService.cs tools\test.ps1
git commit -m "Anti-ransomware: ajuste nuevo; clamd se reinicia si cambia clamd.conf"
```

---

### Tarea 2: Trampas: nombres, raíces y almacén (`CanaryStore`)

**Archivos:**
- Crear: `src\Canaries.cs`
- Modificar: `src\ResidentMonitor.cs:265-271` (`IsIgnoredPath`: ignorar cualquier trampa, de este u otro equipo)
- Pruebas: `tools\test.ps1`, `Section 'Anti-ransomware: trampas'`

**Interfaces:**
- **Produce** (en `namespace ClamGuard`):
  - `public enum CanaryState { Intact, Missing, Modified }`
  - `public sealed class CanaryStore`:
    - `public CanaryStore(string manifestPath, string machineTag)`
    - `public static string MachineTag()`: devuelve el nombre saneado del equipo.
    - `public static string[] CanaryNames(string machineTag)`: devuelve los 2 nombres, en el orden `!!!…docx`, `~~~…xlsx`.
    - `public static bool IsCanaryName(string fileName)`: `true` para el patrón `ClamGuard-no-tocar-*` de cualquier equipo.
    - `public bool IsOwnCanary(string path)` / `public bool IsForeignCanary(string path)`
    - `public static List<string> CanaryRoots(List<string> monitorPaths)`: descarta las rutas cuyo último segmento es `Temp`.
    - `public List<string> Ensure(List<string> roots)`: crea las que falten (Hidden, contenido de unos KB con cabecera plausible), guarda la ruta y el SHA-256 en el manifiesto y devuelve las rutas de las trampas existentes. No lanza: una raíz inexistente o sin permiso se registra con `AppLog.Warn` y se salta.
    - `public CanaryState Check(string path)`: compara con el manifiesto.
    - `public void Recreate(string path)`
    - `public void RemoveAll()`: borra todas las trampas del manifiesto y el manifiesto.
    - `public List<string> All()`
  - Manifiesto en `Path.Combine(AppPaths.DataRoot, "canaries.txt")`, una línea `sha256<TAB>ruta` por trampa. El servicio lo crea con esa ruta.

- [ ] **Paso 1: escribir las pruebas que fallan**

```powershell
Section 'Anti-ransomware: trampas'
$tag = [ClamGuard.CanaryStore]::MachineTag()
Check 'Etiqueta de equipo saneada' ($tag -match '^[A-Za-z0-9-]+$')
$names = [ClamGuard.CanaryStore]::CanaryNames('PC-1')
Check 'Nombres de trampa' ($names[0] -eq '!!!ClamGuard-no-tocar-PC-1.docx' -and $names[1] -eq '~~~ClamGuard-no-tocar-PC-1.xlsx')
Check 'Patron de trampa de cualquier equipo' ([ClamGuard.CanaryStore]::IsCanaryName('~~~ClamGuard-no-tocar-OTRO.xlsx'))
Check 'Un archivo normal no es trampa' (-not [ClamGuard.CanaryStore]::IsCanaryName('informe.docx'))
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
[IO.File]::WriteAllBytes($c0, [byte[]](1..200))
Check 'Trampa modificada' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Modified)
Remove-Item $c0 -Force
Check 'Trampa ausente' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Missing)
$store.Recreate($c0)
Check 'Trampa recreada intacta' ($store.Check($c0) -eq [ClamGuard.CanaryState]::Intact)
$foreign = Join-Path $r1 '!!!ClamGuard-no-tocar-OTRO.docx'; Set-Content $foreign 'x'
Check 'Trampa de otro equipo detectada como ajena' ($store.IsForeignCanary($foreign) -and -not $store.IsOwnCanary($foreign))
$store.RemoveAll()
Check 'RemoveAll borra las trampas propias' (-not (Test-Path $c0) -and (Test-Path $foreign))
```

- [ ] **Paso 2: ejecutar `.\build.ps1 -Test`.** Se espera que compile y que `test.ps1` falle en esta sección (el tipo no existe).
- [ ] **Paso 3: implementar** `src\Canaries.cs` según la interfaz. En `IsIgnoredPath` (`ResidentMonitor.cs:265`), añadir `if (CanaryStore.IsCanaryName(Path.GetFileName(path))) return true;`.
- [ ] **Paso 4: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `0 fallidas`.
- [ ] **Paso 5: commit.** `git add src\Canaries.cs src\ResidentMonitor.cs tools\test.ps1; git commit -m "Anti-ransomware: archivos trampa (CanaryStore)"`

---

### Tarea 3: Reglas de decisión, ventanas de actividad y ráfagas

**Archivos:**
- Crear: `src\RansomwareRules.cs`
- Pruebas: `tools\test.ps1`, `Section 'Anti-ransomware: reglas'`

**Interfaces:**
- **Produce:**
  - `public enum TrapChange { Unchanged, Modified, Renamed, Deleted }`
  - `public enum TrapDecision { Ignore, RecreateQuietly, Alarm }`
  - `public static class RansomwareRules`:
    - `public static TrapDecision Decide(TrapChange change, int recentActivity)`: `Unchanged` → `Ignore`; `Modified` / `Renamed` → `Alarm`; `Deleted` → `Alarm` si `recentActivity >= 5`, si no `RecreateQuietly`.
    - `public static bool IsNoise(string path)`: devuelve `true` para nombres `~$*`, extensión `.tmp`, rutas con `\.git\` y nombres de trampa.
    - `public static bool IsExtensionChange(string oldPath, string newPath)`: compara sin distinguir mayúsculas.
  - `public sealed class ActivityWindow`:
    - `public ActivityWindow(TimeSpan window)`
    - `public void Add(string root, DateTime utc)`
    - `public int Count(string root, DateTime centerUtc)`: cuenta los eventos en `[center - window, center + window]`; poda los viejos.
  - `public sealed class BurstDetector`:
    - `public BurstDetector(int threshold, TimeSpan window, TimeSpan cooldown)`
    - `public bool AddRename(string root, DateTime utc)`: devuelve `true` solo en el evento que alcanza el umbral, y luego calla durante el `cooldown`.
  - Ningún tipo lee el reloj: todos reciben `DateTime` (para poder probarlos).

- [ ] **Paso 1: escribir las pruebas que fallan**

```powershell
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
1..5 | ForEach-Object { $aw.Add('C:\d', $t0.AddSeconds($_)) }
$aw.Add('C:\d', $t0.AddSeconds(-30))
Check 'Ventana de actividad cuenta solo +-10 s' ($aw.Count('C:\d', $t0) -eq 5)
Check 'Ventana de actividad separa raices' ($aw.Count('C:\otra', $t0) -eq 0)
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
```

- [ ] **Paso 2: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `[FAIL]` en la sección nueva.
- [ ] **Paso 3: implementar** `src\RansomwareRules.cs` según la interfaz. Las colecciones deben ser seguras entre hilos (un `lock` por instancia).
- [ ] **Paso 4: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `0 fallidas`.
- [ ] **Paso 5: commit.** `git add src\RansomwareRules.cs tools\test.ps1; git commit -m "Anti-ransomware: reglas de decision y deteccion de rafagas"`

---

### Tarea 4: Identificación del culpable y filtro de confianza (`CulpritFinder`)

**Archivos:**
- Crear: `src\CulpritFinder.cs`
- Pruebas: `tools\test.ps1`, `Section 'Anti-ransomware: culpable'`

**Interfaces:**
- **Consume:**
  - `Authenticode.Verify(string)` (`src\Authenticode.cs:56`; 0 = firma válida);
  - `AllowList.IsAllowed(string, out string)` (`src\Quarantine.cs:741`);
  - `AppPaths.InstallDir` / `Deployment.InstallDir`;
  - el directorio de ClamAV de los ajustes.
- **Produce:** `public static class CulpritFinder`:
  - `public static int[] ProcessesUsing(string path)`: llama a Restart Manager (`RmStartSession`, `RmRegisterResources`, `RmGetList` con reintento si `ERROR_MORE_DATA`, `RmEndSession`). Devuelve un array vacío si falla; nunca lanza.
  - `public static Dictionary<int, ulong> SampleWrites()`: `WriteTransferCount` por PID vía `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `GetProcessIoCounters`; salta los procesos que no se puedan abrir.
  - `public static int PickTopWriter(Dictionary<int, ulong> before, Dictionary<int, ulong> after, double seconds, Func<int, bool> eligible)`:
    - devuelve el PID del mayor escritor si escribe ≥ 2 MB/s, ≥ 3× el segundo **y** es elegible; si no, `0`;
    - los no elegibles **sí** cuentan como "segundo" (si un proceso de confianza escribe tanto, no hay deducción clara).
  - `public static string ImagePath(int pid)`: usa `QueryFullProcessImageName`; devuelve `null` si no puede.
  - `public static bool IsTrustedImage(string imagePath, string clamAvDir)`: devuelve `true` para cualquiera de los casos de "nunca se corta" de las restricciones globales. Una ruta `null` o vacía cuenta como de confianza (sin datos no se corta).
  - `public static bool IsQuietTrusted(string imagePath)`: devuelve `true` para `explorer.exe` y OneDrive (`OneDrive.exe` bajo `%LOCALAPPDATA%\Microsoft\OneDrive` o `Program Files\Microsoft OneDrive`): solo se registra como información, sin aviso.

- [ ] **Paso 1: escribir las pruebas que fallan**

```powershell
Section 'Anti-ransomware: culpable'
$CF = [ClamGuard.CulpritFinder]
$held = Join-Path $work 'held.docx'; Set-Content $held 'x'
$fs = [IO.File]::Open($held, 'Open', 'ReadWrite', 'None')
$pids = $CF::ProcessesUsing($held)
$fs.Dispose()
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
$signedCopy = Join-Path $work 'firmado.exe'; Copy-Item (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') $signedCopy
Check 'Un exe con firma valida fuera de Windows es de confianza' ($CF::IsTrustedImage($signedCopy, $null))
Check 'Ruta vacia cuenta como de confianza' ($CF::IsTrustedImage($null, $null))
Check 'Explorer es de confianza silenciosa' ($CF::IsQuietTrusted((Join-Path $env:WINDIR 'explorer.exe')))
```

> Nota para quien implemente: si `powershell.exe` tiene firma de catálogo en vez de incrustada, `Authenticode.Verify` sobre la copia puede no dar 0. En ese caso hay que sustituir `$signedCopy` por el mismo archivo firmado que ya usa la sección `'Firma digital (Authenticode)'` de `test.ps1`.

- [ ] **Paso 2: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `[FAIL]` en la sección nueva.
- [ ] **Paso 3: implementar** `src\CulpritFinder.cs`. Las estructuras P/Invoke de Restart Manager (`RM_UNIQUE_PROCESS`, `RM_PROCESS_INFO` con `CharSet.Unicode`) se declaran dentro de la clase.
- [ ] **Paso 4: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `0 fallidas`.
- [ ] **Paso 5: commit.** `git add src\CulpritFinder.cs tools\test.ps1; git commit -m "Anti-ransomware: identificacion del culpable y filtro de confianza"`

---

### Tarea 5: Orquestador `RansomwareGuard`, conexión al servicio y desinstalación

**Archivos:**
- Crear: `src\RansomwareGuard.cs`
- Modificar: `src\ClamGuardService.cs`:
  - campo y creación junto a `_usb` (`:62-78`);
  - `UpdateRoots` en el bucle `Supervise` (`:151-156`), independiente de `OnAccessEnabled` y de `clamd`;
  - `Stop()` en `OnStop` (`:214-218`).
- Modificar: `src\Uninstaller.cs`: dentro del paso 1 (`:431-462`), tras detener el servicio y fuera del modo de prueba, `new CanaryStore(<manifiesto>, CanaryStore.MachineTag()).RemoveAll()`, con `report.AddDone("Archivos trampa del anti-ransomware eliminados.")`.
- Pruebas: `tools\test.ps1`, `Section 'Anti-ransomware: orquestador'`

**Interfaces:**
- **Consume:** todo lo producido por las tareas 2, 3 y 4, más:
  - `QuarantineStore.QuarantineFile(string, string)`;
  - `AppLog.Threat` / `Info` / `Warn`;
  - `StateStore.RecordThreat(string, string)`;
  - `ThreatHistory.Add(string, string, string, string)`;
  - `Proc.Kill(Process)`.
- **Produce:**
  - `public sealed class RansomwareAlarm { public string Root; public string CanaryPath; public string Signature; public int Pid; public string ImagePath; public string Action; }`
    - `Signature` es uno de los tres nombres de amenaza.
    - `Action` es uno de: `"cortado"`, `"aviso"`, `"informacion"`.
  - `public sealed class RansomwareGuard`:
    - `public RansomwareGuard(Func<AppSettings> settings, CancellationToken token, string manifestPath, Action<RansomwareAlarm> respond)`. Con `respond == null` se usa la reacción real: cortar, cuarentena y registro. Las pruebas pasan un delegado que solo anota.
    - `public void UpdateRoots(List<string> monitorPaths)`: aplica `CanaryRoots`, `Ensure` y recrea los vigilantes si cambiaron. Si `AntiRansomwareEnabled` es `false`, para y llama a `RemoveAll()`.
    - `public void Start()` / `public void Stop()` / `public bool IsRunning`
- **Comportamiento:**
  - **Vigilantes:** uno por raíz, `IncludeSubdirectories = true`, `NotifyFilter = FileName | LastWrite | Size`, con `Changed`, `Renamed` y `Deleted`. Los manejadores solo encolan (cola con `lock` + `AutoResetEvent`) y un hilo propio procesa.
  - **Eventos de archivos que no son trampa ni ruido** (`IsNoise`): `ActivityWindow.Add`. Además, si es un renombrado con `IsExtensionChange`, `BurstDetector.AddRename`; si devuelve `true`, `respond` con `Burst` / `"aviso"`.
  - **Eventos de una trampa propia** (`Renamed` usa `OldFullPath`):
    - `TrapChange`: `Renamed` / `Deleted` según el evento; en `Changed` se mira `Check()` (`Modified` → `Modified`, `Intact` → `Unchanged`).
    - `Decide(change, ActivityWindow.Count(root, now))`.
    - `Ignore` → nada. `RecreateQuietly` → `Recreate` + `AppLog.Info`.
    - `Alarm`, en este orden:
      1. `ProcessesUsing` sobre la ruta (y sobre la nueva, si es un renombrado);
      2. si no hay PIDs, `SampleWrites`, 1 s de espera, `SampleWrites` y `PickTopWriter` con `eligible = pid => !IsTrustedImage(ImagePath(pid), dirClamAV)`;
      3. con un culpable no de confianza → `respond` con `Canary` / `"cortado"`;
      4. con un culpable de confianza → `IsQuietTrusted` ? `"informacion"` : `Suspected` / `"aviso"`;
      5. sin culpable → `Suspected` / `"aviso"`;
      6. por último, `Recreate`.
  - **Trampas ajenas** (`IsForeignCanary`): se descartan antes de todo.
  - **Agrupación:** las alarmas de trampas (no las de ráfaga) de la misma raíz en menos de 5 s se agrupan en una. Cada PID se corta como mucho una vez.
  - **Lectura de las trampas:** `Check()` abre con `FileShare.ReadWrite | FileShare.Delete`. Si no puede leerla porque el archivo está bloqueado en exclusiva, lo trata como `Modified`: ningún programa legítimo bloquea una trampa.
  - **Verificación periódica:** cada 5 min, `Ensure` de las raíces actuales.
  - **Reacción real:**
    - `"cortado"`: `Process.GetProcessById(pid)` + `Proc.Kill`, `QuarantineStore.QuarantineFile(imagePath, Signature)` (que ya registra `AppLog.Threat`, `StateStore` y `ThreatHistory`), y `AppLog.Threat("Ransomware detenido: " + imagePath)`.
    - `"aviso"`: `AppLog.Threat(...)` + `StateStore.RecordThreat(ruta, Signature)` + `ThreatHistory.Add(ruta, Signature, "aviso (no se cortó)", "")`.
    - `"informacion"`: `AppLog.Info`.

- [ ] **Paso 1: escribir las pruebas que fallan**

```powershell
Section 'Anti-ransomware: orquestador'
$alarms = New-Object System.Collections.ArrayList
$respond = [Action[ClamGuard.RansomwareAlarm]]{ param($x) [void]$alarms.Add($x) }
$gRoot = Join-Path $work 'guard\Docs'; New-Item -ItemType Directory $gRoot -Force | Out-Null
$cts = New-Object System.Threading.CancellationTokenSource
$cfg = New-Object ClamGuard.AppSettings
$guard = New-Object ClamGuard.RansomwareGuard([Func[ClamGuard.AppSettings]]{ $cfg }, $cts.Token, (Join-Path $work 'guard-canaries.txt'), $respond)
$gl = New-Object 'System.Collections.Generic.List[string]'; $gl.Add($gRoot)
$guard.Start(); $guard.UpdateRoots($gl)
$tag = [ClamGuard.CanaryStore]::MachineTag(); $gc = Join-Path $gRoot ([ClamGuard.CanaryStore]::CanaryNames($tag)[0])
function Wait-Until([scriptblock]$cond, [int]$ms = 8000) { $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.ElapsedMilliseconds -lt $ms) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 200 }; return $false }
Check 'El orquestador crea las trampas' (Test-Path $gc)
Remove-Item $gc -Force
Check 'Borrado sin actividad: se recrea sin alarma' ((Wait-Until { Test-Path $gc }) -and $alarms.Count -eq 0)
$fs = [IO.File]::Open($gc, 'Open', 'ReadWrite', 'Read'); $fs.Write([byte[]](1..64), 0, 64); $fs.Flush()
$got = Wait-Until { $alarms.Count -gt 0 }
$fs.Dispose()
Check 'Modificar una trampa produce alarma' $got
Check 'El culpable (PowerShell, firmado) no se corta: aviso' ($got -and $alarms[0].Action -eq 'aviso' -and $alarms[0].Pid -eq $PID)
$alarms.Clear()
Set-Content (Join-Path $gRoot '!!!ClamGuard-no-tocar-OTRO.docx') 'y'; Start-Sleep 2
Check 'Trampa de otro equipo: ignorada' ($alarms.Count -eq 0)
1..25 | ForEach-Object { $f = Join-Path $gRoot "f$_.jpg"; Set-Content $f 'z'; Rename-Item $f "f$_.jpg.locked" }
Check 'Rafaga de cambios de extension: aviso' (Wait-Until { @($alarms | Where-Object { $_.Signature -eq 'Heuristics.ClamGuard.Ransomware.Burst' }).Count -eq 1 })
$cfg.AntiRansomwareEnabled = $false; $guard.UpdateRoots($gl)
Check 'Al desactivar se borran las trampas' (-not (Test-Path $gc))
$guard.Stop(); $cts.Cancel()
```

- [ ] **Paso 2: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `[FAIL]` en la sección nueva.
- [ ] **Paso 3: implementar** `src\RansomwareGuard.cs` y las modificaciones de `ClamGuardService.cs` y `Uninstaller.cs`. En el servicio, el manifiesto es `Path.Combine(AppPaths.DataRoot, "canaries.txt")` y `respond` es `null`.
- [ ] **Paso 4: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `0 fallidas`.
- [ ] **Paso 5: commit.** `git add src\RansomwareGuard.cs src\ClamGuardService.cs src\Uninstaller.cs tools\test.ps1; git commit -m "Anti-ransomware: orquestador en el servicio residente"`

---

### Tarea 6: Casilla en Ajustes, traducción y README

**Archivos:**
- Modificar: `src\SettingsDialog.cs`:
  - campo `_chkAntiRansomware` junto a `_chkPua` (`:456`);
  - creación en `BuildAdvancedTab` justo después de `_chkPua` (`:504-506`), desplazando hacia abajo los controles siguientes;
  - guardado junto a `:1026`.
- Modificar: `lang\en.json`
- Modificar: `README.md`: sección nueva "Protección anti-ransomware".
- Pruebas: `tools\test.ps1`, `Section 'Anti-ransomware: interfaz'`

**Interfaces:**
- **Texto exacto de la casilla:** `Protección anti-ransomware (archivos trampa): corta el programa que intente cifrarlos.`
- **Traducción:** `Anti-ransomware protection (decoy files): stops the program that tries to encrypt them.`

- [ ] **Paso 1: escribir la prueba que falla**

```powershell
Section 'Anti-ransomware: interfaz'
[ClamGuard.L10n]::Load('en')
Check 'Casilla anti-ransomware traducida' ([ClamGuard.L10n]::Tr('Protección anti-ransomware (archivos trampa): corta el programa que intente cifrarlos.') -eq 'Anti-ransomware protection (decoy files): stops the program that tries to encrypt them.')
[ClamGuard.L10n]::Load('es-ES')
```

- [ ] **Paso 2: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `[FAIL]`.
- [ ] **Paso 3: implementar** la casilla, la entrada de `en.json` y la sección del README. El README dice qué hace (trampas ocultas con el nombre del equipo, corte solo de programas sin firma y fuera de Windows / Program Files, avisos en los demás casos), qué no hace (no impide los primeros archivos cifrados ni los restaura; recomienda las versiones de OneDrive) y que se desactiva en Ajustes → Protección avanzada. Sin las palabras "bloqueo" ni "HIPS".
- [ ] **Paso 4: ejecutar `.\build.ps1 -Test; .\tools\test.ps1`.** Se espera `0 fallidas`. Comprobación visual: abrir Ajustes → Protección avanzada en español y en inglés con `dist\ClamGuard.Test.exe` y `CLAMGUARD_DATA` en una carpeta temporal. Nada debe quedar cortado ni solapado (capturar con `PrintWindow`, como en la captura del README).
- [ ] **Paso 5: commit.** `git add src\SettingsDialog.cs lang\en.json README.md tools\test.ps1; git commit -m "Anti-ransomware: opcion en Ajustes, traduccion y README"`

---

### Tarea 7: Simulador y prueba de extremo a extremo con el servicio real

**Archivos:**
- Crear: `tools\ransomware-sim\RansomSim.cs` (no forma parte de `build.ps1` ni del paquete)
- Crear: `tools\ransomware-sim\README.md`: cómo compilarlo y usarlo

**Interfaces:**
- **Uso:** `RansomSim.exe <carpeta>`.
  - Si `<carpeta>` no contiene `ClamGuard-sim` en su ruta, se niega y sale con código 2 (protección contra el mal uso).
  - Recorre en orden alfabético los archivos de **esa carpeta (sin subcarpetas)**, incluidos los ocultos. Como la carpeta se añade como carpeta vigilada, sus trampas están dentro y la primera en caer es `!!!ClamGuard-no-tocar-*`.
  - Sobrescribe cada archivo con bytes aleatorios manteniendo el handle abierto ~200 ms y lo renombra a `<nombre>.simlocked`.
  - Se ejecuta durante 60 s como máximo.
- **Compilación:** `& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:tools\ransomware-sim\RansomSim.exe tools\ransomware-sim\RansomSim.cs` (sin firma).

- [ ] **Paso 1: escribir el simulador** con las salvaguardas descritas.
- [ ] **Paso 2: instalar la compilación nueva.**
  - `.\build.ps1`;
  - parar `ClamGuardResident`;
  - copiar `dist\ClamGuard.exe` a `C:\Program Files\ClamGuard\`;
  - arrancar el servicio;
  - en `resident.log` deben aparecer las trampas creadas y `Protección al acceder activa`.
- [ ] **Paso 3: prueba positiva.**
  - Crear `%USERPROFILE%\Downloads\ClamGuard-sim\` con 30 archivos `.docx` de prueba.
  - Añadir esa carpeta a las carpetas vigiladas en Ajustes y esperar a que aparezcan sus trampas.
  - Copiar `RansomSim.exe` a Descargas y ejecutarlo sobre esa carpeta.
  - **Se espera:**
    - el proceso termina cortado en unos segundos (`resident.log` muestra "Ransomware detenido");
    - `RansomSim.exe` está en cuarentena con `Heuristics.ClamGuard.Ransomware.Canary`;
    - la amenaza aparece en el historial y en el globo de la bandeja;
    - quedan archivos sin cifrar.
- [ ] **Paso 4: pruebas negativas** (spec §8).
  - Borrar una trampa desde el Explorador → sin alarma y recreada.
  - Borrar una trampa con Mayús+Supr → igual.
  - Cambiar "Detectar PUA" en Ajustes → `resident.log` muestra "La configuración del motor cambió; se reinicia clamd.".
  - Una hora de uso normal con OneDrive sincronizando → sin alarmas.
- [ ] **Paso 5: limpieza y commit.**
  - Quitar `ClamGuard-sim` de las carpetas vigiladas y borrarla.
  - Restaurar el ejecutable de la cuarentena solo si se quiere repetir.
  - `git add tools\ransomware-sim\RansomSim.cs tools\ransomware-sim\README.md; git commit -m "Anti-ransomware: simulador para pruebas manuales"`
