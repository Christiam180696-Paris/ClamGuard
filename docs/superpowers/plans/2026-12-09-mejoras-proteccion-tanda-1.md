# Mejoras de protección, tanda 1 — Plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Que ClamGuard avise si las firmas están viejas, vigile más carpetas y los discos USB externos, y vigile el arranque automático de Windows (analizar y avisar; si algo es malicioso, cuarentena y retirada del arranque).

**Architecture:**
- **Antigüedad de firmas:** `src\SignatureAge.cs` la evalúa y el estado de protección actual la usa.
- **Carpetas:** se amplían en `AppPaths`, con un comparador de exclusiones (`src\PathPatterns.cs`) que usa `FileMonitor`.
- **USB:** `RemovableDriveWatcher` detecta las unidades fijas que van por USB y se las pasa al residente mientras están conectadas.
- **Arranque:**
  - `src\StartupEntries.cs`: enumeración de entradas, resolución de la carga útil y diferencias con lo ya visto. Lógica pura y comprobable.
  - `src\StartupMonitor.cs`: análisis, acciones y eventos, en el servicio.
  - La interfaz lee `startup-events.json`, muestra los avisos y la lista con «Quitar del inicio».

**Tech Stack:** C# 5 / .NET Framework 4.8 (WinForms + servicio de Windows), `csc.exe` vía `build.ps1`, pruebas en `tools\test.ps1`.

**Spec:** `docs/superpowers/specs/2026-12-09-mejoras-proteccion-tanda-1-design.md`

## Global Constraints

- Sin dependencias nuevas. `System.Management` ya está referenciado.
- Todo texto visible tiene su entrada en `lang\en.json`. Las cadenas compuestas se traducen enteras, porque `L10n` solo usa como fragmentos las claves que contienen espacios.
- Estilo de interfaz del rediseño: `Theme`, `Px()`, `SummaryCard`/`SectionCard`/`StyledListView`/`RoundedButton`. Los mensajes pasan por `Ask`, sustituible en las pruebas.
- Las pruebas nunca tocan el registro real, las tareas, los servicios ni las unidades. Todo pasa por fuentes y acciones que las pruebas sustituyen. Los archivos de prueba van en `%TEMP%\ClamGuardTest-*` y se borran en `finally`.
- Umbrales de firmas exactos:
  - más de 3 días → «Las firmas tienen {0} días» (amarillo);
  - más de 7 días → «Las firmas están desactualizadas ({0} días)» (rojo).
- Lo que se haga sobre el arranque (borrar valor `Run` o acceso directo, `schtasks /Delete /F`, servicio `Start=4`) solo ocurre por una detección del motor o por confirmación del usuario (`Ask`, por defecto «No»). Nunca se toca nada firmado por Microsoft que esté bajo `%WINDIR%`, salvo una entrada que use un lanzador con carga útil maliciosa.
- Un servicio se deshabilita, nunca se borra.
- Los eventos de arranque van en `Path.Combine(AppPaths.DataDir, "startup-events.json")`, con escritura atómica (`JsonStore.Save`) y como máximo 200 eventos.
- Las entradas vistas van en `Path.Combine(AppPaths.DataDir, "startup-baseline.json")`.

## Review Focus

1. Vigilar AppData no debe saturar el residente: las rutas de caché del navegador quedan excluidas, y una prueba lo comprueba con rutas de ejemplo de Chrome, Edge y Firefox.
2. Un valor `Run` del tipo `"C:\Program Files\X\x.exe" --minimized` (comillas y argumentos) se resuelve a `C:\Program Files\X\x.exe`. Un valor sin comillas con espacios (`C:\Program Files\X\x.exe /a`) se resuelve probando prefijos que existen.
3. La primera ejecución y el primer SID visto no generan avisos.
4. Un disco USB que se desconecta en mitad de la vigilancia no deja errores repetidos ni vigilantes colgados.
5. Firmas viejas mientras se actualiza no deben mostrar el rojo; al terminar una actualización con éxito, el aviso desaparece.

---

### Task 1: Antigüedad de las firmas

**Files:**
- Create `src\SignatureAge.cs`.
- Modify `src\MainForm.cs` (`ProtectionProblem` ~1874, el estado de la tarjeta del Panel, la franja superior con «Actualizar ahora» y el icono y texto de la bandeja), `src\DashboardPage.cs` si hace falta, y `lang\en.json`.
- Test: sección 'Firmas: antiguedad'.

**Interfaces (Produces):**
- `public enum SignatureFreshness { Ok, Aging, Stale, Missing }`
- `public static class SignatureAge`:
  - `DateTime? ReadBuildUtc(string databaseDir)`: lee la cabecera de 512 bytes de `daily.cld` y de `daily.cvd` y se queda con la más reciente. Formato: `ClamAV-VDB:<fecha>:<versión>:<firmas>:<nivel>:<md5>:<dsig>:<autor>:<stime>`, donde `stime` son segundos Unix. Si no se puede leer, usa la fecha de modificación del archivo. Si no hay ningún `daily`, devuelve `null`.
  - `SignatureFreshness Evaluate(DateTime? buildUtc, DateTime nowUtc, out int days)`:
    - `null` → `Missing`;
    - `days > 7` → `Stale`;
    - `days > 3` → `Aging`;
    - en otro caso → `Ok`.
  - `string Describe(SignatureFreshness f, int days)`: devuelve el texto en español de las Global Constraints, o `null` si es `Ok` o `Missing` (de `Missing` ya se encarga el aviso actual).
- Integración:
  - `ProtectionProblem` y el color del estado usan `Evaluate` con `AppPaths.DatabaseDir`.
  - Mientras hay una actualización en curso (el indicador que ya existe en `MainForm`/`DailyUpdate`) no se muestra Aging ni Stale.
  - La franja superior tiene «Actualizar ahora», que lanza la actualización normal.
- [ ] Tests:
  - `ReadBuildUtc` con un `daily.cvd` de prueba cuya cabecera tiene `stime` = un valor conocido → esa fecha.
  - Con `.cld` y `.cvd` a la vez → la más reciente.
  - Con una cabecera ilegible → la fecha de modificación.
  - Con la carpeta vacía → `$null`.
  - `Evaluate` con 2, 4 y 8 días → `Ok`, `Aging`, `Stale`, y `days` correcto.
  - `Describe` en inglés traducido.
  - `MainForm`: con `CLAMGUARD_DATA` de prueba y un `daily.cvd` de hace 8 días, el texto de estado contiene «desactualizadas» (usar o crear un miembro público de prueba que devuelva el problema actual, con el comentario «// Tambien para pruebas»).
- [ ] Implementar, `build.ps1 -Test`, `tools\test.ps1` en verde, `build.ps1` y commit «Proteccion: aviso de firmas desactualizadas».

### Task 2: Más carpetas vigiladas en tiempo real

**Files:**
- Create `src\PathPatterns.cs`.
- Modify `src\AppPaths.cs` (`DefaultMonitoredPaths`/`EffectiveMonitorPaths`), `src\ResidentMonitor.cs` (`FileMonitor`: descartar eventos de rutas excluidas antes de encolarlos), `src\AppSettings.cs` (nuevo `bool MonitorExtendedPaths = true`), `src\SettingsPage.cs` (interruptor «Vigilar también AppData, Inicio, ProgramData y adjuntos de Outlook») y `lang\en.json`.
- Test.

**Interfaces (Produces):**
- `public static class PathPatterns`:
  - `bool Matches(string path, string pattern)`: segmentos separados por `\`; `*` vale un segmento; sin distinguir mayúsculas; un patrón que coincide con un prefijo de la ruta también cuenta, porque excluye todo su contenido.
  - `bool IsExcluded(string path, IList<string> patterns)`.
- `public static class AppPaths`:
  - `List<string> ExtendedMonitorPaths(IUserFolders folders)`: Inicio de cada usuario y común, `AppData\Roaming` y `AppData\Local` de cada perfil, la raíz de `C:\ProgramData` (solo ese nivel: el residente no debe recorrer subcarpetas de ProgramData; añadir esa posibilidad por ruta a `FileMonitor` si no existe), `C:\Users\Public`, `INetCache\Content.Outlook` de cada perfil, y Escritorio y Documentos redirigidos.
  - `List<string> MonitorExclusions()`: los patrones del spec, en el formato de `PathPatterns`, sobre `C:\Users\*\AppData\...`, más la carpeta de datos de ClamGuard y `C:\ProgramData\Microsoft\Windows Defender`.
- `public interface IUserFolders { IList<string> ProfileDirectories(); string ShellFolder(string profileDir, string valueName); }`:
  - Implementación real: el `ProfileList` del registro (como `Cleanup.CleanupRoots.ParseProfileList`) y `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders` (`Desktop`, `Personal`) con las variables expandidas para ese perfil. Si la colmena no está cargada, devuelve `null` y se usa la ruta por defecto.
- `EffectiveMonitorPaths` añade `ExtendedMonitorPaths` cuando `MonitorExtendedPaths` está activo, sin duplicados (`AppPaths.ContainsPath`).
- [ ] Tests:
  - `PathPatterns.Matches` con caché de Chrome (`C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Cache\x`), `Code Cache`, `GPUCache`, Edge y Firefox `cache2` → excluidas.
  - `AppData\Roaming\evil.exe` → no excluida.
  - `ExtendedMonitorPaths` con un `IUserFolders` falso (dos perfiles, uno con Escritorio redirigido a `D:\OneDrive\Escritorio`) contiene esa ruta redirigida, las dos carpetas de Inicio y `Content.Outlook`.
  - `MonitorExtendedPaths=false` → `EffectiveMonitorPaths` igual que antes.
  - Sin duplicados.
  - La carpeta de datos de ClamGuard está excluida.
  - Interruptor de Ajustes: guarda y lee el valor.
  - Inglés.
- [ ] Implementar, verificar y commit «Proteccion: vigilancia de AppData, Inicio, ProgramData y Outlook».

### Task 3: Discos USB externos

**Files:**
- Modify `src\RemovableDriveWatcher.cs`, `src\ClamGuardService.cs` (unir las raíces USB a `_monitor.UpdatePaths`) y `lang\en.json` si aparece texto nuevo.
- Test.

**Interfaces (Produces):**
- En `RemovableDriveWatcher`:
  - `public Func<IList<UsbVolume>> VolumeSource`: por defecto, `DriveInfo` más WMI. Una unidad `Removable` cuenta como USB. Una `Fixed` cuenta si su disco físico tiene `BusType` USB (`MSFT_Disk.BusType=7`, o `Win32_DiskDrive.InterfaceType='USB'` a través de `Win32_DiskDriveToDiskPartition`/`Win32_LogicalDiskToPartition`).
  - Se excluyen: la unidad del sistema, la de `AppPaths.DataDir`, las que no tienen letra y las que no están `IsReady`.
  - `public sealed class UsbVolume { public string Root; public string Serial; public bool IsFixed; }`.
  - `public IList<string> ConnectedRoots { get; }`.
  - `public event EventHandler RootsChanged`.
- El análisis al conectar sigue igual, ahora también para las fijas por USB.
- El servicio, ante `RootsChanged`, llama a `_monitor.UpdatePaths(EffectiveMonitorPaths(settings) + ConnectedRoots)`.
- Una unidad que desaparece sale de `ConnectedRoots`, y su vigilante se suelta sin error en bucle. Si `FileMonitor` ya trata los errores del vigilante, basta con comprobarlo con la prueba.
- [ ] Tests con `VolumeSource` falso:
  - Una `Fixed` por USB nueva → se analiza (delegado de análisis sustituible) y entra en `ConnectedRoots`.
  - Al quitarla → sale y salta `RootsChanged`.
  - La unidad del sistema por USB (por ejemplo Windows To Go) → nunca se trata.
  - Una `Fixed` que no es USB → se ignora.
  - `FileMonitor.UpdatePaths` con una raíz de prueba que se borra mientras se vigila → no lanza excepción y deja de vigilarla.
- [ ] Implementar, verificar y commit «Proteccion: discos USB externos analizados y vigilados».

### Task 4: Entradas del arranque: enumeración, carga útil y diferencias

**Files:**
- Create `src\StartupEntries.cs`.
- Test: sección 'Arranque: entradas'.

**Interfaces (Produces):**
- `public enum StartupLocation { RunKey, RunOnceKey, StartupFolder, ScheduledTask, Service }`
- `public sealed class StartupEntry { public StartupLocation Location; public string Scope; public string Name; public string Command; public string Source; }`:
  - `Scope`: `"HKLM64"`, `"HKLM32"`, un SID, `"Common"` o el perfil.
  - `Command`: la línea de comandos cruda.
  - `Source`: la clave, la ruta del `.lnk`, del XML o de la clave del servicio, para poder retirarla.
- `public interface IStartupSource { IList<StartupEntry> Read(); }`:
  - Implementación real `SystemStartupSource`:
    - Run y RunOnce de HKLM en las dos vistas;
    - `HKU\<SID>` cargados de usuarios reales (SID `S-1-5-21-*`);
    - carpetas de Inicio, resolviendo los `.lnk` con `WScript.Shell` vía `dynamic`/COM; si falla, la entrada queda con `Command` = la ruta del `.lnk`;
    - XML de `System32\Tasks` (`Exec/Command` + `Arguments`);
    - `HKLM\SYSTEM\CurrentControlSet\Services\*\ImagePath`.
- `public sealed class LaunchTarget { public string Executable; public string Payload; public bool IsLauncher; public bool InlineOnly; }`
- `public static class StartupCommand`:
  - `LaunchTarget Resolve(string command, Func<string,bool> fileExists)`:
    - expande las variables;
    - quita el `\??\` y el `\SystemRoot\` de los servicios;
    - separa el ejecutable, con o sin comillas, probando prefijos que existen cuando no hay comillas.
  - Reglas por lanzador para `Payload`:
    - `cmd.exe /c <ruta>`;
    - `powershell|pwsh -File <ruta>`;
    - `wscript|cscript <ruta>`;
    - `mshta <ruta local>`;
    - `rundll32 <dll>,<fn>`;
    - `regsvr32 [/s] <dll>`.
  - `InlineOnly = true` cuando es un lanzador sin archivo: `-EncodedCommand`/`-enc`, `-Command` en línea, `mshta http(s):`/`javascript:`, o `cmd /c` sin una ruta existente.
- `public sealed class StartupBaseline`:
  - `public static StartupBaseline Load(string path)` y `public void Save(string path)`.
  - `public IList<StartupEntry> Diff(IList<StartupEntry> current, out bool firstRunForScope)`:
    - devuelve las entradas nuevas o con un ejecutable o carga útil distinto;
    - la clave es (Location, Scope, Name) más el destino resuelto;
    - un scope que no estaba en la línea base se incorpora sin devolverlo (silencio);
    - si el archivo falta o está dañado, todo se incorpora en silencio.
- [ ] Tests:
  - Resolución:
    - `"C:\Program Files\X\x.exe" --min` → `C:\Program Files\X\x.exe`.
    - Sin comillas con espacios y `fileExists` falso que conoce `C:\Program Files\X\x.exe` → ese.
    - `%ProgramData%\a\b.exe` expandido.
    - `\SystemRoot\System32\drivers\x.sys` → `C:\Windows\System32\drivers\x.sys`.
  - Lanzadores:
    - `rundll32.exe C:\Users\a\AppData\x.dll,Run` → `Payload` = la DLL.
    - `powershell -WindowStyle Hidden -File C:\x\a.ps1` → `a.ps1`.
    - `powershell -enc SQBFAFgA` → `InlineOnly`.
    - `mshta https://x/y.hta` → `InlineOnly`.
    - `wscript "C:\a b\c.vbs"` → `c.vbs`.
    - `regsvr32 /s C:\x.dll` → `x.dll`.
  - Diferencias:
    - Línea base vacía → nada nuevo, pero se guarda.
    - Nueva entrada Run → aparece.
    - El mismo nombre con otro ejecutable → aparece.
    - El mismo ejecutable (cambio de hash simulado no aplica: no se usa hash) → no aparece.
    - Un SID nuevo con 5 entradas → ninguna aparece.
    - Archivo de línea base dañado → nada aparece.
  - `SystemStartupSource` no se prueba contra el sistema. Sí se prueba su lector de XML de tareas con un XML de ejemplo (método estático público `ParseTaskXml(string xml)`).
- [ ] Implementar, verificar y commit «Proteccion: entradas del arranque de Windows».

### Task 5: Vigilancia del arranque en el servicio

**Files:**
- Create `src\StartupMonitor.cs`.
- Modify `src\ClamGuardService.cs` (arrancarlo y pararlo con el residente; sondeo cada 30 s más `FileSystemWatcher` en las carpetas de Inicio y `System32\Tasks`, que adelantan el sondeo).
- Test.

**Interfaces (Consumes):** Task 4.

**Interfaces (Produces):**
- `public enum StartupVerdict { Clean, Threat, Suspicious, Trusted }`
- `public sealed class StartupEvent`, con los campos:
  - `public long Id` (creciente);
  - `public DateTime Utc`;
  - `public StartupLocation Location`;
  - `public string Name, Command, Target, Source, Scope`;
  - `public StartupVerdict Verdict`;
  - `public string Signature`;
  - `public bool Removed`;
  - `public string Note`.
- `public static class StartupEventStore`: `Append(StartupEvent e)`, que asigna el `Id`, guarda de forma atómica y conserva los últimos 200; `IList<StartupEvent> Load()`; `void MarkRemoved(long id, string note)`.
- `public static class StartupRemover`: `bool Remove(StartupEntry entry, out string error)`:
  - `RunKey`/`RunOnceKey`: borra el valor en su vista.
  - `StartupFolder`: borra el `.lnk` o el archivo.
  - `ScheduledTask`: `schtasks.exe /Delete /TN <ruta> /F`, con `Proc` y sin shell.
  - `Service`: `Start=4`.
  - Nunca actúa si el destino está firmado por Microsoft bajo `%WINDIR%` y no hay lanzador. En ese caso devuelve `false` con un error.
- `public sealed class StartupMonitor`:
  - `public StartupMonitor(IStartupSource source, Func<string,ScanVerdict> scan, Func<string,bool> isTrustedMicrosoft, Action<string,string> quarantine, string baselinePath)`. `ScanVerdict` es el tipo que ya usa el residente con `clamd`; si no hay uno público, se crea un `public sealed class FileScanResult { public bool Infected; public string Signature; }`.
  - `public void Poll()`: hace `Diff`. Para cada entrada nueva, resuelve el destino y:
    - si es lanzador `InlineOnly` → `Suspicious`;
    - si `isTrustedMicrosoft(target)` y no es lanzador → `Trusted`, sin evento;
    - si el análisis da infectado → `Threat`: cuarentena (con la política actual mediante `ThreatActions`), `StartupRemover.Remove`, evento con `Removed` y nota si la cuarentena falló porque el archivo está en uso;
    - si no → `Clean`, evento.
  - `isTrustedMicrosoft` real: `Authenticode.Verify(path)==0`, `SignerName` contiene «Microsoft» y la ruta está bajo `%WINDIR%`. Si `Authenticode.Verify` no admite firmas por catálogo, se amplía en `src\Authenticode.cs` con `WinVerifyTrust` y catálogo (`CryptCATAdminCalcHashFromFileHandle`/`CryptCATAdminEnumCatalogFromHash`).
- [ ] Tests con fuente, análisis, cuarentena y retirada falsos (la retirada se sustituye con `public Func<StartupEntry,bool> RemoveEntry` en el monitor, cuyo valor por defecto es `StartupRemover.Remove`):
  - Run nuevo limpio → evento `Clean`, sin retirada.
  - Run nuevo infectado → cuarentena llamada, retirada llamada, evento `Threat` con `Removed`.
  - Cuarentena que falla porque el archivo está en uso → la retirada se hace igual y la nota dice «el archivo está en uso».
  - `powershell -enc` → `Suspicious`, sin cuarentena ni retirada.
  - Ejecutable de confianza → sin evento.
  - `rundll32` (de confianza) con una DLL infectada → `Threat`.
  - `StartupEventStore`: los `Id` crecen, se recorta a 200 y `MarkRemoved` funciona.
  - `StartupRemover` sobre una clave de prueba `HKCU\Software\ClamGuardTest\Run` (se crea y se borra en la prueba) borra el valor. `Remove` de un `StartupFolder` en una carpeta de prueba borra el `.lnk`.
- [ ] Implementar, verificar y commit «Proteccion: vigilancia del arranque en el servicio».

### Task 6: Avisos y lista «Inicio de Windows» en la interfaz

**Files:**
- Modify `src\MainForm.cs` (el temporizador que ya comprueba amenazas lee `StartupEventStore`; el último `Id` mostrado se guarda en el estado de la interfaz; los globos se muestran solo para eventos de menos de 24 h y, al pulsarlos, navegan a la lista) y `src\HistoryPage.cs`, o una página nueva si encaja mejor: tarjeta «Inicio de Windows» con `StyledListView` (Fecha, Nombre, Ruta, Estado) y «Quitar del inicio» (confirmación `Ask`, por defecto «No»; `StartupRemover.Remove`; `StartupEventStore.MarkRemoved`).
- Modify `lang\en.json` y las capturas `tools\ui-shots.ps1`/`tools\UiShots.cs`.
- Test.

- Textos de los globos:
  - `Clean` → «{0} se ha añadido al inicio de Windows»;
  - `Threat` → «Amenaza en el inicio de Windows: {0}» (como amenaza);
  - `Suspicious` → «Comando sospechoso en el inicio de Windows: {0}».
- [ ] Tests:
  - Con eventos de prueba en `CLAMGUARD_DATA`: los eventos nuevos producen un globo cada uno (a través de un gancho público de prueba que registra los globos en lugar de mostrarlos) y no se repiten.
  - Un evento de hace 2 días no produce globo, pero aparece en la lista.
  - «Quitar del inicio» con `Ask`=No no llama a la retirada.
  - Con Sí, la llama (retirada sustituida) y la fila pasa a «Quitado».
  - Inglés.
- [ ] Capturas de la lista, en español e inglés a dpi120. Revisarlas, corregir y commit «Proteccion: avisos y lista del arranque de Windows».

### Task 7: Documentación y verificación final

- README.md y README.en.md: aviso de firmas viejas, nuevas carpetas vigiladas y el interruptor, discos USB externos, y vigilancia del arranque (qué hace y qué no).
- `tools\ui-shots.ps1`: revisar el Panel con firmas viejas (amarillo y rojo) y Ajustes con el interruptor nuevo, en español e inglés a dpi120.
- `build.ps1 -Test`, `tools\test.ps1` (0 fallidas), `build.ps1` y commit.
