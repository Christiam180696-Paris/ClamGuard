# Página «Herramientas» y versión 1.3.0 — Plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Añadir al menú lateral la página «Herramientas», que agrupa limpieza, SFC, DISM, chkdsk, optimización de disco y utilidades de red, con progreso y resultado dentro de ClamGuard. La versión pasa a 1.3.0.

**Architecture:** La lógica no tiene interfaz y vive en dos archivos:
- `src\WindowsTools.cs`: ejecución de herramientas mediante `IToolRunner`, que las pruebas sustituyen; intérpretes de la salida y resultados guardados.
- `src\Cleanup.cs`: motor de limpieza con raíces que las pruebas sustituyen.

`src\ToolsPage.cs` es una `PageBase` con las tarjetas, en el mismo estilo que las páginas de la fase 2.

**Tech Stack:** C# 5 / .NET Framework 4.8, Windows Forms, `csc.exe` vía `build.ps1`, pruebas en `tools\test.ps1`.

**Spec:** `docs/superpowers/specs/2026-12-09-herramientas-windows-design.md`

## Global Constraints

- Las mismas que la fase 2 del rediseño:
  - Sin dependencias nuevas; usar `Theme`, `Px()`/DPI, `PageBase`/`RegisterPage`, `SummaryCard`/`SectionCard`/`StyledListView`/`RoundedButton`.
  - Todo texto visible tiene su entrada en `lang\en.json`. `L10n` solo usa como fragmentos las claves con espacio, así que las cadenas compuestas se traducen enteras.
  - Mensajes a través de `public Func<string,string,MessageBoxButtons,MessageBoxIcon,DialogResult> Ask`.
  - Miembros públicos en lo que toquen las pruebas, y `tools\test.ps1` solo en ASCII.
- `AppPaths.ProductVersion` = `"1.3.0"`.
- Los comandos se ejecutan con rutas absolutas de System32 (`SystemTools.Resolve`), sin `cmd /c` y sin ventana: `sfc.exe /scannow`, `DISM.exe /Online /Cleanup-Image /RestoreHealth`, `chkdsk.exe <X>: /scan`, `fsutil.exe dirty set <X>:`, `defrag.exe <X>: /O`, `ipconfig.exe /flushdns`, `netsh.exe winsock reset`.
- Las pruebas nunca ejecutan herramientas reales ni borran fuera de carpetas temporales de prueba.
- La limpieza nunca toca nada bajo `AppPaths.DataRoot`, ningún archivo o carpeta cuyo nombre empiece por «ClamGuard» (sin distinguir mayúsculas) y ningún punto de reanálisis (junction o enlace simbólico); no los sigue.
- Las categorías de limpieza son exactamente las del spec: temporales de Windows, temporales de usuarios, papelera, caché de Windows Update, miniaturas e informes de errores. Prefetch no entra.
- Solo corre una herramienta a la vez.
- Mientras borra, la limpieza usa `RunAction`, que marca la aplicación como ocupada. SFC, DISM, chkdsk y defrag usan un estado local de la página: `BlocksExit`/`SafeToRestart`/`CanCancelAction`/`CancelAction`, como Cuarentena e IOC.
- Durante `AppBusy`, la limpieza se desactiva y aparece el aviso «Hay una operación en curso». Las demás herramientas siguen disponibles.

## Review Focus

1. Un archivo en uso o sin permiso durante la limpieza se salta y se cuenta, sin abortar el resto.
2. Una carpeta Temp que contiene una junction que apunta fuera (por ejemplo a Documentos): no se borra nada al otro lado.
3. Cancelar SFC o DISM a mitad: el proceso termina, la tarjeta muestra «Cancelado» y los botones vuelven.
4. La salida de SFC en UTF-16 (con caracteres nulos intercalados si se lee mal) se interpreta bien, y el porcentaje avanza.
5. Salir de ClamGuard con SFC en marcha: con el residente activo, la ventana se oculta y SFC sigue; con «Salir» se pregunta y se cancela.

---

### Task 1: Versión 1.3.0, ejecución de herramientas e intérpretes

**Files:**
- Modify `src\AppPaths.cs` (`ProductVersion`, nuevo `ToolResultsFile` = `Path.Combine(DataRoot, "tools.json")`), README.md/README.en.md (menciones de versión, si las hay).
- Create `src\WindowsTools.cs`.
- Test `tools\test.ps1` (nueva sección 'Herramientas: intérpretes').

**Interfaces (Produces):**
- `public interface IToolRunner { ProcessResult Run(string exe, string arguments, Encoding outputEncoding, int timeoutMs, CancellationToken token, Action<string> onLine); }`
- `public sealed class RealToolRunner : IToolRunner`: usa `Proc.RunStreaming`, ampliado si hace falta con un parámetro opcional de codificación sin cambiar las llamadas existentes. SFC usa `Encoding.Unicode`; los demás, la página de códigos OEM (`Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage)`).
- `public enum ToolOutcome { Ok, FixedProblems, ProblemsNotFixed, NeedsOfflineRepair, AlreadyRunning, Canceled, Failed, Unknown }`
- `public sealed class ToolReport { public ToolOutcome Outcome; public string Summary; public string Detail; public int ExitCode; }`. `Summary` es una frase en español para la tarjeta; `Detail` es la salida completa.
- `public static class ToolParsers`:
  - `int ParsePercent(string line)`: devuelve -1 si la línea no trae porcentaje. Acepta `"... 42%"`, `"[====  42.3%  ]"` y `"42 % completado"`.
  - `ToolReport Sfc(int exitCode, string output, bool canceled)`
  - `ToolReport Dism(int exitCode, string output, bool canceled)`
  - `ToolReport ChkdskScan(int exitCode, string output, bool canceled)`: es conservador; `NeedsOfflineRepair` solo con un código o un patrón inequívoco.
  - `ToolReport Generic(int exitCode, string output, bool canceled)`
- `public static class ToolResultStore`:
  - `void Save(string toolKey, DateTime whenUtc, string summary)`
  - `bool TryGet(string toolKey, out DateTime whenUtc, out string summary)`
  - Guarda en `AppPaths.ToolResultsFile` con el JSON del proyecto (el mismo mecanismo que `AppSettings`).
  - Claves: `cleanup`, `sfc`, `dism`, `chkdsk`, `defrag`, `dns`, `winsock`.
  - La limpieza guarda también los bytes liberados: `void SaveCleanup(DateTime whenUtc, long bytesFreed)` y `bool TryGetCleanup(out DateTime whenUtc, out long bytesFreed)`.

- [ ] Tests (escribirlos primero):
  - `ParsePercent` con los tres formatos y con una línea sin porcentaje (-1).
  - `Sfc` con salidas de ejemplo de los cuatro casos, en español e inglés: sin infracciones; reparadas; no se pudieron reparar; ya hay otra en marcha (el código o el texto «another servicing or repair operation» o su equivalente en español). También `canceled=true` → `Canceled`.
  - `Dism` con éxito (código 0), con fallo (código distinto de 0) y cancelado.
  - `ChkdskScan`: código 0 → `Ok`; salida con «run chkdsk /spotfix» o «/scan found problems» → `NeedsOfflineRepair`; código 3 sin texto claro → `Unknown`, sin ofrecer reparación.
  - `ToolResultStore`: guarda y lee con `CLAMGUARD_DATA` de prueba; con el archivo dañado, `TryGet` devuelve `false` y no lanza excepción.
  - `[ClamGuard.AppPaths]::ProductVersion -eq '1.3.0'`.
- [ ] Implementar, `build.ps1 -Test` + `tools\test.ps1` en verde, `build.ps1`, y commit «Herramientas: version 1.3.0, ejecucion e interpretes de herramientas de Windows».

### Task 2: Motor de limpieza

**Files:**
- Create `src\Cleanup.cs`.
- Test `tools\test.ps1` (sección 'Herramientas: limpieza').

**Interfaces (Produces):**
- `public enum CleanupKind { WindowsTemp, UserTemp, RecycleBin, UpdateCache, Thumbnails, ErrorReports }`
- `public sealed class CleanupCategory { public CleanupKind Kind; public string Title; public long Bytes; public int Files; }`
- `public sealed class CleanupRoots`:
  - `public List<string> WindowsTemp, UserTemp, UpdateCache, Thumbnails, ErrorReports;`
  - `public static CleanupRoots ForThisComputer()`: rutas reales. `UserTemp` incluye todos los perfiles de `C:\Users\*\AppData\Local\Temp`. `Thumbnails` es `%LOCALAPPDATA%\Microsoft\Windows\Explorer` con el filtro `thumbcache_*.db`.
  - Las pruebas crean sus propias raíces.
- `public sealed class CleanupEngine`:
  - `public CleanupEngine(CleanupRoots roots)`
  - `public Func<long> RecycleBinSize; public Func<bool> EmptyRecycleBin;`: por defecto usan `SHQueryRecycleBin` y `SHEmptyRecycleBin` con `SHERB_NOCONFIRMATION|SHERB_NOPROGRESSUI|SHERB_NOSOUND`. Las pruebas los sustituyen.
  - `public Func<bool> StopUpdateService; public Action StartUpdateService;`: por defecto usan `ServiceController("wuauserv")`. Detener devuelve si estaba en marcha, para volver a arrancarlo solo en ese caso.
  - `public List<CleanupCategory> Analyze(CancellationToken token)`
  - `public CleanupSummary Clean(IEnumerable<CleanupKind> kinds, CancellationToken token, Action<string> progress)`
  - `public sealed class CleanupSummary { public long BytesFreed; public int FilesDeleted; public int FilesSkipped; public bool Canceled; }`
- Reglas: recorrido manual con `FileAttributes.ReparsePoint` (si es un punto de reanálisis, no se entra ni se borra; se cuenta como saltado), exclusiones de las Global Constraints, archivo bloqueado o sin acceso → saltado; se borran las carpetas que quedan vacías, nunca la propia raíz.

- [ ] Tests (escribirlos primero, todo en carpetas bajo `$env:TEMP\ClamGuardTest-cleanup-<guid>`; borrar en `finally`):
  - `Analyze` suma bytes y archivos por categoría.
  - `Clean` borra lo seleccionado y no lo demás.
  - Un archivo abierto con `FileShare.None` durante `Clean` → `FilesSkipped >= 1` y el resto se borra.
  - Una junction (`cmd /c mklink /J`, desde la prueba) dentro de una raíz que apunta a una carpeta «víctima» fuera de ella: tras `Clean`, el archivo de la víctima sigue ahí.
  - Una subcarpeta «ClamGuardUpdate» y un archivo «clamguard-x.tmp» dentro de la raíz no se tocan.
  - Una raíz igual a `CLAMGUARD_DATA\temp` (bajo `DataRoot`) no se toca.
  - Papelera y servicio de Update con delegados falsos: se llaman `StopUpdateService` y luego `StartUpdateService` solo si estaba en marcha.
  - Un token cancelado a mitad → `Canceled = true`.
- [ ] Implementar, verificar y commit «Herramientas: motor de limpieza».

### Task 3: Página Herramientas con resumen y limpieza

**Files:**
- Create `src\ToolsPage.cs`.
- Modify `src\MainForm.cs`: `RegisterPage("tools", …)`; entrada `_nav.AddItem("tools", <glifo de herramienta nuevo en Theme>, "Herramientas", true)` después de «Historial».
- Modify `lang\en.json`, `tools\ui-shots.ps1`/`tools\UiShots.cs`.
- Test.

**Interfaces:**
- Consumes: Tasks 1-2.
- Produces:
  - `public sealed class ToolsPage : PageBase`, con `public ToolsPage(IToolRunner runner, Func<CleanupEngine> cleanupFactory)`; `MainForm` pasa `new RealToolRunner()` y `() => new CleanupEngine(CleanupRoots.ForThisComputer())`.
  - `public Func<…> Ask`.
  - Estado de herramienta en curso: `public bool ToolRunning`.
  - `BlocksExit`, `SafeToRestart`, `CanCancelAction` y `CancelAction` según las Global Constraints.

- Tarjeta de resumen: «Herramientas de Windows», detalle con la última limpieza («Última limpieza: <fecha> · <tamaño> liberados», o «Aún no se ha hecho ninguna limpieza») y etiqueta «Listo» o «Trabajando…».
- Tarjeta «Liberar espacio»: «Analizar», que analiza en segundo plano y no bloquea la aplicación. Luego una lista con casillas, categoría, tamaño y archivos, y «Limpiar seleccionado», que pide confirmación vía `Ask` (valor por defecto «No»), ejecuta `RunAction` y muestra el resultado («Se liberaron X. N archivos estaban en uso y se saltaron.»). La lista se marca por defecto entera, salvo la papelera, que el usuario decide.
- [ ] Tests con `IToolRunner` falso y un motor sobre raíces de prueba:
  - La página existe y `Nav` la selecciona.
  - Analizar llena la lista.
  - Limpiar con `Ask` → No no borra.
  - Con `AppBusy`, «Limpiar» está desactivado y se ve el aviso.
  - Tras limpiar, el resumen muestra los bytes liberados y `ToolResultStore` los guarda.
  - Barrido en inglés sin restos en español.
- [ ] Capturas `herramientas-*` (es/en, dpi120). Revisarlas, corregir defectos y commit.

### Task 4: Tarjeta «Reparación de Windows» (SFC y DISM)

**Files:**
- Modify `src\ToolsPage.cs`, `lang\en.json`, capturas.
- Test.

- Dos filas, una para SFC y otra para DISM. Cada una tiene título, descripción, último resultado guardado, botón «Comprobar» o «Reparar» y «Cancelar» mientras corre. Durante la ejecución muestra una barra de progreso con `ParsePercent` sobre las líneas que llegan por `onLine` (en el hilo de la interfaz) y una línea de estado.
- Al terminar: `ToolParsers.Sfc` o `ToolParsers.Dism` → `Summary` en la fila, un enlace «Ver detalles» que abre `TextReportDialog` con `Detail`, y `ToolResultStore.Save`. Si el resultado de SFC es `ProblemsNotFixed`, la fila sugiere «Ejecuta «Reparar la imagen de Windows» y vuelve a comprobar».
- Mientras corre una herramienta, los botones de las demás se desactivan (una a la vez).
- [ ] Tests con un runner falso que emite líneas con porcentajes y un código de salida:
  - La barra llega a 100 y el resumen es el del intérprete.
  - Cancelar llama al token y la fila muestra «Cancelado».
  - Con SFC en marcha, el botón de DISM y «Limpiar» están desactivados.
  - `BlocksExit` y `SafeToRestart` reflejan la herramienta en curso.
  - `CancelAction()` cancela.
  - Inglés.
- [ ] Capturas (en marcha y con resultado), corregir y commit.

### Task 5: Tarjetas «Disco» y «Red»

**Files:**
- Modify `src\ToolsPage.cs`, `lang\en.json`, capturas.
- Test.

- **Disco:**
  - Un selector de unidades fijas (`DriveInfo`, `DriveType.Fixed`, `IsReady`) con el tipo «SSD» o «HDD» si se puede saber; si no, nada.
  - «Comprobar errores» (`chkdsk /scan`) solo para NTFS. En otra unidad, el botón se desactiva con el texto «Solo unidades NTFS».
  - Si `ChkdskScan` devuelve `NeedsOfflineRepair`, aparece «Reparar al reiniciar». Pide confirmación vía `Ask` (por defecto «No»), ejecuta `fsutil dirty set X:` y muestra «La reparación se hará la próxima vez que reinicies el equipo.» o el error.
  - «Optimizar unidad» (`defrag X: /O`) con progreso y resultado mediante `Generic`.
- **Red:**
  - «Vaciar caché DNS»: instantáneo, con su resultado.
  - «Restablecer Winsock»: pide confirmación vía `Ask` avisando del reinicio necesario, y después muestra «Reinicia el equipo para completar el cambio.».
- [ ] Tests con runner falso:
  - Se comprueban los argumentos exactos de cada comando (unidad incluida).
  - «Reparar al reiniciar» solo aparece con `NeedsOfflineRepair`.
  - Si `Ask` responde No, no se ejecuta `fsutil` ni `netsh`.
  - En una unidad que no es NTFS, el botón está desactivado (con una lista de unidades sustituible para la prueba).
  - Inglés.
- [ ] Capturas, corregir y commit.

### Task 6: Capturas, documentación y verificación final

- `tools\ui-shots.ps1` genera todas las capturas `herramientas-*`. Revisarlas en es/en a dpi120 y corregir lo que se vea mal.
- README.md y README.en.md: describir la página «Herramientas» y la versión 1.3.0.
- `build.ps1 -Test`, `tools\test.ps1` (0 fallidas), `build.ps1` y commit.
