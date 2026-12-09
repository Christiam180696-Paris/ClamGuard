# Rediseño fase 1: panel lateral, Panel y Ajustes — Plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** La ventana principal de ClamGuard pasa a tener un menú lateral con páginas; Panel (contenido actual) y Ajustes (antes `SettingsDialog`) son páginas, y el resto de entradas abren sus ventanas actuales.

**Architecture:** Controles nuevos reutilizables (`ToggleSwitch`, `SectionCard`, `SettingRow`, `NavSidebar`) y un anfitrión de páginas (`PageBase` + `PageHost`) en `src\`. `MainForm` sustituye su cabecera de enlaces por `NavSidebar` + `PageHost`; el contenido actual (`_root`) se envuelve tal cual en `DashboardPage`. `SettingsPage` reimplementa la interfaz de `SettingsDialog` en tarjetas y mueve su lógica (validación y guardado) sin cambiarla; `SettingsDialog.cs` se elimina.

**Tech Stack:** C# 5 / .NET Framework 4.8, Windows Forms, `csc.exe` vía `build.ps1`; pruebas en PowerShell (`tools\test.ps1`) que cargan `dist\ClamGuard.Test.exe` por reflexión.

**Spec:** `docs/superpowers/specs/2026-12-09-rediseno-panel-lateral-design.md`

## Global Constraints

- Sin dependencias nuevas; solo Windows Forms y lo que ya referencia `build.ps1`. Archivos nuevos en `src\` (la compilación no es recursiva).
- Ninguna función ni ajuste se pierde; los ajustes se guardan con la misma validación y efectos que `SettingsDialog.Save_Click` (incluidos `ClamAv.WriteConfigs`, `ExplorerMenu.Apply` y el aviso de reinicio por idioma).
- Todo texto visible nuevo o cambiado tiene entrada en `lang\en.json` (`"español": "inglés"`). Reutilizar literalmente los textos existentes de `SettingsDialog` siempre que sea posible (ya están traducidos).
- Paleta y tipografía solo de `Theme`; iconos Segoe MDL2 (`Theme.Glyph*`, añadir constantes nuevas allí).
- `AutoScaleMode.Dpi` con `AutoScaleDimensions = 96x96` en todo control contenedor nuevo; debe verse bien al 100 %, 125 % y 150 %.
- Tema claro; sin modo oscuro.
- `tools\test.ps1` es ASCII: los textos con acentos en las pruebas se componen con `[char]0x..` como ya hace el script.
- Cada tarea termina con `.\build.ps1 -Test` y `.\tools\test.ps1` en verde y un commit en la rama de trabajo (no en `main`).

## Review Focus

1. Escalado al 150 % y textos en inglés (más largos): títulos, descripciones y botones de tarjetas y filas no se cortan ni se salen de la tarjeta → prueba de límites en Task 4.
2. Pantalla pequeña (ventana en `MinimumSize`): el menú lateral cabe entero y el contenido de Ajustes se desplaza; la barra de guardar sigue visible → prueba en Task 6.
3. Guardar con una carpeta de ClamAV inválida y responder «No»: no se guarda nada y los cambios siguen pendientes → prueba en Task 4.
4. Ocultar la ventana a la bandeja (o desinstalar) con cambios sin guardar: se pregunta; «Cancelar» deja la ventana abierta en Ajustes → prueba en Task 6.
5. Actualización automática con cambios sin guardar: el reinicio se aplaza → pruebas en Task 4 (`SafeToRestart`) y Task 6 (`CanRestartNow`).

---

### Task 1: Controles de formulario (`ToggleSwitch`, `SectionCard`, `SettingRow`)

**Files:**
- Create: `src\UiKit.cs`
- Modify: `src\Theme.cs` (constantes de glifos nuevas si hacen falta)
- Test: `tools\test.ps1` (nueva sección `'Interfaz: controles'` antes de `'Anti-ransomware: ajustes'`)

**Interfaces:**
- Produces:
  - `public class ToggleSwitch : Control` — `bool Checked { get; set; }`, `event EventHandler CheckedChanged`, `void Toggle()`; clic y barra espaciadora llaman a `Toggle()`; `Enabled=false` lo dibuja atenuado y no cambia. Tamaño por defecto 44×24. Dibujo: pista redondeada `Accent` (activado) / `BorderStrong` (desactivado), círculo blanco.
  - `public class SectionCard : CardPanel` — `SectionCard(string title, string description)`; `string Title`, `string Description`; `Control Body` (un `TableLayoutPanel` de una columna, `AutoSize`, `Dock=Top`) donde se añaden filas con `void AddRow(Control row)`. La tarjeta se ajusta en alto a su contenido (`AutoSize = true`, `AutoSizeMode.GrowAndShrink`) y ocupa el ancho del contenedor.
  - `public class SettingRow : Panel` — `SettingRow(string title, string description, Control editor)`; título (9.5 pt semibold, `TextPrimary`) y descripción (8.5 pt, `TextSecondary`, con salto de línea) a la izquierda, `editor` alineado a la derecha y centrado en vertical; separador inferior `Border` salvo en la última fila. El texto se ajusta al ancho disponible (nunca pasa por debajo del editor). `Label TitleLabel`, `Label DescriptionLabel`, `Control Editor`.

- [ ] **Step 1: Write the failing tests** (en `tools\test.ps1`)

```powershell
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
Check 'Tarjeta crece con sus filas' ($card.Height -ge $row.Height)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.\build.ps1 -Test; .\tools\test.ps1`
Expected: error de tipo no encontrado `ClamGuard.ToggleSwitch` (o FAIL en la sección).

- [ ] **Step 3: Implement the three controls in `src\UiKit.cs`** con las interfaces de arriba; `ToggleSwitch` con `SetStyle(UserPaint|AllPaintingInWmPaint|OptimizedDoubleBuffer|Selectable)` y foco con `TabStop = true`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.\build.ps1 -Test; .\tools\test.ps1`
Expected: todas `[OK]`, código de salida 0.

- [ ] **Step 5: Commit** — `git add src\UiKit.cs src\Theme.cs tools\test.ps1; git commit -m "Interfaz: interruptor, tarjeta de seccion y fila de ajuste"`

---

### Task 2: Menú lateral (`NavSidebar`)

**Files:**
- Create: `src\NavSidebar.cs`
- Test: `tools\test.ps1` (sección `'Interfaz: menu lateral'`)

**Interfaces:**
- Produces:
  - `public sealed class NavSidebar : Panel` — `Dock=Left`, ancho 220 (lógico a 96 ppp), fondo `Surface`, borde derecho `Border`, logo (`IconBadge` con `GlyphShield`) + «ClamGuard» arriba.
  - `NavItem AddItem(string key, string glyph, string text, bool isPage)` — entradas en orden; `void AddSeparator()` (las siguientes entradas van abajo, pegadas al pie).
  - `string SelectedKey { get; }`; `void Select(string key)` (solo entradas con `isPage=true`; ignora las demás).
  - `event EventHandler<NavEventArgs> ItemClicked` con `NavEventArgs.Key` e `NavEventArgs.IsPage`. Hacer clic **no** cambia la selección por sí mismo: quien escucha decide y llama a `Select` (así `MainForm` puede cancelar la navegación).
  - `void PerformClick(string key)` — dispara `ItemClicked` como un clic (para pruebas y atajos).
  - `void SetActivity(string text, int percent)` — indicador compacto al pie (texto corto + barra `ProgressBarEx`); `percent < 0` = indeterminado; `SetActivity(null, 0)` lo oculta.
  - `public sealed class NavItem : Control` — `Key`, `Glyph`, `IsPage`, `bool Selected`; dibujo: seleccionada con fondo `AccentSoft`, barra de 3 px `Accent` a la izquierda, icono y texto `Accent`; hover `Background`; resto `TextSecondary`.

- [ ] **Step 1: Write the failing tests**

```powershell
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
```

- [ ] **Step 2: Run tests to verify they fail** — `.\build.ps1 -Test; .\tools\test.ps1` → tipo `ClamGuard.NavSidebar` no encontrado.
- [ ] **Step 3: Implement `NavSidebar`, `NavItem` y `NavEventArgs` in `src\NavSidebar.cs`.** Entradas apiladas con `Dock=Top` (superiores) y `Dock=Bottom` (tras `AddSeparator`), alto 40 cada una.
- [ ] **Step 4: Run tests to verify they pass** — todo `[OK]`.
- [ ] **Step 5: Commit** — `git commit -m "Interfaz: menu lateral"`

---

### Task 3: Páginas (`PageBase`, `PageHost`)

**Files:**
- Create: `src\Pages.cs`
- Test: `tools\test.ps1` (sección `'Interfaz: paginas'`)

**Interfaces:**
- Produces:
  - `public class PageBase : UserControl` — `string Title`, `string Subtitle` (cambiar `Subtitle` repinta la cabecera); `virtual void OnPageShown()`, `virtual void OnPageHidden()`; `virtual bool IsDirty { get; }` (por defecto `false`); `virtual bool SafeToRestart { get; }` (por defecto `!IsDirty`); `virtual bool TrySave()` (por defecto `true`); `virtual void Discard()`; `virtual void SetAppBusy(bool busy)`; `bool AppBusy { get; }`. `BackColor = Theme.Background`, `AutoScaleMode.Dpi`.
  - `public sealed class PageHost : Panel` — `Dock=Fill`; cabecera (título 18 pt bold, subtítulo 9.5 pt `TextSecondary`, padding 28/22) y área de contenido con `AutoScroll` donde va la página.
    - `void Register(string key, Func<PageBase> factory)` — la página se crea la primera vez que se muestra.
    - `PageBase Show(string key)` — oculta la actual (`OnPageHidden`), crea si hace falta, muestra (`OnPageShown`), devuelve la página. Volver a la misma clave no la recrea.
    - `PageBase Current { get; }`, `string CurrentKey { get; }`, `PageBase Get(string key)` (null si aún no se creó).
    - `void SetAppBusy(bool busy)` — lo propaga a todas las páginas creadas y a las que se creen después.
    - `bool SafeToRestart { get; }` — `true` si todas las páginas creadas lo son.

- [ ] **Step 1: Write the failing tests** — definir en el script una página de prueba con `Add-Type -ReferencedAssemblies $Exe, System.Windows.Forms` (clase `TestPage : ClamGuard.PageBase` que cuenta `Shown`/`Hidden`, `Created` estático, y `IsDirty` configurable); comprobar:
  - `'La pagina se crea al mostrarla por primera vez'`: tras `Register` `Created -eq 0`; tras `Show('a')` `Created -eq 1`.
  - `'Volver a la misma pagina no la recrea'`: `Show('b'); Show('a')` → `Created` de `a` sigue en 1 y `Shown -eq 2`, `Hidden -eq 1`.
  - `'Ocupado llega a paginas nuevas'`: `SetAppBusy($true)` antes de crear `c`; tras `Show('c')`, `AppBusy -eq $true`.
  - `'Cambios sin guardar impiden reiniciar'`: página `a` con `IsDirty=$true` → `host.SafeToRestart -eq $false`.
- [ ] **Step 2: Run tests to verify they fail.**
- [ ] **Step 3: Implement `PageBase` and `PageHost` in `src\Pages.cs`.**
- [ ] **Step 4: Run tests to verify they pass.**
- [ ] **Step 5: Commit** — `git commit -m "Interfaz: paginas y anfitrion de paginas"`

---

### Task 4: Página Ajustes: valores, guardado y cambios pendientes

**Files:**
- Create: `src\SettingsPage.cs`
- Modify: `lang\en.json` (textos nuevos)
- Test: `tools\test.ps1` (sección `'Interfaz: pagina Ajustes'`)

**Interfaces:**
- Consumes: `PageBase`, `SectionCard`, `SettingRow`, `ToggleSwitch` (Tasks 1 y 3).
- Produces:
  - `public enum SettingsSection { General, Folders, Advanced, Maintenance, Updates }`
  - `public sealed class SettingsPage : PageBase` — `SettingsPage(AppSettings settings, SettingsPageActions actions)`; `Title = "Ajustes"`, `Subtitle = "Los cambios se guardan en " + AppPaths.DataDir`.
  - `override bool IsDirty` — compara una instantánea de todos los valores editables con la tomada al cargar/guardar/descartar.
  - `override bool TrySave()` — la lógica de `SettingsDialog.Save_Click` sin cambios de comportamiento (validación de carpeta de ClamAV, URLs rechazadas, menú contextual, idioma, `Normalize`, `Save`, `ClamAv.WriteConfigs`); devuelve `false` si el usuario cancela; al guardar, nueva instantánea y `actions.Saved()`.
  - `override void Discard()` — recarga los controles desde `AppSettings.Load()`.
  - `void ShowSection(SettingsSection section)` — desplaza el área de contenido hasta esa tarjeta.
  - `internal Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask` — por defecto `Msg.Show(FindForm(), ...)`; las pruebas lo sustituyen. Todo aviso de `TrySave` pasa por `Ask`.
  - `public sealed class SettingsPageActions` — `Action Saved`, `Action CheckUpdates`, `Action RequestUninstall` (cualquiera puede ser null).
- Layout: una columna de `SectionCard` (ancho máximo 860, centradas), separadas 16 px:
  - **General** — «Motor antivirus» (ruta + Examinar… + Detectar + estado detectado), «Analizar archivos nuevos o modificados en tiempo real» (interruptor), USB (interruptor), tamaño máximo, acción ante amenaza, intervalo de firmas, puerto de clamd, idioma, menú contextual.
  - **Carpetas** — carpetas vigiladas y carpetas del análisis rápido (listas con Agregar…/Quitar como hoy).
  - **Protección avanzada** — PUA, anti-ransomware, análisis programado (interruptor + día + hora), exclusiones (lista + extensiones), firmas adicionales (URLs), firmas/YARA importadas, hilos, perfiles, baja prioridad, límites de cuarentena.
  - **Mantenimiento** y **Actualizaciones**: tarjetas vacías con título en esta tarea (se rellenan en la Task 5).
  - Barra inferior fija (fuera del área desplazable) con «Guardar cambios» (Primary) y «Descartar» (Secondary), visible solo con `IsDirty`; si `AppBusy`, «Guardar cambios» deshabilitado y texto «Hay una operación en curso» a su izquierda.
  - Opciones sí/no como `ToggleSwitch` en `SettingRow`; textos de título y descripción reutilizan los de `SettingsDialog` (partidos en título + descripción solo si ambos existen ya en `en.json`; si no, añadir las entradas).

- [ ] **Step 1: Write the failing tests** (crear la página dentro de un `Form` de 1000×800 en la carpeta de datos de prueba; `$settings = [ClamGuard.AppSettings]::Load()`; acciones vacías):
  - `'Ajustes: sin cambios al abrir'` → `-not $page.IsDirty`.
  - `'Ajustes: cambiar un interruptor marca cambios'` → invertir el interruptor de USB (localizarlo por reflexión del campo privado `_chkRemovable` o exponer `internal ToggleSwitch RemovableToggle`) → `$page.IsDirty`; además `-not $page.SafeToRestart`.
  - `'Ajustes: descartar vuelve al valor guardado'` → `Discard()` → `-not IsDirty` y el interruptor vuelve a `$settings.ScanRemovableDrives`.
  - `'Ajustes: guardar persiste el cambio'` → invertir, `TrySave()` devuelve `$true`, `[ClamGuard.AppSettings]::Load().ScanRemovableDrives` es el nuevo valor, `-not IsDirty`.
  - `'Ajustes: guardar sin cambios no altera la configuracion'` → JSON de `settings.json` antes y después de `TrySave()` sin tocar nada: iguales.
  - `'Ajustes: carpeta de ClamAV invalida y No no guarda'` → ruta de ClamAV a una carpeta vacía de `$work`, `Ask` devuelve `No` → `TrySave()` `$false`, `IsDirty`, `settings.json` sin cambios.
  - `'Ajustes: ocupado deshabilita Guardar'` → `SetAppBusy($true)` → botón guardar (`internal RoundedButton SaveButton`) `Enabled -eq $false`.
  - `'Ajustes: nada se sale de su tarjeta al 150 %'` → `$form.Scale((New-Object System.Drawing.SizeF 1.5,1.5))`, `PerformLayout`; recorrer cada `SectionCard` y comprobar que ningún descendiente visible tiene `Right` > ancho del cliente de su tarjeta.
  - `'Ajustes: todo traducido al ingles'` → `L10n.Load('en')`, crear otra página, recorrer todos los controles: ningún `Text` contiene `á é í ó ú ñ ¿ ¡` (excluyendo cuadros de texto editables y listas con rutas); volver a `es-ES`.
- [ ] **Step 2: Run tests to verify they fail.**
- [ ] **Step 3: Implement `SettingsPage` in `src\SettingsPage.cs`** moviendo de `SettingsDialog.cs` la carga de valores, `AddFolderButtons`, `ReloadCustomSignatures`, `ReloadEngineSignatures`, `UpdateEngineInfo`, `CollectList` y `Save_Click` (como `TrySave`, con `Msg.Show` → `Ask`). Añadir a `lang\en.json` cada texto nuevo.
- [ ] **Step 4: Run tests to verify they pass.**
- [ ] **Step 5: Commit** — `git commit -m "Interfaz: pagina Ajustes con tarjetas y guardado"`

---

### Task 5: Ajustes: Mantenimiento y Actualizaciones; adiós a `SettingsDialog`

**Files:**
- Modify: `src\SettingsPage.cs`
- Delete: `src\SettingsDialog.cs`
- Modify: `lang\en.json`
- Test: `tools\test.ps1` (añadir a `'Interfaz: pagina Ajustes'`)

**Interfaces:**
- Consumes: `SettingsPageActions` (Task 4).
- Produces: tarjetas **Mantenimiento** (servicio residente: estado + Iniciar / Detener / Actualizar estado; datos y registros: Abrir registros / Abrir carpeta de datos / Abrir cuarentena; desinstalación: «Desinstalar servicio residente» y «Desinstalar ClamGuard por completo…» con su texto de aviso) y **Actualizaciones** («Buscar actualizaciones» → `actions.CheckUpdates`; versión actual `AppPaths.ProductVersion`). Mover sin cambiar `ServiceAction`, `UpdateServiceState`, `Uninstall_Click`, `ShowDataFolder`. «Desinstalar ClamGuard por completo…» llama a `actions.RequestUninstall` (sustituye a `RequestUninstall` del diálogo). Botones de acción deshabilitados mientras `AppBusy`, como hoy no se abría Configuración.

- [ ] **Step 1: Write the failing tests**
  - `'Ajustes: desinstalar completo pide la desinstalacion'` → acciones con `RequestUninstall` que pone un indicador; pulsar el botón (`internal RoundedButton FullUninstallButton`, `PerformClick()`) → indicador a `$true`.
  - `'Ajustes: buscar actualizaciones llama a la ventana principal'` → igual con `CheckUpdates` (`internal RoundedButton CheckUpdatesButton`).
  - `'SettingsDialog ya no existe'` → `$asm.GetType('ClamGuard.SettingsDialog') -eq $null`.
- [ ] **Step 2: Run tests to verify they fail.**
- [ ] **Step 3: Implement the two cards; delete `src\SettingsDialog.cs`.** `MainForm.ShowSettings` deja de compilar: en esta tarea sustitúyelo por un stub temporal que abre un `Form` con un `SettingsPage` dentro (se reemplaza en la Task 6) para que el proyecto compile.
- [ ] **Step 4: Run tests to verify they pass.**
- [ ] **Step 5: Commit** — `git commit -m "Interfaz: mantenimiento y actualizaciones en Ajustes; se retira SettingsDialog"`

---

### Task 6: Ventana principal con menú lateral

**Files:**
- Modify: `src\MainForm.cs` (`BuildUi`, `BuildHeader`, `ShowSettings`, `SetBusy`, `UpdateScanProgress`, `EndOperation`, `RestartAfterUpdate`, `HideToTray`, `ShowUninstall`, `ScanFromShell`, `ShowFromTray`)
- Create: `src\DashboardPage.cs`
- Modify: `lang\en.json`
- Test: `tools\test.ps1` (sección `'Interfaz: ventana principal'`)

**Interfaces:**
- Consumes: `NavSidebar`, `PageHost`, `PageBase`, `SettingsPage`, `SettingsSection`, `SettingsPageActions`.
- Produces:
  - `public sealed class DashboardPage : PageBase` — `DashboardPage(Control content)`; `Title = "Panel"`; el `content` (el `_root` actual con aviso, tarjetas, actividad y pie) se añade con `Dock=Fill`. El área de contenido de `PageHost` no desplaza esta página (el `_root` ya se adapta).
  - En `MainForm`:
    - Menú: `panel` (GlyphShield, «Panel», página), `firewall` («Cortafuegos», ventana), `quarantine` («Cuarentena», ventana), `ioc` («IOC», ventana), `audit` («Auditoría», ventana), `history` («Historial», ventana); separador; `settings` (GlyphSettings, «Ajustes», página), `about` («Acerca de», ventana). Las entradas de ventana llaman a `ShowFirewall/ShowQuarantine/ShowIoc/ShowAudit/ShowHistory/ShowAbout` tal cual (con su comprobación de `_busy`).
    - Se elimina la fila de enlaces de la cabecera (`BuildHeader`); «Actualizaciones» y «Desinstalar» viven en Ajustes (Task 5).
    - `internal bool NavigateTo(string key, bool askIfDirty)` — si la página actual `IsDirty` y `askIfDirty`, llama a `ConfirmLeave`; si se permite, `PageHost.Show(key)` + `NavSidebar.Select(key)`; devuelve si navegó.
    - `internal bool ConfirmLeave()` — usa `internal Func<DialogResult> AskUnsaved` (por defecto `Msg.Show(this, "Hay cambios sin guardar en Ajustes.\n\n¿Quieres guardarlos?", "Ajustes", YesNoCancel, Question)`): Sí → `TrySave()` (si falla, no se sale); No → `Discard()`; Cancelar → no se sale.
    - `ShowSettings(SettingsSection section)` sustituye a `ShowSettings(int)`: `NavigateTo("settings", true)` y `ShowSection(section)`. El enlace «Configurar carpetas vigiladas» usa `SettingsSection.Folders`.
    - `SettingsPageActions`: `Saved` → recargar `_settings`, `AppendLog(Ok, "Configuración guardada. El residente la aplicará automáticamente.")`, `RefreshStatusAsync()`; `CheckUpdates` → `CheckUpdates()`; `RequestUninstall` → `ShowUninstall()`.
    - `HideToTray` y `ShowUninstall` llaman antes a `ConfirmLeave()` si la página actual tiene cambios; si devuelve `false`, no siguen. `ScanFromShell`, los análisis programados y `ShowFromTray` navegan con `askIfDirty=false` solo cuando necesitan cambiar de página (en esta fase, a `panel`); los cambios de Ajustes se conservan.
    - `SetBusy(bool…)` llama además a `_pages.SetAppBusy(busy)` y a `_nav.SetActivity(status, -1)` / `SetActivity(null, 0)`; `UpdateScanProgress` actualiza el porcentaje del indicador.
    - `internal bool CanRestartNow()` = `!_busy && Application.OpenForms.Count <= 1 && _pages.SafeToRestart`; `RestartAfterUpdate` usa esta condición.
- Ventana: `ClientSize` 1240×800, `MinimumSize` 1100×640 (el menú suma 220 al ancho actual); se mantiene el ajuste al área de trabajo.

- [ ] **Step 1: Write the failing tests** (crear `MainForm(false, $null, $true)` en la carpeta de prueba, sin mostrar la bandeja):
  - `'Ventana: empieza en Panel'` → `CurrentKey -eq 'panel'` del `PageHost` (exponer `internal PageHost Pages` e `internal NavSidebar Nav`).
  - `'Ventana: Ajustes se abre como pagina'` → `NavigateTo('settings', $true)` → `Pages.Current` es `SettingsPage` y `Nav.SelectedKey -eq 'settings'`.
  - `'Ventana: Cancelar al salir con cambios se queda en Ajustes'` → marcar un cambio, `AskUnsaved` devuelve `Cancel`, `NavigateTo('panel', $true)` → `$false` y sigue en `settings`.
  - `'Ventana: No al salir descarta y navega'` → `AskUnsaved` devuelve `No` → navega a `panel` y Ajustes `-not IsDirty`.
  - `'Ventana: ocultar a la bandeja con cambios pregunta'` → con cambios y `AskUnsaved` = `Cancel`, llamar a `HideToTray` (por reflexión) → la ventana sigue `Visible`.
  - `'Ventana: no se reinicia con cambios sin guardar'` → con cambios → `CanRestartNow() -eq $false`; tras `Discard()` → `$true`.
  - `'Ventana: en el tamano minimo el menu cabe y Guardar se ve'` → `Size = MinimumSize`, ir a Ajustes con un cambio → el último `NavItem` está dentro de `Nav.ClientRectangle` y `SaveButton` es visible y dentro del cliente de la ventana.
- [ ] **Step 2: Run tests to verify they fail.**
- [ ] **Step 3: Implement `DashboardPage` and the `MainForm` changes listed above**; quitar el stub de la Task 5.
- [ ] **Step 4: Run tests to verify they pass.**
- [ ] **Step 5: Commit** — `git commit -m "Interfaz: ventana principal con menu lateral, Panel y Ajustes como paginas"`

---

### Task 7: Capturas, compilación final y prueba en el equipo

**Files:**
- Create: `tools\ui-shots.ps1` y `tools\UiShots.cs` (arnés de capturas)
- Modify: `README.md` y `README.en.md` (sección de compilación: cómo sacar capturas; y la descripción de la interfaz: menú lateral en lugar de enlaces de cabecera)

**Interfaces:**
- Produces: `.\tools\ui-shots.ps1 [-Out <carpeta>]` compila `dist\ClamGuard.Shots.Test.exe` con todos los `src\*.cs` + `tools\UiShots.cs` (`/main:ClamGuard.UiShots`), lo ejecuta con `CLAMGUARD_DATA` temporal y `CLAMGUARD_NO_ELEVATE=1`, y guarda PNG de: ventana principal en Panel, Ajustes (arriba, en Carpetas, en Protección avanzada, en Mantenimiento) en `es-ES` y `en`, a escala 1.0 y 1.5 (`Form.Scale`). Salida por defecto `dist\shots\`.

- [ ] **Step 1: Write `tools\UiShots.cs` and `tools\ui-shots.ps1`** (`DrawToBitmap` de la ventana mostrada fuera de pantalla, como en el arnés usado durante el diseño).
- [ ] **Step 2: Run** `.\tools\ui-shots.ps1` → se generan 16 PNG; revisarlas: nada cortado ni solapado, menú lateral completo, textos en inglés sin restos en español. Corregir y repetir hasta que estén limpias.
- [ ] **Step 3: Run full verification** — `.\build.ps1 -Test; .\tools\test.ps1` (todo `[OK]`) y `.\build.ps1` (compilación final con UAC verificado).
- [ ] **Step 4: Update README** (español e inglés) y commit — `git commit -m "Interfaz fase 1: capturas y documentacion"`.
- [ ] **Step 5: Prueba en el equipo del usuario** — el usuario sale de ClamGuard desde la bandeja, se lanza `dist\ClamGuard.exe`, y el usuario comprueba Panel, Ajustes (guardar, descartar, salir con cambios) y que las entradas de ventana se abren. No se hace push ni PR sin que el usuario lo pida.
