# Rediseño fase 2: todas las entradas del menú como páginas — Plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cortafuegos, Cuarentena, IOC, Auditoría, Historial y Acerca de dejan de ser ventanas aparte y se muestran como páginas a la derecha del menú lateral, como Ajustes.

**Architecture:** Cada diálogo (`FirewallDialog`, `QuarantineDialog`, `IocDialog`, `AuditDialog`, `HistoryDialog`, la ventana «Acerca de» de `MainForm.ShowAbout`) se convierte en una `PageBase` registrada en el `PageHost` de `MainForm`, con su contenido en `SectionCard`s; la lógica se mueve sin cambios y el diálogo se elimina. Las operaciones largas de una página avisan a `MainForm` mediante un mecanismo común de `PageBase` (acción en curso), para que la ventana principal bloquee lo que hoy bloqueaba el modal.

**Tech Stack:** C# 5 / .NET Framework 4.8, Windows Forms, `csc.exe` vía `build.ps1`; pruebas en PowerShell (`tools\test.ps1`).

**Spec:** `docs/superpowers/specs/2026-12-09-rediseno-panel-lateral-design.md` (tabla «Páginas»; fases 2 y 3 adelantadas a petición del usuario: «si hemos puesto el menú lateral es para que cuando le dé a cortafuegos me lo ponga en la derecha, como hace ajustes»). Análisis, Protección y el restilo de los diálogos emergentes quedan fuera de este plan.

## Global Constraints

- Mismas restricciones que la fase 1 (`.superpowers/sdd/2026-12-09-rediseno-fase-1/global-constraints.md`): sin dependencias nuevas, archivos en `src\`, `Theme` y glifos MDL2, todo texto visible en `lang\en.json`, aspecto correcto al 100/125/150 % (escalado con `Px()`/`Theme.DpiScale` y `PageBase.ScaleToScreenDpi`, nunca doble), tema claro, `tools\test.ps1` ASCII, miembros públicos para lo que toquen las pruebas.
- Ninguna función se pierde: cada botón, lista, columna, menú contextual, filtro y mensaje de los diálogos tiene su equivalente en la página, con la misma lógica y los mismos avisos (que pasan por un `Ask` sustituible en pruebas, como en `SettingsPage`).
- Las páginas no tienen botón «Cerrar».
- **Rediseño de verdad, no solo trasladar controles** (petición del usuario: «me rediseñas firewall y cada una de esas ventanas para que se vean bonitas»): cada página empieza con una tarjeta de resumen (icono `IconBadge`, estado en `StatusPill`, una o dos cifras clave), y debajo tarjetas por tema. Las listas (`ListView`) con estilo propio: sin bordes 3D, cabeceras planas en `TextSecondary`, filas de alto cómodo, selección en `AccentSoft`, mensaje de «lista vacía» centrado en lugar de un recuadro en blanco. Botones `RoundedButton` (Primary para la acción principal, Secondary para el resto, Danger para borrar). Nada de huecos vacíos grandes ni controles grises de Windows. Las listas con estilo se implementan una vez en `src\UiKit.cs` (`StyledListView`) en la Task 1 y las reutilizan todas las páginas.
- Durante una operación de la aplicación (`AppBusy`), las páginas se pueden visitar; las acciones que hoy no se permitían con `_busy` (abrir Cortafuegos, IOC, Auditoría) quedan deshabilitadas con el aviso «Hay una operación en curso»; Cuarentena e Historial siguen funcionando.
- Una operación larga iniciada en una página (aplicar modo del cortafuegos, buscar IOC, aplicar/leer auditoría, restaurar/eliminar de cuarentena si tarda) marca la aplicación como ocupada mientras dura (sidebar con actividad, análisis bloqueados, sin reinicio por actualización) y siempre lo libera, también con excepciones.
- Cada tarea termina con `build.ps1 -Test` + `tools\test.ps1` en verde, `build.ps1` (release) correcto y un commit en `rediseno-fase-1`.

## Review Focus

1. Una operación larga de una página (IOC, cortafuegos) en curso y el usuario cambia de página o lanza un análisis: no deben solaparse; el estado ocupado se libera siempre.
2. Volver a una página ya visitada muestra datos actuales (cuarentena tras un análisis que aisló archivos, historial tras una amenaza nueva): refresco en `OnPageShown`.
3. Inglés y 125 %: textos de tarjetas, cabeceras de listas y botones sin cortes ni restos en español.
4. Accesos desde otros sitios (tarjetas del Panel «Abrir cortafuegos», «Buscar IOCs», «Abrir auditoría», «Historial de amenazas», «Abrir cuarentena» de Ajustes, bandeja, aviso de amenaza) llevan a la página correcta.
5. Cuarentena sigue funcionando con la aplicación ocupada.

---

### Task 1: Base común: acción en curso en `PageBase`

**Files:** Modify `src\Pages.cs`, `src\SettingsPage.cs`, `src\MainForm.cs`; Test `tools\test.ps1`.

**Interfaces:**
- Produces en `PageBase`: `public Action<bool, string> ActionRunningHandler` (lo asigna `MainForm` al registrar cada página); `protected void ReportActionRunning(bool running, string status)` (guarda el estado, llama al manejador); `public bool ActionRunning { get; }`; `SafeToRestart` por defecto `!IsDirty && !ActionRunning`; `protected void RunAction(string status, Func<Task> work)` que envuelve `ReportActionRunning(true…)`/`finally ReportActionRunning(false…)` y protege `IsDisposed`.
- `SettingsPage` pasa a usar este mecanismo en lugar de `SettingsPageActions.ActionRunning` (se elimina ese campo); `MainForm` asigna `ActionRunningHandler` en una única función `RegisterPage(key, factory)` que usarán todas las páginas.
- Produces en `src\UiKit.cs`: `public class StyledListView : ListView` (`View=Details`, `FullRowSelect`, `BorderStyle.None`, cabeceras dibujadas por el propietario en plano, filas de 32 px lógicos, selección `AccentSoft`/texto `TextPrimary`, propiedad `string EmptyText` dibujada centrada cuando no hay elementos); `public class SummaryCard : CardPanel` (`SummaryCard(string glyph, Color badge, Color glyphColor)`, `string Title`, `string Detail`, `StatusPill Pill`, panel derecho `Actions` para botones).
- [ ] Tests: `StyledListView` vacía con `EmptyText` no lanza al pintar (`DrawToBitmap`) y tiene `BorderStyle None`; `SummaryCard` expone `Pill` y `Actions`.
- [ ] Tests: página de prueba que llama a `RunAction` con una tarea que lanza excepción → `ActionRunning` vuelve a `false` y el manejador recibe `(true…)` y `(false…)`; las pruebas existentes de acción en curso de Ajustes siguen pasando.
- [ ] Implementar, verificar, commit «Interfaz: accion en curso comun a todas las paginas».

### Task 2: Página Cortafuegos

**Files:** Create `src\FirewallPage.cs`; Delete `src\FirewallDialog.cs`; Modify `src\MainForm.cs`, `lang\en.json`; Test `tools\test.ps1`.

- `FirewallPage : PageBase`, `Title = "Cortafuegos"`, subtítulo con el estado que hoy muestra la cabecera del diálogo («Consultando el cortafuegos…» → estado). Pestañas Modo / Programas / Puertos → tres `SectionCard` en una página desplazable (Modo arriba; Programas y Puertos con sus listas y botones). Carga del estado en `OnPageShown` (la primera vez y al volver), sin bloquear la interfaz.
- Aplicar modo / restaurar por defecto / añadir o quitar reglas: misma lógica; las que tardan usan `RunAction`. Confirmaciones vía `Ask`.
- `MainForm`: entrada `firewall` del menú pasa a página (`isPage=true`); `ShowFirewall` navega a ella; la tarjeta del Panel «Abrir cortafuegos» navega a ella.
- [ ] Tests: la página existe y `Nav` la selecciona; con `AppBusy` los botones de acción están deshabilitados y se ve el aviso; barrido en inglés sin restos en español; `ClamGuard.FirewallDialog` ya no existe.
- [ ] Implementar, verificar (incluidas capturas `tools\ui-shots.ps1` añadiendo `cortafuegos-*`), commit.

### Task 3: Página Cuarentena

**Files:** Create `src\QuarantinePage.cs`; Delete `src\QuarantineDialog.cs`; Modify `src\MainForm.cs`, `src\SettingsPage.cs` («Abrir cuarentena» navega a la página vía una acción nueva `SettingsPageActions.OpenQuarantine`), `lang\en.json`, `tools\ui-shots.ps1`/`tools\UiShots.cs`; Test.

- Lista con las mismas columnas (Fecha, Amenaza, Archivo original, Tamaño) en una tarjeta que ocupa el alto disponible; acciones Actualizar, Ver en VirusTotal, Eliminar, Restaurar con la misma lógica y avisos. Refresco en `OnPageShown`. Funciona con `AppBusy`. Tras restaurar/eliminar, `MainForm.RefreshStatusAsync()` (como hacía `ShowQuarantine` al cerrar) mediante un `Action` que asigna `MainForm`.
- [ ] Tests: refresco al volver a la página (crear una entrada de cuarentena de prueba con la API existente usada en la sección 'Cuarentena' de las pruebas y comprobar que aparece al mostrar la página); funciona con `AppBusy`; inglés; diálogo eliminado; «Abrir cuarentena» de Ajustes navega a `quarantine`.

### Task 4: Página IOC

**Files:** Create `src\IocPage.cs`; Delete `src\IocDialog.cs`; Modify `src\MainForm.cs` (entrada, tarjeta «Buscar IOCs»), `lang\en.json`, capturas; Test.

- Contenido de `IocDialog` en tarjetas (importar/gestionar indicadores, buscar, resultados). La búsqueda usa `RunAction` y es cancelable como hoy. Con `AppBusy` (por otra operación) las acciones se deshabilitan con aviso.
- [ ] Tests: con `AppBusy` deshabilitado + aviso; inglés; diálogo eliminado; la tarjeta del Panel navega a `ioc`.

### Task 5: Página Auditoría

**Files:** Create `src\AuditPage.cs`; Delete `src\AuditDialog.cs`; Modify `src\MainForm.cs` (entrada, tarjeta «Abrir auditoría»), `lang\en.json`, capturas; Test.

- Carpeta + Examinar, usuario, Lectura/Escritura/Ejecución, Activar/Desactivar auditoría, Aplicar a carpeta, Leer eventos ahora y la lista de eventos (que hoy ocupa el hueco vacío) en tarjetas. Operaciones con `RunAction`; aviso sin permisos de administrador como hoy.
- [ ] Tests: `AppBusy` deshabilita + aviso; inglés; diálogo eliminado; tarjeta del Panel navega a `audit`.

### Task 6: Páginas Historial y Acerca de

**Files:** Create `src\HistoryPage.cs`, `src\AboutPage.cs`; Modify `src\FeatureDialogs.cs` (quitar `HistoryDialog`, mantener `TextReportDialog`), `src\MainForm.cs` (quitar `ShowAbout`/`AddAboutLink` y `ShowHistory` como ventana; enlace «Historial de amenazas» del Panel y aviso de amenaza navegan a `history`), `lang\en.json`, capturas; Test.

- Historial: misma lista y acciones que `HistoryDialog`, refresco en `OnPageShown`, funciona con `AppBusy`.
- Acerca de: contenido de la ventana actual (versión, enlaces, licencias/créditos) en tarjetas.
- [ ] Tests: ambas páginas existen y se seleccionan; refresco de historial al volver; inglés; `ClamGuard.HistoryDialog` ya no existe.

### Task 7: Capturas, documentación y prueba en el equipo

- `tools\ui-shots.ps1` genera también las páginas nuevas (es/en, 100 % y DPI real). Revisarlas y corregir defectos visuales.
- README.md y README.en.md: describir todas las secciones como páginas del menú lateral.
- Verificación completa (`build.ps1 -Test`, `tools\test.ps1`, `build.ps1`), commit, y prueba en el equipo del usuario (el usuario sale de ClamGuard desde la bandeja; se lanza `dist\ClamGuard.exe`; captura de pantalla de cada página).
