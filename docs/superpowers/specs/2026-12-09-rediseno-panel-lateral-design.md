# Rediseño de la interfaz: una ventana con panel lateral

Fecha: 2026-12-09 · Rama base: `main` (f6d8cdf)

## Intención

El usuario quiere que ClamGuard tenga un aspecto más bonito y profesional, al
estilo de Bitdefender: **una sola ventana con un menú lateral y contenido en
tarjetas**. Hoy la ventana principal ya usa tarjetas, pero el resto
(Configuración, Cortafuegos, Cuarentena, IOC, Auditoría, Historial…) son
ventanas aparte con pestañas grises de Windows, controles sueltos, huecos
vacíos y el icono genérico de Windows. Parecen de otro programa.

## Objetivos

- Una ventana principal con **panel lateral fijo a la izquierda** y un área de
  contenido a la derecha donde se muestran **páginas**.
- Cada ventana secundaria actual pasa a ser una página de esa ventana.
- Un lenguaje visual único en todo el programa: la paleta de `Theme`, tarjetas
  (`CardPanel`), botones (`RoundedButton`), iconos Segoe MDL2.
- Las pestañas grises desaparecen: Configuración y Cortafuegos organizan su
  contenido en secciones dentro de la página.
- Los diálogos que siguen siendo emergentes adoptan el mismo estilo y el icono
  de ClamGuard.

## No objetivos

- No se cambia la lógica: análisis, residente, cortafuegos, cuarentena, ajustes,
  actualizaciones, etc. se comportan igual. Solo cambia dónde y cómo se
  presentan.
- No se cambia de tecnología: sigue siendo Windows Forms en .NET Framework 4.8,
  compilado con `csc.exe` y sin dependencias nuevas.
- No hay modo oscuro (se mantiene el tema claro actual).
- No se tocan la optimización de memoria ni la vigilancia de memoria (aparcadas).

## Anti-objetivos (sería un fracaso aunque funcione)

- Perder alguna función o ajuste que hoy existe, o que un ajuste deje de
  guardarse o de aplicarse al residente.
- Textos que dejan de traducirse al inglés.
- Una interfaz que se ve mal con escalado de pantalla al 125 % o 150 %, o con
  textos en inglés (más largos).
- Que la ventana se vuelva lenta al cambiar de página.

## Restricciones

- Windows Forms, `AutoScaleMode.Dpi` y `dpiAware` del manifiesto: todo el
  diseño debe aguantar 100 %, 125 % y 150 %.
- **Traducción**: `L10n` traduce por texto original en español
  (`lang/en.json` con pares `"español": "inglés"`). Todo texto nuevo o cambiado
  necesita su entrada en `lang/en.json`.
- `build.ps1` compila todos los `src\*.cs`: los archivos nuevos van en `src\`.
- `tools\test.ps1` debe seguir pasando (ya carga `Theme` y comprueba glifos).
- La ventana se oculta en la bandeja al cerrarla; la bandeja, el menú
  contextual «Analizar con ClamGuard» y `GuiChannel` (mostrar ventana, recibir
  ruta a analizar) deben seguir funcionando.
- Durante una operación en curso (`_busy`), hoy no se pueden abrir algunas
  ventanas. Con páginas, la navegación sigue permitida, pero las acciones que
  hoy bloquea `_busy` siguen bloqueadas.

## Enfoques considerados

- **A. Una sola ventana con panel lateral y páginas** (elegido). Es lo que pide
  el usuario (referencia Bitdefender). Es el trabajo más grande: reorganiza
  `MainForm` y convierte cada diálogo en página.
- **B. Ventanas separadas rediseñadas una a una.** Menos trabajo y riesgo, pero
  se siguen abriendo y cerrando ventanas; no se parece a la referencia.
- **C. B primero y luego A.** Rediseña dos veces lo mismo; no compensa.

El usuario eligió **A**, hecho por fases.

## Diseño

### Estructura de la ventana

```
┌──────────────┬──────────────────────────────────────────┐
│ [escudo]     │  Título de la página                     │
│ ClamGuard    │  Subtítulo / estado                      │
│              │  ┌─────────────┐ ┌─────────────┐          │
│ Panel        │  │ Tarjeta     │ │ Tarjeta     │          │
│ Análisis     │  └─────────────┘ └─────────────┘          │
│ Protección   │  ┌──────────────────────────────┐        │
│ Cortafuegos  │  │ Tarjeta ancha                │        │
│ Cuarentena   │  └──────────────────────────────┘        │
│ IOC          │                                          │
│ Auditoría    │                                          │
│ Historial    │                                          │
│ ───────────  │                                          │
│ Ajustes      │                                          │
│ Acerca de    │                                          │
└──────────────┴──────────────────────────────────────────┘
```

- **Panel lateral**: ancho fijo (~220 px a 100 %), fondo blanco con borde
  derecho, logo y nombre arriba. Cada entrada: icono + texto; la activa con
  fondo `AccentSoft`, barra de acento a la izquierda y texto en `Accent`.
  Hover suave. Las entradas inferiores (Ajustes, Acerca de) separadas por una
  línea.
- **Área de contenido**: fondo `Background`, cabecera de página (título grande
  y subtítulo), y debajo tarjetas. Si no cabe, desplazamiento vertical en el
  área de contenido (nunca en la página entera con el menú).
- **Actividad**: la consola de actividad y la barra de progreso de la página
  actual siguen visibles en **Panel** y **Análisis**. Una operación en curso se
  ve también desde otras páginas mediante un indicador compacto al pie del
  panel lateral (texto corto + progreso).

### Páginas

| Página | Contenido de origen |
|---|---|
| Panel | Lo que hoy es la ventana principal: aviso de firmas, estado general, tarjetas de análisis, residente, firmas, accesos rápidos, actividad. |
| Análisis | Análisis rápido, elegir carpeta, analizar memoria, autodiagnóstico, progreso y actividad. |
| Protección | Residente (iniciar/detener, carpetas vigiladas), anti-ransomware, USB, análisis programado. |
| Cortafuegos | `FirewallDialog`: modo, programas y puertos como secciones en tarjetas. |
| Cuarentena | `QuarantineDialog`: lista y acciones. |
| IOC | `IocDialog`. |
| Auditoría | `AuditDialog`. |
| Historial | `HistoryDialog`. |
| Ajustes | `SettingsDialog`: General, Carpetas, Mantenimiento y Protección avanzada como secciones en tarjetas. Incluye «Actualizaciones» y «Desinstalar». |
| Acerca de | Contenido de la ventana «Acerca de». |

*Decisión del diseño:* los ajustes **solo se editan en Ajustes**. La página
Protección muestra estado y acciones inmediatas (iniciar/detener el residente,
anti-ransomware activo o no, análisis programado sí/no y cuándo) y enlaces
«Configurar…» que llevan a la sección correspondiente de Ajustes. Así hay una
única copia de cambios sin guardar.

### Ajustes: guardar

`SettingsDialog` guarda hoy con Aceptar/Cancelar. En la página **Ajustes**:
barra inferior fija con «Guardar cambios» y «Descartar», visible solo cuando hay
cambios sin guardar. Al guardar se hace exactamente lo que hoy hace
`ShowSettings` tras `DialogResult.OK` (recargar `_settings`, registrar el
mensaje, `RefreshStatusAsync`). Al salir de la página con cambios sin guardar,
se pregunta si guardar, descartar o quedarse. `RequestUninstall` se mantiene
(lleva al flujo de desinstalación).

**Dónde se pregunta** (*decisión del diseño*): la comprobación de cambios sin
guardar está centralizada en `MainForm`, no en el menú. Pasan por ella: cambiar
de página desde el menú, cualquier navegación programática (bandeja,
`GuiChannel`, menú contextual «Analizar con ClamGuard», enlaces «Configurar…»),
ocultar la ventana a la bandeja y empezar la desinstalación. Para peticiones
externas (análisis desde el Explorador o programado) no se pregunta: los
cambios se conservan sin guardar en la página Ajustes y la operación sigue.

### Operaciones en curso (`_busy`)

*Decisión del diseño:* todas las páginas se pueden visitar siempre. La clase
base de página recibe el estado «ocupado» de `MainForm` y cada página
deshabilita las acciones que hoy no se permiten durante una operación
(guardar ajustes, aplicar modo del cortafuegos, buscar IOC, auditoría…),
mostrando un aviso breve «Hay una operación en curso». En Ajustes se puede
seguir editando, pero «Guardar» queda deshabilitado hasta que termine. Cuarentena
e Historial se comportan como hoy (funcionan durante una operación).

### Reinicio tras actualizar

`RestartAfterUpdate` hoy espera mientras haya ventanas abiertas
(`Application.OpenForms.Count > 1`). *Decisión del diseño:* además debe esperar
mientras alguna página diga que no es seguro reiniciar: Ajustes con cambios sin
guardar, o una página con una acción en curso (aplicar cortafuegos, auditoría…).

### Diálogos que siguen siendo emergentes

`ThreatDialog`, `InstallDialog`, `UninstallDialog`, `DataFolderDialog`,
`AllowListDialog`, `TextReportDialog` y los `Msg.Show`: siguen siendo ventanas
modales, con el estilo nuevo (tarjeta, botones `RoundedButton`, icono de
ClamGuard en la barra de título).

### Piezas comunes nuevas (en `src\`)

- `NavSidebar`: panel lateral con entradas (icono, texto, seleccionada, hover).
- `PageHost` / clase base de página (`UserControl`) con título, subtítulo,
  ciclo de vida `OnShown`/`OnHidden` (para refrescar datos al entrar y detener
  temporizadores al salir) y aviso de «cambios sin guardar».
- Controles de formulario con estilo: interruptor (toggle) para opciones sí/no
  en lugar de casillas, fila de ajuste (título + descripción + control a la
  derecha), sección con título dentro de una tarjeta, campo de texto y
  desplegable con borde redondeado, lista con estilo (cabeceras y filas
  aireadas) para cuarentena, historial, programas y puertos.

### Fases (cada una se entrega compilada y funcionando)

1. **Base + Panel + Ajustes**: `NavSidebar`, `PageHost`, controles de
   formulario; la ventana principal pasa a panel lateral; Panel (contenido
   actual) y Ajustes como páginas. Cortafuegos, Cuarentena, IOC, Auditoría,
   Historial y Acerca de están en el menú y abren todavía sus ventanas
   actuales. *Decisión del diseño:* Análisis y Protección **no aparecen** en el
   menú hasta la fase 3; mientras, su contenido sigue en Panel como hoy.
2. **Cortafuegos y Cuarentena** como páginas.
3. **El resto**: Análisis, Protección, IOC, Auditoría, Historial, Acerca de y
   el estilo de los diálogos emergentes.

Al final de cada fase: compilar, pasar `tools\test.ps1`, capturas a 100 % y
150 % en español e inglés, y que el usuario lo vea en su equipo.

## Lo que queda a criterio del constructor

- Tamaños exactos, márgenes, radios e iconos concretos dentro de la paleta de
  `Theme`.
- Cómo dividir `MainForm.cs` (≈109 KB) en archivos de páginas.
- Si una página se crea al arrancar o la primera vez que se visita (preferible
  la segunda para no ralentizar el arranque).
