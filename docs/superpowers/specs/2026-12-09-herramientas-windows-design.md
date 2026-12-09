# Página «Herramientas»: limpieza y reparación de Windows — Diseño

## Intención

El usuario quiere tener a mano, dentro de ClamGuard, las utilidades de Windows que se usan para limpiar el equipo y comprobar errores: borrar temporales, `sfc /scannow`, etc. Así no hace falta abrir una consola ni recordar los comandos. Debe ser una página más del menú lateral, con el mismo estilo que las del rediseño (tarjeta de resumen, tarjetas por tema, botones redondeados) y en español e inglés.

## Objetivos

- Entrada «Herramientas» en el menú lateral, entre «Historial» y la separación de «Ajustes», con su propio icono.
- Cada herramienta se ejecuta dentro de ClamGuard: su tarjeta muestra el botón, el progreso mientras trabaja y el resultado al terminar, en palabras claras.
- La limpieza primero analiza y enseña cuánto ocupa cada categoría. El usuario marca qué borrar y después se borra.
- Lo que tarda mucho (SFC, DISM) se puede cancelar.

## Versión de ClamGuard

Por petición del usuario («lo pasas a la versión 1.3»), esta página y el rediseño con menú lateral salen juntos como **ClamGuard 1.3.0**. Hay que cambiar `AppPaths.ProductVersion` de `"1.2.0"` a `"1.3.0"`; AssemblyInfo la toma de ahí. También hay que actualizar las menciones de versión en el README (es/en), si las hay. No se crea etiqueta ni versión en GitHub sin que el usuario lo pida.

## Herramientas (versión 1)

**Limpieza** (tarjeta «Liberar espacio»): botón «Analizar», lista de categorías con casilla y tamaño, y «Limpiar seleccionado».
- Temporales de Windows (`%WINDIR%\Temp`).
- Temporales de los usuarios (`%LOCALAPPDATA%\Temp` del usuario actual y de los demás perfiles, porque ClamGuard corre como administrador).
- Papelera de reciclaje (SHEmptyRecycleBin, sin el diálogo de confirmación de Windows).
- Caché de Windows Update (`%WINDIR%\SoftwareDistribution\Download`): se detiene el servicio `wuauserv` mientras se borra y se vuelve a arrancar si estaba en marcha.
- Miniaturas (`thumbcache_*.db` del usuario actual).
- Informes de errores de Windows (`%ProgramData%\Microsoft\Windows\WER\ReportArchive` y `ReportQueue`).
- Prefetch no entra: borrarlo empeora el arranque.

Al terminar se indica el espacio liberado y cuántos archivos no se pudieron borrar porque estaban en uso. Esos archivos se saltan en silencio, sin error.

**Reparación de Windows** (tarjeta con dos herramientas):
- «Comprobar archivos del sistema» (`sfc /scannow`): barra de porcentaje leída de su salida. Al terminar dice si no encontró problemas, si encontró y reparó, o si encontró y no pudo reparar (en ese caso sugiere ejecutar DISM y repetir SFC).
- «Reparar la imagen de Windows» (`DISM /Online /Cleanup-Image /RestoreHealth`): porcentaje leído de su salida y resultado.

**Disco** (tarjeta):
- «Comprobar errores del disco» (`chkdsk C: /scan`): comprobación en línea, de solo lectura, sin reiniciar. Si encuentra errores, ofrece «Reparar al reiniciar», que programa la reparación para el próximo arranque y lo avisa claramente. El usuario elige la unidad entre las unidades fijas NTFS.
- «Optimizar unidad» (`defrag <unidad> /O`): Windows elige desfragmentar (HDD) o TRIM (SSD). Se muestra qué tipo de unidad es.

**Red** (tarjeta):
- «Vaciar caché DNS» (`ipconfig /flushdns`).
- «Restablecer Winsock» (`netsh winsock reset`): avisa antes de que hace falta reiniciar.

**Tarjeta de resumen** arriba: «Herramientas de Windows», con un detalle como «Última limpieza: hace 3 días · 1,2 GB liberados» y una etiqueta de estado (neutra «Listo», azul «Trabajando…» mientras una herramienta corre).

## Comportamiento

- **Una herramienta a la vez.** Mientras una corre, los botones de las demás se desactivan y la tarjeta activa muestra el progreso y «Cancelar» cuando sea posible.
- **No bloquea el antivirus.** Las herramientas no marcan la aplicación como ocupada: se puede analizar mientras corre SFC. Durante un análisis (AppBusy) las herramientas sí se pueden usar, salvo la limpieza: no se borra mientras se analiza, para no tocar archivos que el análisis tiene abiertos. Aparece el aviso «Hay una operación en curso».
- **Cancelar.** SFC, DISM, chkdsk y defrag se pueden cancelar (se termina su proceso; Windows lo admite sin daños). La limpieza se puede detener entre archivos. Vaciar DNS y restablecer Winsock son instantáneos.
- **Salir o reiniciar con una herramienta en marcha.** Cuenta como acción de página. Con el residente activo, la X oculta la ventana y la herramienta sigue. «Salir» pregunta y cancela las herramientas cancelables. La reinstalación automática por actualización espera (SafeToRestart).
- **Resultados guardados.** El último resultado de cada herramienta (fecha y resumen) se guarda en los datos de ClamGuard y se muestra en su tarjeta al volver.
- **Salida de consola codificada.** SFC escribe en UTF-16 y los demás en la página de códigos OEM. Se leen con la codificación correcta y el resultado se decide por el código de salida y por patrones conocidos, no por frases traducidas de Windows. Si no se puede interpretar, se muestra «Terminó con código N» y la salida completa en un detalle desplegable.

## Decisiones tomadas tras la revisión del diseño (decisión del diseñador)

- **Limpieza frente a los análisis.** Mientras borra, la limpieza marca la aplicación como ocupada con `RunAction`, así que no empiezan análisis manuales ni programados. La limpieza dura poco. La protección residente no se puede detener: los archivos que tenga abiertos cuentan como «en uso» y se saltan. SFC, DISM, chkdsk y defrag no marcan la aplicación como ocupada.
- **Datos de ClamGuard.** La limpieza nunca toca nada que esté bajo `AppPaths.DataRoot` ni ningún archivo o carpeta cuyo nombre empiece por «ClamGuard» (descargas de actualización, temporales del motor). Hay una prueba que lo comprueba.
- **«Reparar al reiniciar».** Se hace con `fsutil dirty set <unidad>:`, que no es interactivo; Windows ejecuta la reparación (autochk) en el siguiente arranque. Antes se confirma con un aviso claro. ClamGuard no ofrece deshacerlo. Si `fsutil` falla, se muestra el error.
- **Interpretar chkdsk de forma conservadora.** La reparación solo se ofrece cuando el resultado es inequívoco: un código de salida que indica errores sin corregir o una reparación sin conexión necesaria, o el texto de la salida que indica que hay que reparar. En cualquier otro caso se muestra el resultado tal cual.
- **Unidades.** chkdsk usa unidades fijas NTFS. La optimización usa unidades fijas: si una unidad no se admite, defrag lo dice y se muestra.
- **SFC o DISM ya en marcha en otro proceso.** Si la salida o el código indican que hay otra reparación en curso, se muestra «Ya hay otra reparación de Windows en marcha. Espera a que termine.». En los demás casos, el fallo genérico con su detalle.
- **Permisos.** ClamGuard siempre se ejecuta como administrador (manifiesto requireAdministrator), así que no hace falta un modo sin permisos. Las pruebas no ejecutan las herramientas reales.

## Fuera de alcance

- Limpieza de navegadores (cachés, cookies, historial): hay riesgo de perder sesiones y contraseñas.
- Limpieza del registro.
- Desinstalador de programas, gestión del inicio de Windows y puntos de restauración. Podrían venir en una versión 2.
- Programar herramientas automáticas.

## Anti-objetivos

- Borrar algo del usuario fuera de las rutas listadas, o seguir enlaces o uniones (junctions) fuera de ellas.
- Que una herramienta deje Windows a medias por culpa de ClamGuard. Por eso solo se cancela lo que Windows admite cancelar, y la caché de Update se borra con su servicio detenido.
- Mensajes técnicos crudos como resultado principal.

## Enfoques considerados

- **A. Dentro de ClamGuard (elegido por el usuario):** progreso y resultado en la página, y limpieza con análisis previo.
- **B. Lanzador:** cada botón abre la herramienta de Windows en su consola. Es más simple, pero apenas aporta sobre un acceso directo.

## Restricciones

- Las mismas del rediseño: C# 5 / .NET 4.8, sin dependencias nuevas, `Theme`, `Px()`/DPI, en.json, pruebas en `tools\test.ps1`, `PageBase`/`RegisterPage`, `SummaryCard`/`SectionCard`/`StyledListView`/`RoundedButton`, y mensajes mediante `Ask`.
- Los comandos se ejecutan con `ProcessRunner` (rutas absolutas de System32 y sin `cmd /c`) y con el patrón que ya usa el proyecto para procesos elevados.
- Pruebas sin tocar el sistema real. Los comandos y el borrado pasan por una interfaz que las pruebas sustituyen. La limpieza se prueba sobre carpetas temporales de prueba.

## Lo que decide quien lo construya

La disposición exacta de las tarjetas, los iconos, el formato de tamaños y fechas, cómo se desglosa la limpieza internamente y los patrones exactos para interpretar la salida de cada herramienta.
