# Mejoras de protección, tanda 2 — Diseño

## Intención

La tanda 1 (versión 1.4.0) amplió qué vigila ClamGuard. El hueco que queda lo admite el propio README («no termina procesos en marcha», «no bloquea un archivo antes de que se ejecute»). Cuando el motor detecta malware, el archivo va a cuarentena o se borra, pero si ya se estaba ejecutando **sigue vivo en memoria**. Esta tanda cierra eso con tres piezas, que el usuario eligió:

1. **Cortar el malware en marcha**, siempre automático cuando el motor lo detecta.
2. **Analizar cada programa al arrancar** y cortarlo si es malicioso.
3. **Protección DNS opcional**, a elegir entre Cloudflare (1.1.1.2, bloquea malware), AdGuard DNS (bloquea publicidad, rastreadores y malware) o un servidor propio, como un Pi-hole. Bloquea los dominios dañinos antes de que se descargue nada.

Para quién es: el propio usuario y quien instale su fork. Es un equipo doméstico con Windows 10 o 11 y un solo administrador.

## Objetivos

### 1. Cortar procesos en las detecciones (automático)

- Cuando cualquier vía del motor da «infectado» sobre un archivo, ClamGuard termina **antes de la cuarentena o el borrado** todos los procesos cuya imagen sea ese archivo. Las vías son el análisis manual o programado, la vigilancia en tiempo real (incluidos los USB), la vigilancia del arranque y el análisis al arrancar programas (objetivo 2).
- Si el archivo es una DLL, se terminan además los procesos que la tengan cargada, salvo los protegidos (ver abajo).
- **Orden:** primero cortar, luego la acción de amenaza (cuarentena o borrado, según la política actual). Así desaparece el caso de «no se pudo poner en cuarentena porque el archivo está en uso». Si la cuarentena aún falla por uso, se reintenta una vez tras 2 s.
- **Nunca se corta**, y se anota «no se ha detenido» en el evento:
  - un proceso cuya imagen esté firmada por Microsoft bajo `%WINDIR%`, `%ProgramFiles%\Windows Defender` o `%ProgramData%\Microsoft\Windows Defender\Platform`;
  - ClamGuard, ClamAV (`clamd`, `freshclam`, `clamscan`), procesos críticos del sistema (`csrss`, `wininit`, `winlogon`, `smss`, `lsass`, `services`, `System`, `Registry`) y el propio PID 4;
  - archivos de la lista de permitidos del usuario o excluidos (`IsAllowed`/exclusiones actuales).
- La terminación reutiliza `CulpritFinder.TerminateVerified` (comprueba imagen y hora de inicio antes de cortar, para no matar otro proceso que haya reutilizado el PID). Se amplía para el caso «por detección del motor»: ahí la regla de confianza **no** es `IsTrustedImage`, que deja pasar Program Files firmado, sino la lista de «nunca se corta» de arriba. Una detección del motor sobre un programa firmado de Program Files sí se corta.
- **Detecciones heurísticas y PUA** (`ThreatActions.IsHeuristic`: `Heuristics.*`, `PUA.*`). Pueden ser falsos positivos, así que solo se cortan si el ejecutable **no** tiene una firma Authenticode válida. Si está firmado, se intenta la acción de amenaza sin cortar y el evento lo anota. *(Decisión de diseño de Claude: evita cerrar de golpe un navegador o un editor firmado por un falso positivo.)*
- **Análisis manual desde la interfaz.** Corre en la interfaz, que siempre se ejecuta como administrador, y sus resultados van a `ThreatDialog`. La interfaz corta ella misma con el mismo código (`CulpritFinder`), sin un canal nuevo hacia el servicio:
  - las detecciones firmes se cortan **en cuanto el análisis las encuentra**, aunque luego se cierre el diálogo;
  - las heurísticas y PUA firmadas se cortan solo si el usuario pulsa Cuarentena o Borrar.
  *(Decisión de diseño de Claude.)*
- **Archivo bloqueado por un proceso protegido** (por ejemplo, una DLL inyectada en `explorer` o `svchost`). Si la cuarentena sigue fallando tras el reintento, el archivo se apunta en `pending-quarantine.json` (escritura atómica). El servicio lo reintenta al arrancar, antes de que inicie la sesión, y luego cada 10 min. El evento dice «se pondrá en cuarentena al reiniciar» y la bandeja recomienda reiniciar. Con la política de borrar, se programa además el borrado al reiniciar (`MoveFileEx` con `DELAY_UNTIL_REBOOT`, que ya existe). *(Decisión de diseño de Claude.)*
- El resultado queda en el historial de amenazas: «Proceso detenido (PID n)», «No se ha detenido: protegido» o «No se pudo detener: <motivo>». El globo de amenaza de la bandeja lo menciona («… y se ha detenido el proceso»).

### 2. Analizar programas al arrancar

- El servicio se suscribe a `Win32_ProcessStartTrace` (WMI, espacio `root\cimv2`, consulta de eventos). Por cada proceso nuevo obtiene la ruta de su ejecutable (por PID, con `QueryFullProcessImageName`) y su hora de inicio.
- **Filtro antes de analizar**, para no cargar el equipo:
  - se salta lo firmado por Microsoft bajo `%WINDIR%` (con caché del resultado de firma por ruta, tamaño y fecha);
  - se salta un ejecutable ya analizado y limpio con la misma ruta, tamaño y fecha de modificación (caché en memoria de hasta 5000 entradas, que se vacía cuando cambian las firmas);
  - se salta lo que el usuario tiene permitido o excluido.
- Lo que queda se analiza con `clamd`, con prioridad sobre la cola del residente. Si es malicioso: objetivo 1 (cortar, luego cuarentena o borrado), evento y globo «Programa malicioso detenido: X».
- **Lanzadores:** si el proceso es `powershell`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, `cmd` u otro lanzador de la tanda 1, se analiza su **carga útil**. Se obtiene la línea de comandos del proceso (WMI `Win32_Process.CommandLine`) y se reutiliza el analizador de `StartupEntries` (carga útil de lanzadores). No se corta un lanzador sin carga útil detectada.
- **Límite conocido y aceptado:** el programa llega a ejecutarse durante el tiempo del análisis (normalmente menos de 1–2 s). Esto no sustituye a un controlador del núcleo; el README lo dice.
- Si WMI no responde o la suscripción se cae, se reintenta con espera creciente (30 s, 2 min, 10 min, luego cada 10 min), con un solo aviso en el registro por intento. Nunca tumba el servicio.
- Interruptor en Ajustes «Analizar los programas al arrancarlos», **activado por defecto**, que depende de que la protección residente esté activa.

### 3. Protección DNS (opcional)

- En Ajustes, «Protección DNS», **desactivada por defecto**. Tiene una lista para elegir proveedor (petición del usuario, inspirada en Pi-hole) y una línea que explica qué hace y que se puede desactivar en cualquier momento:

  | Proveedor | Qué bloquea | IPv4 | IPv6 | DoH (Windows 11) |
  |---|---|---|---|---|
  | **Cloudflare** | malware | 1.1.1.2, 1.0.0.2 | 2606:4700:4700::1112, 2606:4700:4700::1002 | `https://security.cloudflare-dns.com/dns-query` |
  | **AdGuard DNS** | publicidad, rastreadores y malware | 94.140.14.14, 94.140.15.15 | 2a10:50c0::ad1:ff, 2a10:50c0::ad2:ff | `https://dns.adguard-dns.com/dns-query` |
  | **Personalizado** | lo que haga ese servidor (por ejemplo un Pi-hole de casa) | 1 o 2 IP que escribe el usuario (validadas) | opcional | no |

  - Cambiar de proveedor con la opción activa vuelve a aplicar la configuración sin rehacer la copia: la copia guardada sigue siendo la de **antes** de ClamGuard.
  - La interfaz avisa de que el bloqueo de publicidad (AdGuard) puede romper alguna web o enlace de oferta, y que se resuelve volviendo a Cloudflare o desactivando la opción.
  - Personalizado: si la IP no responde en la comprobación de salud, no se aplica.
- **Al activarlo**, en cada adaptador de red activo que no sea de VPN ni virtual:
  - se guarda su configuración DNS actual (estática o DHCP) en `dns-backup.json`, dentro de la carpeta de datos, con escritura atómica;
  - se ponen las IPv4 del proveedor y, si el adaptador tiene IPv6 y el proveedor las da, sus IPv6;
  - **Windows 11:** con Cloudflare y AdGuard se registran además sus IP como servidores DoH (plantilla de la tabla), en modo «cifrado preferido». **Windows 10**, o Personalizado: sin cifrado; la interfaz lo indica.
- **Al desactivarlo**, o al desinstalar ClamGuard, se restaura exactamente lo guardado: estático a estático y DHCP a DHCP. Después se vacía la caché DNS.
- Los adaptadores que aparezcan más tarde (otra wifi, un adaptador USB) se configuran cuando el servicio los ve (comprobación cada 5 min y al cambiar la red), y también se guardan antes.
- **Comprobación de salud:** tras aplicar el cambio se resuelve un dominio conocido. Si falla, se restaura todo y se avisa («El DNS elegido no responde en esta red; se ha restaurado el anterior»). No se deja nunca un equipo sin Internet.
- Si el DNS de un adaptador se cambia por fuera mientras la opción está activa (VPN, el usuario), ClamGuard no lo pisa: lo anota una vez y deja ese adaptador como «modificado por otro programa» hasta que se vuelva a activar la opción. **Al desactivar o desinstalar, ese adaptador se deja como está y se descarta su copia**, para no romper la VPN ni deshacer lo que hizo el usuario. *(Decisión de diseño de Claude.)*
- **DoH en Windows 11:** el modo «cifrado preferido» se pone **por adaptador**, solo en los que se protegen, nunca de forma global. Su valor anterior se guarda en la copia y se restaura. Las plantillas DoH que trae Windows (las de Cloudflare 1.1.1.2) no se tocan. Las que añada ClamGuard (las de otros proveedores) se quitan al desactivar. *(Decisión de diseño de Claude.)*
- El estado se ve en Ajustes, con una línea por adaptador: «Protegido», «Protegido (cifrado)», «Modificado por otro programa» o «No disponible».
- **Aviso honesto en la interfaz y el README:** no tiene efecto si el navegador usa su propio DNS seguro ni con una VPN que fuerce el suyo.

## Fuera de alcance

- Bloquear la ejecución antes de que ocurra (necesita un minifiltro o un controlador del núcleo).
- Filtrado DNS propio, listas de bloqueo propias, ejecutar Pi-hole dentro de ClamGuard o la VPN WARP. Pi-hole se usa como servidor externo mediante «Personalizado».
- AMSI y análisis de memoria en tiempo real.
- Autoprotección de ClamGuard frente a malware, y firmas extra de ClamAV (URLhaus, Sanesecurity): son candidatas para la tanda 3.
- Lo aparcado de la tanda 1, salvo que el constructor lo toque de paso: la coincidencia de la cuarentena sin ventana de tiempo, `ToEntry` sin variables de usuario y la búsqueda del nombre de cuenta cada 30 s.

## Anti-objetivos

- Cortar algo legítimo de Windows o de Defender: la lista de «nunca se corta» es obligatoria y se prueba.
- Que el análisis al arrancar haga ir lento el equipo: los filtros y la caché son obligatorios. En un arranque normal de Windows casi todo es de Microsoft y se salta.
- Dejar el equipo sin Internet o con el DNS cambiado tras desinstalar: copia de seguridad, comprobación de salud y restauración obligatorias.
- Cambiar el DNS de una VPN o de un adaptador virtual (Hyper-V, WSL, VirtualBox, VMware, TAP/WireGuard).

## Enfoques considerados

- **Detectar el arranque de programas:**
  - **A1, WMI `Win32_ProcessStartTrace` (elegido):** aviso en menos de 1 s, sin dependencias nuevas, y el proyecto ya usa `System.Management`.
  - A2, ETW del núcleo: más rápido, pero mucho código nativo sin librerías externas.
  - A3, sondeo de la lista de procesos: se le escapa el malware de vida corta.
- **DNS:**
  - **B1, DNS por adaptador con copia y restauración (elegido):** sencillo y reversible. Admite varios proveedores con el mismo mecanismo.
  - B2, un DNS local en el servicio: si falla, el equipo se queda sin Internet, y es mucho más trabajo.
  - B3, archivo `hosts`: bloquea poco y se queda viejo.
- **Cortar en las detecciones:** automático (elegido por el usuario), frente a preguntar antes, que deja vivo el malware hasta que se responde.

## Restricciones

- Las del proyecto:
  - C# 5 / .NET 4.8, sin dependencias nuevas (`System.Management` ya está);
  - texto visible en `lang\en.json`;
  - estilo del rediseño (`Theme`, `Px()`, tarjetas);
  - pruebas en `tools\test.ps1` sin tocar el sistema real: procesos, WMI, adaptadores de red y DNS mediante fuentes y acciones que las pruebas sustituyen.
- El corte de procesos, el análisis al arrancar y el DNS corren en el servicio (SYSTEM). La interfaz solo lee el estado y cambia los ajustes.
- El DNS se cambia con las API de Windows o WMI (`Win32_NetworkAdapterConfiguration.SetDNSServerSearchOrder`, o `netsh` con `Proc` y sin shell). DoH en Windows 11 con `netsh dns add encryption`. El constructor elige y lo justifica.
- La desinstalación restaura el DNS antes de quitar el servicio.

## Lo que decide el constructor

- Si el corte de procesos que tienen cargada una DLL detectada se hace con `EnumProcessModules` o con la Administración de reinicio (`RmGetList`, ya usada en `CulpritFinder`).
- Cómo se detectan los adaptadores VPN o virtuales (tipo de interfaz, descripción, `NetConnectionID`), con prueba.
- Dónde va en Ajustes el estado del DNS por adaptador, siguiendo el estilo de las páginas.
- Si el análisis al arrancar usa la conexión actual a `clamd` o una propia.
