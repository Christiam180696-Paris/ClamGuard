# RansomSim - simulador de ransomware para pruebas manuales

Programa inofensivo que imita el comportamiento de un ransomware para comprobar la
proteccion anti-ransomware de ClamGuard. No forma parte de `build.ps1` ni del paquete.

## Compilar

```powershell
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:tools\ransomware-sim\RansomSim.exe tools\ransomware-sim\RansomSim.cs
```

No se versiona `RansomSim.exe` (sin firma).

## Uso

```
RansomSim.exe <carpeta>
```

Recorre en orden alfabetico los archivos de `<carpeta>` (sin subcarpetas, incluidos los ocultos),
sobrescribe cada uno con bytes aleatorios manteniendo el handle abierto ~200 ms y lo renombra a
`<nombre>.simlocked`. Si ClamGuard lo mata, es lo esperado.

## Salvaguardas

Sale con codigo 2 sin tocar nada si:

- no se da exactamente un argumento (muestra el uso);
- la ruta completa no contiene un segmento llamado exactamente `ClamGuard-sim` (sin distincion de
  mayusculas; `NotClamGuard-sim-x` se rechaza);
- la carpeta no existe, es la raiz de una unidad, o esta bajo `%WINDIR%` o Program Files;
- el argumento es una ruta UNC o empieza por `\\?\` o `\\.\` (solo se admiten rutas locales normales);
- la carpeta o cualquiera de sus ancestros hasta la raiz es un punto de reanalisis (enlace o union);
- la ruta real, resuelta con `GetFinalPathNameByHandle` (sin enlaces ni nombres 8.3), no supera de nuevo
  todas las comprobaciones anteriores (segmento, raiz de unidad, `%WINDIR%`, Program Files), o no se
  puede resolver.

Ademas: nunca entra en subcarpetas, omite los archivos que son puntos de reanalisis o tienen mas de un
enlace duro, y se detiene a
los 60 s o a los 200 archivos. Imprime cada archivo procesado y un resumen final.

## Procedimiento de prueba manual

1. **Instalar la compilacion nueva.** `.\build.ps1`; parar `ClamGuardResident`; copiar
   `dist\ClamGuard.exe` a `C:\Program Files\ClamGuard\`; arrancar el servicio. En `resident.log`
   deben aparecer las trampas creadas y `Protección al acceder activa`.
2. **Prueba positiva.** Crear `%USERPROFILE%\Downloads\ClamGuard-sim\` con 30 archivos `.docx` de
   prueba. Anadir esa carpeta a las carpetas vigiladas en Ajustes y esperar a que aparezcan sus
   trampas. Copiar `RansomSim.exe` a Descargas y ejecutarlo sobre esa carpeta. Se espera:
   - el proceso termina cortado en unos segundos (`resident.log` muestra "Ransomware detenido");
   - `RansomSim.exe` queda en cuarentena con `Heuristics.ClamGuard.Ransomware.Canary`;
   - la amenaza aparece en el historial y en el globo de la bandeja;
   - quedan archivos sin cifrar.
3. **Pruebas negativas.**
   - Borrar una trampa desde el Explorador (a la Papelera): sin alarma y se recrea (unos 10 s despues).
   - Borrar una trampa con Mayus+Supr: igual.
   - Borrar una trampa y, en los 10 s siguientes, modificar 5 archivos distintos de esa carpeta: aviso.
   - Cambiar "Detectar PUA" en Ajustes: `resident.log` muestra "La configuración del motor cambió; se reinicia clamd.".
   - Una hora de uso normal con OneDrive sincronizando: sin alarmas.
4. **Limpieza.** Quitar `ClamGuard-sim` de las carpetas vigiladas y borrarla. Restaurar el
   ejecutable de la cuarentena solo si se quiere repetir.
