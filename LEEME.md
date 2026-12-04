# SENTINEL 3.1

Agente de pentesting, OSINT, cripto y post-explotación.

## Despliegue

1. Sube todos los archivos a la raíz de un repo privado.
2. Render → New + → Blueprint → elige el repo → Apply.
3. Rellena: `SENTINEL_USER`, `SENTINEL_PASS` (20+ caracteres),
   `SENTINEL_SCOPE` (tus dominios, separados por coma) y `SENTINEL_API_KEY`.
4. Espera el build (5-8 min la primera vez: descarga ~200 MB de binarios).

## Importante

- O los dos (`USER` y `PASS`), o ninguno. Con uno solo queda abierto a Internet.
- `SENTINEL_SCOPE` es informativo: no bloquea. `SENTINEL_ALCANCE_ESTRICTO=1`
  lo vuelve a hacer obligatorio.
- El disco está en `/data`. Los volcados van a `/data/dumps`.
- Plan `standard` es el mínimo real: con 512 MB `-p-` y nuclei se quedan sin RAM.
- Para volver a la imagen ligera: `dockerfilePath: ./Dockerfile.minimo`.
