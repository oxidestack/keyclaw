# keyclaw

<!-- languages:begin -->
[English](README.md) · [Русский](README.ru.md) · [中文](README.zh-CN.md) · **Español**
<!-- languages:end -->

[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
[![CI](https://github.com/oxidestack/keyclaw/actions/workflows/ci.yml/badge.svg)](https://github.com/oxidestack/keyclaw/actions/workflows/ci.yml)

Una reimplementación de [Keycloak](https://www.keycloak.org)™ 26.5.3 en Rust. El objetivo es un reemplazo directo
(drop-in): el mismo comportamiento HTTP, el mismo esquema de PostgreSQL y los mismos formatos almacenados, la misma
estructura de la imagen de contenedor, la misma línea de comandos y configuración, de modo que los clientes, las bases
de datos existentes y los despliegues funcionen con keyclaw sin cambios, con un binario nativo en lugar de una JVM.

**Estado: sin terminar.** Es un trabajo en curso, publicado tal como está para que el desarrollo continúe en abierto.
No lo ponga todavía delante de usuarios reales ni guarde en él datos reales. Grandes áreas de Keycloak están
portadas y comprobadas contra el servidor real; otras están incompletas o faltan.
[`docs/divergences.md`](docs/divergences.md) enumera las diferencias conocidas con Keycloak 26.5.3; una fila allí es
trabajo por hacer, nunca una diferencia aceptada.

Lo que existe hoy, contado a partir de este árbol:

- más de 1100 escenarios de oráculo (`tests/scenarios/`) y unos 170 escenarios de proceso (`tests/process/`), cada uno
  grabado de la imagen real de Keycloak 26.5.3 y reproducido contra keyclaw;
- suites de bases de datos para PostgreSQL, MySQL, SQL Server, Oracle y el almacén de archivos H2 integrado, que
  comparan el esquema y las filas almacenadas con las que escribe Keycloak;
- controladores que ejecutan las suites de pruebas propias de Keycloak y la de un cliente de terceros sobre ambas
  imágenes (`upstream-tests/`, `consumer-tests/`);
- una imagen de contenedor construida desde este árbol y comprobada contra la imagen de Keycloak (`make image`).

Cuántas pruebas de las suites upstream pasan no se dice aquí: se mide ejecutándolas, y las cifras cambian con cada
commit.

## Cómo se prueba

El propio Keycloak 26.5.3, la imagen `quay.io/keycloak/keycloak:26.5.3`, es la referencia (el *oráculo*): cuando ella,
la documentación upstream y este repositorio discrepan, el oráculo tiene razón. Todo cambio de comportamiento empieza
preguntando al oráculo.

1. **Escenarios de oráculo** (`tests/scenarios/<name>.json` con `<name>.golden.json`): una secuencia de peticiones
   reproducida contra un servidor iniciado con las opciones del escenario. Las respuestas de referencia se graban de la
   imagen oráculo; se comparan con los nombres, la capitalización y el orden exactos de las cabeceras.
2. **Escenarios de proceso** (`tests/process/`): invocaciones de `kc.sh`, con códigos de salida y semántica de errores.
3. **Suites upstream**: las pruebas propias de Keycloak, sin modificar, sobre el oráculo y sobre keyclaw, comparando
   los resultados por prueba (`upstream-tests/`).
4. **Suites de consumidores**: las pruebas de clientes de terceros, sobre ambas imágenes (`consumer-tests/`).

## Inicio rápido

Clone con los submódulos: `upstream/keycloak` es el código fuente de Keycloak en la etiqueta `26.5.3` (referencia de
solo lectura) y `crates/` contiene las bibliotecas Java portadas.

```sh
git clone --recursive https://github.com/oxidestack/keyclaw.git
cd keyclaw
```

En un clon hecho sin `--recursive`, ejecute una vez `git submodule update --init`.

Necesita: una cadena de herramientas estable y actual de Rust (la CI usa 1.98) y `git`.

```sh
cargo build --release     # el servidor; la edición de Rust es 2024
cargo test                # pruebas unitarias y escenarios de oráculo reproducidos contra keyclaw
```

`cargo test` reproduce las respuestas grabadas y no necesita un contenedor de Keycloak, pero algunos escenarios inician
contenedores auxiliares (un servidor de directorio, una base de datos) y necesitan Docker; `KEYCLOAK_RS_NO_DOCKER=1`
los omite y los nombra. Un escenario, por una subcadena de su nombre:

```sh
KEYCLOAK_RS_SCENARIO=health cargo test --test oracle
```

Para escribir las respuestas reales en un directorio y compararlas con las de referencia, añada
`KEYCLOAK_RS_DUMP=<dir>`.

Con Docker:

```sh
make image                # la imagen de reemplazo, con la etiqueta keycloak-rs:26.5.3
make oracle               # un Keycloak 26.5.3 para explorar a mano (start-dev, admin/admin, :28080)
make record               # volver a grabar las referencias desde el oráculo (lento: un contenedor por escenario)
make upstream-tests UPSTREAM_TARGET=rs TRANCHE=smoke   # un tramo de la suite propia de Keycloak sobre keyclaw
```

Las suites pesadas son lentas e inician muchos contenedores; el proyecto las ejecuta en GitHub Actions con los pull
requests y no en la máquina del desarrollador ([CONTRIBUTING.md](CONTRIBUTING.md)).

El proyecto se renombró de keycloak-rs a keyclaw; el cambio de nombre de la imagen, de las variables `KEYCLOAK_RS_*` y
de la documentación no está terminado, por lo que esos nombres aún aparecen.

## Contribuir y obtener ayuda

[CONTRIBUTING.md](CONTRIBUTING.md) explica cómo compilar, probar y enviar un cambio; los commits se firman
([DCO](https://developercertificate.org/)). Los errores y las ideas van a [issues](https://github.com/oxidestack/keyclaw/issues),
las vulnerabilidades a un informe privado ([SECURITY.md](SECURITY.md)). Todas las personas participantes siguen el
[código de conducta](CODE_OF_CONDUCT.md).

## Licencia

El código se licencia bajo la [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). El material tomado de otras
fuentes conserva su propia licencia y se atribuye en [`NOTICE`](NOTICE).

Keycloak es una marca comercial de The Linux Foundation. keyclaw es un proyecto independiente y no está afiliado ni
respaldado por el proyecto Keycloak ni por The Linux Foundation.
