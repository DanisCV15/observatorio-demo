# Observatorio (demo pública)

> **Demo con datos ficticios.** Es el código de Observatorio, el panel de gestión de vulnerabilidades
> que uso en producción, preparado para enseñarlo: el inventario, los servidores, las IP (rangos de
> documentación RFC 5737) y los clientes que aparecen son inventados. La configuración y los datos
> reales no forman parte de este repositorio.

Observatorio es un panel local que cruza los avisos de seguridad oficiales y las noticias con el
software instalado en tus servidores Linux. Antes de avisar, confirma cada hallazgo en el propio
servidor con consultas fijas de solo lectura, así que lo que aparece «a actuar» está comprobado.

- **Prioridades por casos.** Cada problema (un producto y sus CVE) reúne los avisos de OSV
  (Debian, Ubuntu, AlmaLinux), el catálogo CISA KEV de fallos explotados, la probabilidad EPSS,
  la gravedad CVSS 3.x y 4.0 y las noticias que hablan de él.
- **Confirmación en el servidor.** Un script fijo, protegido con huella SHA256, compara la
  versión instalada con `rpm`/`dpkg`, lee el registro de cambios y KernelCare. Nunca modifica
  nada ni usa `sudo`.
- **Todo en local.** Los avisos se descargan y se comparan en tu equipo: el inventario no sale
  de él. Sin dependencias npm en la app.
- **Consultas con IA.** Un caso se puede enviar a Codex para contrastarlo con fuentes primarias;
  los servidores van anonimizados.

## Capturas

Hechas con [`e2e/capturas.cjs`](e2e/capturas.cjs) sobre el inventario de ejemplo y datos
ficticios.

![Prioridades: recuento por prioridad, confirmación en los servidores y pestañas por estado](docs/capturas/prioridades.png)

![Ficha de un caso desplegada: servidores afectados, paquetes, versión corregida y acción propuesta](docs/capturas/prioridades-ficha.png)

![Consultas con IA con una consulta en curso marcada como «Pensando» en el menú](docs/capturas/consultas-ia.png)

| | |
| --- | --- |
| ![Vista general](docs/capturas/vista-general.png) | ![Servidores](docs/capturas/servidores.png) |
| ![Fuentes de noticias](docs/capturas/fuentes.png) | ![Informes](docs/capturas/informes.png) |

## Inicio rápido

Requiere **Node.js 22 o posterior**.

```sh
git clone https://github.com/DanisCV15/observatorio-demo.git
cd observatorio
node preview.cjs
```

Abre [127.0.0.1:8765](http://127.0.0.1:8765). Sin configuración arranca con el inventario de
ejemplo (`inventory.example.js`), sin servidores autorizados y sin avisos por correo.

Para usarlo con tus servidores:

1. Copia `config.example.json` como `config.local.json` y rellénalo (servidores autorizados,
   usuario SSH de solo lectura, criticidad, avisos). La validación es estricta: los booleanos
   van sin comillas y las exclusiones de red en notación CIDR.
2. Coloca tu inventario en `data/inventory.js` (fuera de Git).
3. Registra las huellas de las consultas fijas con `Actualizar-Huellas.ps1`.
4. Para las consultas con IA, copia `chat-config.example.json` como `chat-config.json`.

## Modo servidor

Además de en un equipo local, Observatorio puede ejecutarse como servicio systemd en un servidor Linux de la red interna, con HTTPS propio, acceso por contraseña y actualización con vuelta atrás. La guía de instalación está en [docs/Despliegue-Plesk.md](docs/Despliegue-Plesk.md).

## Pruebas

```sh
npm test                 # 26 baterías con datos sintéticos, sin red ni SSH
cd e2e && npm ci --ignore-scripts && cd ..
node e2e/run.cjs         # interfaz en Microsoft Edge (playwright-core)
node e2e/capturas.cjs    # regenera las capturas de este README
```

## Documentación

- [LEEME.md](LEEME.md): funcionamiento completo y novedades.
- [docs/decisions/](docs/decisions/): por qué se tomó cada decisión de diseño.
- [docs/Contrato-casos.md](docs/Contrato-casos.md): formato de `/api/casos`.
- [docs/Endurecer-cuenta-inventario.md](docs/Endurecer-cuenta-inventario.md): cuenta de
  inventario de solo lectura en los servidores.
