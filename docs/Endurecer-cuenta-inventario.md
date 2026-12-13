# Endurecer la cuenta de inventario en los servidores

Observatorio solo envía consultas fijas de lectura y verifica su huella antes de conectar. Esa
protección está en este equipo. Si alguien consiguiera alterar el equipo o la clave, lo que
limita el daño es lo que la cuenta `inventario_ro` puede hacer **en cada servidor**. Estas
medidas las aplica el administrador; Observatorio no modifica servidores.

Aplica y prueba primero en un servidor de baja criticidad. Después, lanza desde Observatorio una
revisión completa de ese servidor para confirmar que la lectura sigue funcionando.

## 1. Comprobar que la cuenta no tiene privilegios

```bash
id inventario_ro                 # no debe pertenecer a wheel, sudo, adm, docker, lxd ni psacln
sudo -l -U inventario_ro         # debe indicar que no puede ejecutar nada con sudo
getent passwd inventario_ro      # shell /bin/bash o /bin/sh; nunca UID 0
```

Si pertenece a `docker` o `lxd`, retírala: ambos grupos equivalen a root.

## 2. Restringir la clave en authorized_keys

En `~inventario_ro/.ssh/authorized_keys`, antepón opciones a la clave de Observatorio
(una sola línea):

```text
from="IP_PUBLICA_DE_LA_OFICINA",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty,no-user-rc ssh-ed25519 AAAA... observatorio
```

- `from=` limita el uso de la clave a la IP de salida de la oficina. Si cambia la IP, la lectura
  fallará con error de autenticación (se verá en Histórico → Búsquedas y resultados).
- `no-pty` y la ausencia de reenvíos impiden usar la cuenta como túnel o para una sesión interactiva.

Después protege el archivo para que la propia cuenta no pueda cambiarlo:

```bash
chown root:root ~inventario_ro/.ssh ~inventario_ro/.ssh/authorized_keys
chmod 755 ~inventario_ro/.ssh && chmod 644 ~inventario_ro/.ssh/authorized_keys
```

En `/etc/ssh/sshd_config` debe estar `StrictModes yes` (es el valor por defecto) y conviene un
bloque `Match User inventario_ro` con `AllowTcpForwarding no`, `X11Forwarding no` y
`PermitTTY no`. Recarga con `sshd -t && systemctl reload sshd`.

## 3. DemoBD: pasar de contraseña a clave

DemoBD es el único servidor al que Observatorio entra con la «contraseña general» de
`credenciales.txt`. Pasos:

1. En este equipo, genera una clave solo para DemoBD:
   `ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\observatorio_ejemplo" -C observatorio-ejemplo`
2. El administrador añade la clave pública a `~inventario_ro/.ssh/authorized_keys` de DemoBD
   con las restricciones del punto 2.
3. En `credenciales.txt`, en el bloque `Host DemoBD`, añade
   `IdentityFile %USERPROFILE%\.ssh\observatorio_ejemplo`.
4. En `config.local.json`, borra la entrada `DemoBD` de `passwordHosts`.
5. Lanza una revisión completa de DemoBD y comprueba que termina bien.
6. Cuando funcione, el administrador desactiva la contraseña de la cuenta
   (`passwd -l inventario_ro`) y, si nadie más la usa, cambia la «contraseña general».

## 4. (Opcional, más adelante) Forzar solo las consultas aprobadas

`ForceCommand` con un script que compare la huella del comando recibido con una lista aprobada
cerraría la cuenta a cualquier otra orden. Requiere generar esa lista desde Observatorio
(`verify-readonly.ps1 -DryRun` ya calcula la huella de cada consulta) y probarlo en un servidor
real antes de extenderlo. Pídelo cuando quieras abordarlo.
