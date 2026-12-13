# Configura el envío de avisos de Observatorio por correo.
# Ejecútalo tú en una ventana de PowerShell (pide datos por teclado):
#   powershell -ExecutionPolicy Bypass -File "Configurar-Correo.ps1"
# La contraseña se guarda cifrada con DPAPI en data\smtp-password.dpapi: solo tu usuario de
# Windows en este equipo puede descifrarla. No se escribe en config.local.json ni en Git.
$ErrorActionPreference = 'Stop'
$configFile = Join-Path $PSScriptRoot 'config.local.json'
$secretFile = Join-Path $PSScriptRoot 'data\smtp-password.dpapi'
$config = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json

Write-Host 'Configuración del correo de avisos de Observatorio' -ForegroundColor Cyan
$smtpHost = Read-Host 'Servidor SMTP (por ejemplo smtp.dominio.com)'
$security = Read-Host 'Seguridad: escribe "starttls" (puerto 587) o "tls" (puerto 465) [starttls]'
if (-not $security) { $security = 'starttls' }
if ($security -notin @('starttls', 'tls')) { throw 'Seguridad no válida.' }
$defaultPort = if ($security -eq 'tls') { 465 } else { 587 }
$portText = Read-Host "Puerto [$defaultPort]"
$port = if ($portText) { [int]$portText } else { $defaultPort }
$user = Read-Host 'Usuario SMTP (vacío si no requiere autenticación)'
$from = Read-Host 'Dirección remitente'
$to = @((Read-Host 'Destinatarios, separados por comas') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$minimum = Read-Host 'Prioridad mínima para avisar: crítica, alta o media [alta]'
if (-not $minimum) { $minimum = 'alta' }

if ($user) {
  $password = Read-Host 'Contraseña SMTP' -AsSecureString
  New-Item -ItemType Directory -Force -Path (Split-Path $secretFile) | Out-Null
  $password | ConvertFrom-SecureString | Set-Content -LiteralPath $secretFile -Encoding ascii
}

$notifications = [ordered]@{
  windows     = $true
  minPriority = $minimum
  email       = [ordered]@{ enabled = $true; host = $smtpHost; port = $port; security = $security; user = $user; from = $from; to = $to }
}
$config | Add-Member -NotePropertyName notifications -NotePropertyValue $notifications -Force
[IO.File]::WriteAllText($configFile, ($config | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
Write-Host 'Guardado. Reinicia Observatorio y usa "Enviar aviso de prueba" en Prioridades para comprobarlo.' -ForegroundColor Green
