# Impide que las sesiones de Codex (grupo local CodexSandboxUsers) modifiquen el código de
# Observatorio, su configuración y las consultas SSH fijas. Codex puede seguir LEYENDO todo y
# ESCRIBIENDO solo en data\responses, donde deja sus respuestas.
#   Aplicar:  powershell -ExecutionPolicy Bypass -File Proteger-Observatorio.ps1
#   Deshacer: powershell -ExecutionPolicy Bypass -File Proteger-Observatorio.ps1 -Quitar
# No afecta a tu usuario de Windows ni al propio Observatorio.
# Se usa Set-Acl y no icacls: icacls añade SYNCHRONIZE a las denegaciones, y eso también
# impediría a Codex leer los archivos.
param([switch]$Quitar, [string]$Grupo = 'CodexSandboxUsers')
$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'config.local.json') -Raw | ConvertFrom-Json
$protegidos = @($PSScriptRoot, (Join-Path $workspace $config.queryDir))
$respuestas = Join-Path $PSScriptRoot 'data\responses'
New-Item -ItemType Directory -Force -Path $respuestas | Out-Null

try { $identidad = ([Security.Principal.NTAccount]$Grupo).Translate([Security.Principal.SecurityIdentifier]) }
catch { Write-Output "No existe el grupo $Grupo en este equipo: no hay nada que proteger."; exit 0 }

$R = [Security.AccessControl.FileSystemRights]
$escritura = $R::WriteData -bor $R::AppendData -bor $R::WriteExtendedAttributes -bor $R::WriteAttributes -bor
  $R::Delete -bor $R::DeleteSubdirectoriesAndFiles -bor $R::ChangePermissions -bor $R::TakeOwnership
$herencia = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$propagacion = [Security.AccessControl.PropagationFlags]::None

function Set-Regla([string]$ruta, [string]$tipo, $derechos, [bool]$quitar) {
  $acl = Get-Acl -LiteralPath $ruta
  foreach ($regla in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) {
    if ($regla.IdentityReference -eq $identidad -and "$($regla.AccessControlType)" -eq $tipo) { [void]$acl.RemoveAccessRuleSpecific($regla) }
  }
  if (-not $quitar) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identidad, $derechos, $herencia, $propagacion, $tipo))
  }
  Set-Acl -LiteralPath $ruta -AclObject $acl
}

foreach ($ruta in $protegidos) {
  Set-Regla $ruta 'Deny' $escritura $Quitar
  Write-Output ($(if ($Quitar) { 'Sin protección: ' } else { 'Protegido: ' }) + $ruta)
}
# Permiso explícito: prevalece sobre la denegación heredada de la carpeta de la app.
Set-Regla $respuestas 'Allow' $R::Modify $Quitar
Write-Output ($(if ($Quitar) { 'Retirado el permiso explícito en ' } else { 'Escritura permitida solo en ' }) + $respuestas)
