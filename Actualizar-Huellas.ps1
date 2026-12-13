# Recalcula las huellas SHA256 de las consultas SSH fijas y las guarda en config.local.json.
# Ejecútalo SOLO después de revisar a mano un cambio intencionado en las consultas:
# Observatorio se niega a ejecutar una consulta cuya huella no coincide.
$ErrorActionPreference = 'Stop'
$configFile = Join-Path $PSScriptRoot 'config.local.json'
$workspaceDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$config = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
$files = @(
  (Join-Path $workspaceDir (Join-Path $config.queryDir 'consulta-lectura.txt')),
  (Join-Path $workspaceDir (Join-Path $config.queryDir 'complemento-paquetes.txt'))
) + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'lookup-queries') -Filter '*.sh' | ForEach-Object { $_.FullName })
$hashes = [ordered]@{}
foreach ($f in $files) {
  $rel = $f.Substring($workspaceDir.Length + 1).Replace('\', '/')
  $hashes[$rel] = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()
}
$config | Add-Member -NotePropertyName queryHashes -NotePropertyValue $hashes -Force
[IO.File]::WriteAllText($configFile, ($config | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
Write-Output ("Huellas actualizadas: " + $hashes.Count)
