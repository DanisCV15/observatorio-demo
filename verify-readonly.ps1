param([Parameter(Mandatory=$true)][string]$Alias,[ValidateSet('full','partial','specific','confirm')][string]$Mode='full',[string]$Profiles='',[string]$Lookup='',[string]$DataFile='',[switch]$DryRun)
$ErrorActionPreference='Stop'
$workspaceDir=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
# Configuración local (no se sube a Git): servidores autorizados, rutas, huellas de las consultas.
$config=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'config.local.json') -Raw | ConvertFrom-Json
$sshUser=[string]$config.sshUser
if(-not $sshUser){throw 'Falta sshUser en config.local.json.'}
$baseline=Get-Content -LiteralPath (Join-Path $workspaceDir $config.inventoryBaseline) -Raw | ConvertFrom-Json
$approved=@($config.approvedHosts)
$asset=@($baseline.assets | Where-Object { $_.alias -ceq $Alias })
if($asset.Count -ne 1 -or $approved -notcontains $asset[0].ip){throw 'Destino fuera de los remotos autorizados.'}
$asset=$asset[0]
$credentialFile=Join-Path $workspaceDir $config.credentialsFile
# Lee una consulta fija solo si su huella SHA256 coincide con la registrada en la configuración.
function Read-ApprovedQuery([string]$fullPath){
 $rel=$fullPath.Substring($workspaceDir.Length+1).Replace('\','/')
 $expected=[string]$config.queryHashes.$rel
 $actual=(Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
 if(-not $expected -or $expected -ne $actual){throw ('Integridad: la consulta '+$rel+' no coincide con su huella registrada.')}
 return [IO.File]::ReadAllText($fullPath)
}
$target=$null;$inTarget=$false
foreach($line in [IO.File]::ReadLines($credentialFile)){
 if($line -match '^\s*Host\s+([^#\r\n]+?)\s*$'){$inTarget=$Matches[1].Trim() -ceq $Alias;if($inTarget){$target=@{port=22}};continue}
 if($inTarget -and $line -match '^\s*(HostName|User|Port|IdentityFile)\s+([^#\r\n]+?)\s*$'){$target[$Matches[1].ToLowerInvariant()]=$Matches[2].Trim()}
}
if(-not $target -or $target.hostname -ne $asset.ip -or [int]$target.port -ne $asset.sshPort -or $target.user -ne $sshUser){throw 'El destino o usuario no coinciden con el inventario autorizado.'}
$queryDir=Join-Path $workspaceDir $config.queryDir
# Únicamente consultas fijas revisadas. Ningún texto de noticias, reglas o formularios entra en el comando.
$query=(Read-ApprovedQuery (Join-Path $queryDir 'consulta-lectura.txt'))+"`n"+(Read-ApprovedQuery (Join-Path $queryDir 'complemento-paquetes.txt'))
$profileKeys=@()
if($Mode -eq 'specific'){
 $allowedLookups=@('site-import','nodejs-toolkit','ruby-extension','rest-api-extension','ghostscript','php-internal','php-packages','nginx-packages','apache-packages','openssl-packages','kernel-packages','plesk-packages','cpanel-version')
 if($allowedLookups -notcontains $Lookup -and $Lookup -notmatch '^php-(52|53|54|55|56|70|71|72|73|74|80|81|82|83|84|85|86)$'){throw 'Búsqueda concreta no autorizada.'}
 $query=Read-ApprovedQuery (Join-Path $PSScriptRoot ('lookup-queries\'+$Lookup+'.sh'))
}
if($Mode -eq 'confirm'){
 # Plantilla fija con huella; solo se le insertan datos que cumplen un patrón estricto (sin espacios,
 # comillas ni caracteres de shell). Cada línea: clave|paquete|versión corregida|CVE,CVE,...
 $template=Read-ApprovedQuery (Join-Path $PSScriptRoot 'lookup-queries\confirmar.sh')
 if(-not $DataFile -or -not (Test-Path -LiteralPath $DataFile)){throw 'Faltan los datos de confirmación.'}
 $lines=@([IO.File]::ReadAllLines($DataFile) | Where-Object { $_ -ne '' })
 $linePattern='^[0-9]{1,4}\|(@kernel|[A-Za-z0-9][A-Za-z0-9+._-]{0,99})\|[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,99}\|(CVE-[0-9]{4}-[0-9]{4,7}(,CVE-[0-9]{4}-[0-9]{4,7}){0,59})?$'
 if(-not $lines.Count -or $lines.Count -gt 400 -or @($lines | Where-Object { $_ -cnotmatch $linePattern }).Count){throw 'Datos de confirmación no válidos.'}
 $query=$template.Replace('__DATOS__',($lines -join "`n"))
}
if($Mode -eq 'partial'){
 $packagePatterns=@{nginx='^(sw-nginx|nginx|ea-nginx)';php='^(php|plesk-php|alt-php|ea-php|sw-engine)';apache='^(httpd|apache2|mod_http2|mod_ssl|ea-apache24)';plesk='^(plesk|psa|sw-cp-server|sw-engine)';cpanel='^(cpanel|ea-apache24)';openssh='^openssh';openssl='^(openssl|libssl)';database='mariadb|mysql|postgres';redis='redis';exim='exim';dovecot='dovecot';roundcube='roundcube';docker='^(docker|containerd|runc)';kernel='^(kernel|linux-image|kernelcare|kcare)'}
 $servicePatterns=@{nginx='nginx';php='php.*fpm|sw-engine';apache='httpd|apache2';plesk='psa|sw-cp-server|sw-engine';cpanel='cpanel|cpsrvd|cphulk|httpd';openssh='^ssh(d)?[.]service$';openssl='a^';database='mariadb|mysql|postgres';redis='redis';exim='exim';dovecot='dovecot';roundcube='a^';docker='docker|containerd';kernel='kcare|kernelcare'}
 $profileKeys=@($Profiles.Split(',') | Sort-Object -Unique)
 if(-not $profileKeys.Count -or @($profileKeys | Where-Object {-not $packagePatterns.ContainsKey($_)}).Count){throw 'Perfil parcial no autorizado.'}
 $packagePattern=($profileKeys | ForEach-Object {'('+$packagePatterns[$_]+')'}) -join '|'
 $servicePattern=($profileKeys | ForEach-Object {'('+$servicePatterns[$_]+')'}) -join '|'
 $query=@'
printf '\n=== IDENTIDAD ===\n'; date -u '+%Y-%m-%dT%H:%M:%SZ'; id; hostname; uname -r; cat /etc/os-release
printf '\n=== PAQUETES PARCIALES ===\n'
if command -v rpm >/dev/null 2>&1; then package_data=$(LC_ALL=C rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\tinstalled\n'); else package_data=$(LC_ALL=C dpkg-query -W -f='${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n'); fi
package_status=$?; if test "$package_status" -ne 0; then exit 1; fi
printf '%s\n' "$package_data" | awk 'tolower($1) ~ /__PACKAGES__/ {if ($4 == "installed" || $4 ~ /^ii/) print}' | sort
printf '\n=== SERVICIOS PARCIALES ===\n'
service_data=$(systemctl list-units --type=service --state=running --no-pager --plain --no-legend); service_status=$?; if test "$service_status" -ne 0; then exit 1; fi
printf '%s\n' "$service_data" | awk 'tolower($1) ~ /__SERVICES__/ {print}'
'@
 $query=$query.Replace('__PACKAGES__',$packagePattern).Replace('__SERVICES__',$servicePattern)
 if($profileKeys -contains 'nginx'){$query+="`n"+@'
printf '\n=== WEB CONFIG PARCIAL ===\n'; awk '/^[[:space:]]*(http2|http3|listen|ssl_protocols|server_tokens)[[:space:]]/ {sub(/#.*/, ""); print FILENAME ":" $0}' /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf
'@
 }
 $query+="`nprintf '\n=== FIN ===\n'`n"
}
if($DryRun){
 # Ensayo: valida destino, configuración y huellas sin conectar ni leer contraseñas.
 $sha=[Security.Cryptography.SHA256]::Create()
 $queryHash=-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($query)) | ForEach-Object { $_.ToString('x2') })
 [ordered]@{alias=$Alias;mode=$Mode;dryRun=$true;passwordAuth=[bool]($config.passwordHosts.$Alias.hostKey);user=$sshUser;port=$asset.sshPort;queryLength=$query.Length;queryHash=$queryHash} | ConvertTo-Json -Compress
 exit 0
}
$start=[Diagnostics.ProcessStartInfo]::new();$start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
$password=$null;$pipe=$null;$process=$null
try {
 $passwordHost=$config.passwordHosts.$Alias
 if($passwordHost -and $passwordHost.hostKey){
  foreach($line in [IO.File]::ReadLines($credentialFile)){if($line -match '^\s*contraseña general\s*[:=]\s*(.+)$'){$password=$Matches[1].Trim();break}}
  if(-not $password){throw 'No está disponible la autenticación autorizada.'}
  if($password.Length -ge 2 -and (($password.StartsWith('"') -and $password.EndsWith('"')) -or ($password.StartsWith("'") -and $password.EndsWith("'")))){$password=$password.Substring(1,$password.Length-2)}
  $pipeName='observatorio-auth-'+[Guid]::NewGuid().ToString('N')
  $pipe=[IO.Pipes.NamedPipeServerStream]::new($pipeName,[IO.Pipes.PipeDirection]::Out,1,[IO.Pipes.PipeTransmissionMode]::Byte,[IO.Pipes.PipeOptions]::Asynchronous)
  $connection=$pipe.WaitForConnectionAsync()
  $start.FileName=[string]$config.plinkPath
  foreach($arg in @('-batch','-ssh','-T','-noagent','-no-antispoof','-hostkey',[string]$passwordHost.hostKey,'-P',[string]$asset.sshPort,'-l',$sshUser,'-pwfile',('\\.\pipe\'+$pipeName),$asset.ip,$query)){$start.ArgumentList.Add($arg)}
 }else{
  if(-not (Test-Path -LiteralPath $target.identityfile)){throw 'Identidad SSH no disponible.'}
  $start.FileName=[string]$config.sshPath
  foreach($arg in @('-T','-F','none','-i',$target.identityfile,'-p',[string]$target.port,'-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','PreferredAuthentications=publickey','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=12','-o','ConnectionAttempts=1','-o','ServerAliveInterval=10','-o','ServerAliveCountMax=2',($sshUser+'@'+$asset.ip),$query)){$start.ArgumentList.Add($arg)}
 }
 $process=[Diagnostics.Process]::Start($start);$outTask=$process.StandardOutput.ReadToEndAsync();$errTask=$process.StandardError.ReadToEndAsync()
 if($pipe){if(-not $connection.Wait(12000)){throw 'No se pudo entregar la autenticación.'};$writer=[IO.StreamWriter]::new($pipe,[Text.UTF8Encoding]::new($false));$writer.WriteLine($password);$writer.Flush();$writer.Dispose();$pipe.Dispose()}
 $waitMs=if($Mode -eq 'confirm'){150000}else{85000}
 if(-not $process.WaitForExit($waitMs)){$process.Kill();throw 'Tiempo máximo de lectura superado.'}
 $body=$outTask.GetAwaiter().GetResult();$diagnostic=$errTask.GetAwaiter().GetResult()
 if($password){$body=$body.Replace($password,'[OMITIDO]')}
 $expectedSection=if($Mode -eq 'full'){'=== COMPONENTES PANEL ==='}elseif($Mode -eq 'partial'){'=== SERVICIOS PARCIALES ==='}elseif($Mode -eq 'confirm'){'=== KERNELCARE ==='}else{'=== BUSQUEDA CONCRETA ==='}
 if($process.ExitCode -ne 0 -or -not $body.Contains('=== FIN ===') -or -not $body.Contains($expectedSection)){throw 'Lectura incompleta. Revisar acceso, permisos o conectividad.'}
 [ordered]@{alias=$Alias;checkedAt=[DateTime]::UtcNow.ToString('o');body=$body;mode=$Mode;lookup=$Lookup;profiles=@($profileKeys);limited=($diagnostic.Length -gt 0)} | ConvertTo-Json -Compress -Depth 3
}catch{
 $failureText=[string]$diagnostic+' '+$_.Exception.Message
 $failureCode=if($failureText -match '(?i)host key|hostkey|fingerprint'){'host_key'}elseif($failureText -match '(?i)Permission denied \(|authentication|autenticaci|Access denied|No supported authentication'){'authentication'}elseif($failureText -match '(?i)timed out|timeout|Tiempo m.ximo|time.*out'){'timeout'}elseif($failureText -match '(?i)Connection refused'){'refused'}elseif($failureText -match '(?i)No route|unreachable|Could not resolve|Name or service not known'){'network'}elseif($failureText -match '(?i)Identidad SSH no disponible'){'identity'}elseif($failureText -match '(?i)permission denied|not permitted'){'permissions'}elseif($failureText -match '(?i)Lectura incompleta'){'incomplete'}elseif($failureText -match 'Integridad:'){'integrity'}elseif($failureText -match 'config\.local\.json|Destino fuera'){'config'}else{'unknown'}
 [Console]::Error.WriteLine('OBSERVATORIO_ERROR:'+$failureCode);exit 1
}finally{
 $password=$null;$line=$null;$start.ArgumentList.Clear();if($pipe){$pipe.Dispose()};if($process -and -not $process.HasExited){$process.Kill()}
}
