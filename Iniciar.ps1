$ErrorActionPreference = 'Stop'
$observatorioPort = 8765
try {
    $observatorioConfig = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'config.local.json') -Raw | ConvertFrom-Json
    if ($observatorioConfig.port) { $observatorioPort = [int]$observatorioConfig.port }
} catch { }
$observatorioUrl = "http://127.0.0.1:$observatorioPort"
$observatorioData = Join-Path $PSScriptRoot 'data'

function Open-Observatorio {
    # Launch the chat helper separately, without delaying the panel.
    try {
        $runtimeFile = Join-Path $observatorioData 'codex-runtime.json'
        if (Test-Path -LiteralPath $runtimeFile) {
            $runtime = Get-Content -LiteralPath $runtimeFile -Raw | ConvertFrom-Json
            if (Test-Path -LiteralPath $runtime.path) {
                Start-Process -FilePath $runtime.path -ArgumentList @('app-server','daemon','start') -WindowStyle Hidden | Out-Null
            }
        }
    } catch { }
    Start-Process $observatorioUrl
}

try {
    try {
        $observatorioHealth = Invoke-RestMethod -Uri "$observatorioUrl/api/health" -TimeoutSec 2
    } catch { $observatorioHealth = $null }
    if ($observatorioHealth.app -eq 'observatorio' -and $observatorioHealth.version -eq 4) {
        Open-Observatorio
        exit 0
    }
    $observatorioNodeCommand = Get-Command node.exe -ErrorAction SilentlyContinue
    $observatorioNode = if ($observatorioNodeCommand) { $observatorioNodeCommand.Source } else { $null }
    $observatorioLauncherPath = Join-Path $observatorioData 'launcher-runtime.json'
    if (-not $observatorioNode -and (Test-Path -LiteralPath $observatorioLauncherPath)) {
        try {
            $observatorioLauncher = Get-Content -LiteralPath $observatorioLauncherPath -Raw | ConvertFrom-Json
            if (Test-Path -LiteralPath $observatorioLauncher.nodePath) { $observatorioNode = $observatorioLauncher.nodePath }
        } catch { }
    }
    if (-not $observatorioNode) {
        # Codex updates replace versioned runtime directories.
        $observatorioCandidates = @()
        try { $observatorioCandidates += Get-AppxPackage -Name '*CodexPrimaryRuntime*' | Sort-Object Version -Descending | ForEach-Object { Join-Path $_.InstallLocation 'dependencies\node\bin\node.exe' } } catch { }
        try { $observatorioCandidates += Get-ChildItem -LiteralPath (Join-Path $env:ProgramFiles 'WindowsApps') -Directory -Filter 'OpenAI.CodexPrimaryRuntime*' -ErrorAction Stop | Sort-Object LastWriteTime -Descending | ForEach-Object { Join-Path $_.FullName 'dependencies\node\bin\node.exe' } } catch { }
        $observatorioNode = $observatorioCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
    if (-not $observatorioNode) { throw 'No se encuentra Node.js. Abre Codex y vuelve a intentar abrir Observatorio.' }
    New-Item -ItemType Directory -Path $observatorioData -Force | Out-Null
    $observatorioPwsh = Join-Path (Split-Path (Split-Path (Split-Path $observatorioNode))) 'native\powershell\pwsh.exe'
    $observatorioLauncher = @{nodePath=$observatorioNode;generated=(Get-Date).ToString('yyyy-MM-dd')}
    if (Test-Path -LiteralPath $observatorioPwsh) { $observatorioLauncher.powershellPath=$observatorioPwsh }
    [IO.File]::WriteAllText($observatorioLauncherPath,($observatorioLauncher | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
    try {
        $observatorioRuntimeInfo = Join-Path $observatorioData 'codex-runtime.json'
        if (Test-Path -LiteralPath $observatorioRuntimeInfo) {
            $observatorioRuntime = Get-Content -LiteralPath $observatorioRuntimeInfo -Raw | ConvertFrom-Json
            if (Test-Path -LiteralPath $observatorioRuntime.path) { $env:OBSERVATORIO_CODEX_PATH = $observatorioRuntime.path }
        }
    } catch { }
    $observatorioServer = Join-Path $PSScriptRoot 'preview.cjs'
    $observatorioProcess = Start-Process -FilePath $observatorioNode -ArgumentList ('"' + $observatorioServer + '"') -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $observatorioData 'startup.log') -RedirectStandardError (Join-Path $observatorioData 'startup-error.log')
    $observatorioService = @{pid=$observatorioProcess.Id;script=$observatorioServer;started=(Get-Date).ToString('o')} | ConvertTo-Json
    [IO.File]::WriteAllText((Join-Path $observatorioData 'service.json'),$observatorioService,[Text.UTF8Encoding]::new($false))
    for ($observatorioAttempt = 0; $observatorioAttempt -lt 40; $observatorioAttempt++) {
        Start-Sleep -Milliseconds 250
        try {
            $observatorioHealth = Invoke-RestMethod -Uri "$observatorioUrl/api/health" -TimeoutSec 1
        } catch { $observatorioHealth = $null }
        if ($observatorioHealth.app -eq 'observatorio' -and $observatorioHealth.version -eq 4) {
            Open-Observatorio
            exit 0
        }
        if ($observatorioProcess.HasExited) { throw 'El servidor local no pudo iniciarse. Consulta data\startup-error.log en la carpeta de Observatorio.' }
    }
    throw 'Observatorio no respondio a tiempo. Consulta data\startup-error.log en la carpeta de la aplicacion.'
} catch {
    $observatorioError = $_.Exception.Message
    Write-Error $observatorioError -ErrorAction Continue
    try {
        Add-Type -AssemblyName System.Windows.Forms
        [System.Windows.Forms.MessageBox]::Show($observatorioError,'No se pudo abrir Observatorio','OK','Error') | Out-Null
    } catch { }
    exit 1
}
