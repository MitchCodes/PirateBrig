# Development session with .NET Aspire (ADR 037): starts the portal, and the broker and gateway if you configured them, under the Aspire dashboard.
# It starts nothing but those programs. It does not create accounts or services, set the administrator password, enrol agents or install anything.
#
#   scripts/dev.ps1                          run what is already published in the default folder
#   scripts/dev.ps1 -Publish                 publish first (scripts/publish.ps1), then run
#   scripts/dev.ps1 -Root D:\pb-dev -Publish a different folder; it must be outside the repository
param([string]$Root = (Join-Path $env:LOCALAPPDATA 'PirateBrig\dev'), [switch]$Publish, [switch]$OpenBrowser)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$Root = [IO.Path]::GetFullPath($Root)
if ($Root.StartsWith($repo, [StringComparison]::OrdinalIgnoreCase)) { throw "Choose a folder outside the repository. An installation inside a writable checkout is not protected from the agent." }

if ($Publish) {
    & (Join-Path $PSScriptRoot 'publish.ps1') -Root $Root
    if ($LASTEXITCODE -ne 0) { throw 'publish failed' }
}

# These are settings for the AppHost only. The programs it starts read their own JSON files and ignore the environment.
$env:PirateBrig__Root = $Root
$env:PirateBrig__OpenBrowser = if ($OpenBrowser) { 'true' } else { 'false' }
dotnet run --project (Join-Path $repo 'src/PirateBrig.AppHost') --launch-profile http
