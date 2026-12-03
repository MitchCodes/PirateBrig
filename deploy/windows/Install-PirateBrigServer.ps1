#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs the PirateBrig broker on a Windows server as a separated installation.

.DESCRIPTION
  Review this script before running it. It must be run by you, elevated, on the server. It:
    - copies the programs to the install folder (writable by administrators only)
    - registers Windows services that run under per-service virtual accounts (no passwords to manage):
      PirateBrigBroker, PirateBrigPortal, and PirateBrigGateway with -WithGateway
    - creates a data folder only the broker's service account can open
    - writes the configuration files next to the programs
    - with -WithSshAgent, creates the local account piratebrig-agent for AI clients that connect over SSH
  It does not start anything unless you pass -Start, opens no firewall port, changes no sshd configuration, and
  installs nothing on managed hosts.

  NOT VERIFIED: this script was written without a Windows server to run it on. In particular, whether a Windows
  OpenSSH key login can open the broker's agent pipe has not been tested; see docs/DEPLOYMENT.md before relying on -WithSshAgent.

.EXAMPLE
  .\Install-PirateBrigServer.ps1 -Source C:\out\win -AdminUser SERVER\alice -WithGateway -GatewayAddress 192.0.2.10 `
      -GatewayHost piratebrig.example -Certificate C:\certs\piratebrig.pem -CertificateKey C:\certs\piratebrig.key
#>
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$AdminUser,
    [string]$InstallRoot = (Join-Path $env:ProgramFiles 'PirateBrig'),
    [string]$DataRoot = (Join-Path $env:ProgramData 'PirateBrig'),
    [switch]$WithSshAgent,
    [switch]$WithGateway,
    [string]$GatewayAddress,
    [string]$GatewayHost,
    [int]$GatewayPort = 8443,
    [string]$Certificate,
    [string]$CertificateKey,
    [switch]$Start
)
$ErrorActionPreference = 'Stop'

function Fail([string]$message) { throw "Install-PirateBrigServer: $message" }
if (-not (Test-Path (Join-Path $Source 'broker\piratebrig-broker.exe'))) { Fail '-Source must be the folder produced by scripts/publish.ps1 -Runtime win-x64' }
if ($WithGateway -and -not ($GatewayAddress -and $GatewayHost -and (Test-Path $Certificate) -and (Test-Path $CertificateKey))) { Fail '-WithGateway needs -GatewayAddress, -GatewayHost, -Certificate and -CertificateKey' }

try { $adminSid = (New-Object Security.Principal.NTAccount($AdminUser)).Translate([Security.Principal.SecurityIdentifier]).Value }
catch { Fail "the account '$AdminUser' was not found" }

function Get-ServiceSid([string]$name) {
    # A virtual service account's identifier is derived from the service name, so it is known before the service exists.
    $line = (sc.exe showsid $name) | Where-Object { $_ -match 'SERVICE SID:\s*(S-1-5-80-[\d-]+)' } | Select-Object -First 1
    if (-not $line) { Fail "could not determine the service identifier for $name" }
    return $Matches[1]
}
$brokerSid = Get-ServiceSid 'PirateBrigBroker'
$portalSid = Get-ServiceSid 'PirateBrigPortal'
$gatewaySid = if ($WithGateway) { Get-ServiceSid 'PirateBrigGateway' } else { $null }

# ---- the account AI clients log in as over SSH. Key login only; its password is random and discarded.
$agentSid = $null
if ($WithSshAgent) {
    if (-not (Get-LocalUser -Name 'piratebrig-agent' -ErrorAction SilentlyContinue)) {
        $bytes = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $secure = ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force
        New-LocalUser -Name 'piratebrig-agent' -Password $secure -PasswordNeverExpires -UserMayNotChangePassword -Description 'PirateBrig AI client (SSH, adapter only)' | Out-Null
        $secure = $null; [Array]::Clear($bytes, 0, $bytes.Length)
    }
    $agentSid = (Get-LocalUser -Name 'piratebrig-agent').SID.Value
}

# ---- programs. Program Files is writable by administrators only; the service accounts can read and run.
New-Item -ItemType Directory -Force $InstallRoot | Out-Null
foreach ($part in 'broker', 'mcp', 'cli', 'portal', 'gateway') {
    $from = Join-Path $Source $part
    if (Test-Path $from) { Copy-Item $from (Join-Path $InstallRoot $part) -Recurse -Force }
}

# ---- data: the store and the credentials. Only the broker's service account, SYSTEM and administrators.
New-Item -ItemType Directory -Force $DataRoot | Out-Null
icacls.exe $DataRoot /inheritance:r /grant:r "*${brokerSid}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { Fail 'could not set permissions on the data folder' }

# ---- configuration. No secrets in any of these files.
$utf8 = New-Object Text.UTF8Encoding($false)
$brokerConfig = Join-Path $InstallRoot 'broker\broker.json'
if (-not (Test-Path $brokerConfig)) {
    $config = @{ Broker = [ordered]@{
        DataDirectory = (Join-Path $DataRoot 'data')
        AgentPipeName = 'piratebrig-agent'
        AdminPipeName = 'piratebrig-admin'
        GatewayPipeName = 'piratebrig-gateway'
        AgentIdentities = @(if ($agentSid) { $agentSid })
        AdminIdentities = @($portalSid, $adminSid)
        GatewayIdentities = @(if ($gatewaySid) { $gatewaySid })
        SingleAccountMode = $false
        EnableFixtureProvider = $false
        # A login through the SSH server on this machine may count as a network logon, which the agent pipe refuses
        # by default. This allows it for the agent pipe only. Not verified; see docs/DEPLOYMENT.md.
        AgentPipeAllowsNetworkLogon = [bool]$WithSshAgent
    } }
    [IO.File]::WriteAllText($brokerConfig, ($config | ConvertTo-Json -Depth 5), $utf8)
} else { "Keeping the existing $brokerConfig" }

# Clients check that the pipe they reach is owned by the broker's service account before sending anything.
[IO.File]::WriteAllText((Join-Path $InstallRoot 'mcp\adapter.json'), (@{ pipeName = 'piratebrig-agent'; expectedBrokerSid = $brokerSid } | ConvertTo-Json), $utf8)
[IO.File]::WriteAllText((Join-Path $InstallRoot 'cli\admin.json'), (@{ pipeName = 'piratebrig-admin'; expectedBrokerSid = $brokerSid } | ConvertTo-Json), $utf8)
[IO.File]::WriteAllText((Join-Path $InstallRoot 'portal\portal.json'), (@{ root = $InstallRoot; mode = 'server' } | ConvertTo-Json), $utf8)

if ($WithGateway) {
    $tls = Join-Path $DataRoot 'gateway-tls'
    New-Item -ItemType Directory -Force $tls | Out-Null
    Copy-Item $Certificate (Join-Path $tls 'cert.pem') -Force
    Copy-Item $CertificateKey (Join-Path $tls 'key.pem') -Force
    # The gateway may read its certificate and key and nothing else under the data folder.
    icacls.exe $tls /inheritance:r /grant:r "*${gatewaySid}:(OI)(CI)R" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    $gateway = [ordered]@{
        endpoint = 'piratebrig-gateway'; expectedBrokerIdentity = $brokerSid; address = $GatewayAddress; port = $GatewayPort
        certificatePath = (Join-Path $tls 'cert.pem'); certificateKeyPath = (Join-Path $tls 'key.pem'); allowedHosts = @($GatewayHost)
    }
    [IO.File]::WriteAllText((Join-Path $InstallRoot 'gateway\gateway.json'), ($gateway | ConvertTo-Json), $utf8)
}

# ---- services, each under its own virtual account
function Install-One([string]$name, [string]$display, [string]$exe, [string[]]$dependsOn) {
    $path = '"' + (Join-Path $InstallRoot $exe) + '"'
    if (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) {
        New-Service -Name $name -DisplayName $display -BinaryPathName $path -StartupType Automatic -DependsOn $dependsOn | Out-Null
    }
    sc.exe config $name obj= "NT SERVICE\$name" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "could not set the account for $name" }
    # The service keeps exactly its own identifier in its token, so file and pipe permissions can name it.
    sc.exe sidtype $name unrestricted | Out-Null
    sc.exe failure $name reset= 86400 actions= restart/5000/restart/5000//0 | Out-Null
}
Install-One 'PirateBrigBroker' 'PirateBrig broker' 'broker\piratebrig-broker.exe' @()
Install-One 'PirateBrigPortal' 'PirateBrig portal' 'portal\piratebrig-portal.exe' @('PirateBrigBroker')
if ($WithGateway) { Install-One 'PirateBrigGateway' 'PirateBrig HTTPS gateway' 'gateway\piratebrig-gateway.exe' @('PirateBrigBroker') }

if ($Start) {
    Start-Service PirateBrigBroker, PirateBrigPortal
    if ($WithGateway) { Start-Service PirateBrigGateway }
}

@"

Installed. Next steps, all yours:
  1. Start the services, if you did not pass -Start:   Start-Service PirateBrigBroker, PirateBrigPortal
  2. Set the administrator password as ${AdminUser}:    & '$InstallRoot\cli\piratebrig-admin.exe' password init
  3. Open the portal on this server at http://127.0.0.1:5174/ , or from your PC through an SSH port-forward.
"@
if ($WithSshAgent) {
@"
  4. SSH access for AI clients is NOT finished by this script. In the OpenSSH server configuration add:
         Match User piratebrig-agent
             ForceCommand "$InstallRoot\mcp\piratebrig-mcp.exe" --agent piratebrig-agent
             PasswordAuthentication no
             PermitTTY no
             AllowTcpForwarding no
             AllowAgentForwarding no
     put the client's public key in the account's authorized_keys file, and restart sshd.
     In the portal (AI clients) enroll an agent named piratebrig-agent and save its token, which is shown once, as
     $InstallRoot\mcp\agents\piratebrig-agent.token with read access for that account only. Then grant it permissions.
"@
}
