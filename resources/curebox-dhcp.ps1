param(
    [Parameter(ParameterSetName = 'Run', Mandatory = $true)]
    [int]$InterfaceIndex,
    [Parameter(ParameterSetName = 'Run', Mandatory = $true)]
    [int]$OwnerPid,
    [Parameter(ParameterSetName = 'Run', Mandatory = $true)]
    [string]$LogPath,
    [Parameter(ParameterSetName = 'SelfTest', Mandatory = $true)]
    [switch]$SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ServerAddress = [Net.IPAddress]::Parse('192.168.77.3')
$ClientAddress = [Net.IPAddress]::Parse('192.168.77.2')
$MaskAddress = [Net.IPAddress]::Parse('255.255.255.0')
$MagicCookie = [byte[]](0x63, 0x82, 0x53, 0x63)
$script:LogWriter = $null

function Initialize-Log {
    $Stream = [IO.FileStream]::new(
        $LogPath,
        [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write,
        [IO.FileShare]::Read
    )
    $script:LogWriter = [IO.StreamWriter]::new($Stream, [Text.UTF8Encoding]::new($false))
    $script:LogWriter.AutoFlush = $true
}

function Write-Log([string]$Message) {
    if ($SelfTest) {
        [Console]::Out.WriteLine($Message)
        return
    }
    if ($null -eq $script:LogWriter) { throw 'log-not-initialized' }
    $script:LogWriter.WriteLine($Message)
}

function Add-Bytes([Collections.Generic.List[byte]]$Destination, [byte[]]$Value) {
    foreach ($Item in $Value) { $Destination.Add($Item) }
}

function Add-UInt32Network([Collections.Generic.List[byte]]$Destination, [uint32]$Value) {
    $Bytes = [BitConverter]::GetBytes($Value)
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($Bytes) }
    Add-Bytes $Destination $Bytes
}

function Get-DhcpOptions([byte[]]$Packet) {
    $Options = @{}
    $Index = 240
    while ($Index -lt $Packet.Length) {
        $Code = [int]$Packet[$Index]
        $Index += 1
        if ($Code -eq 0) { continue }
        if ($Code -eq 255 -or $Index -ge $Packet.Length) { break }
        $Length = [int]$Packet[$Index]
        $Index += 1
        if ($Index + $Length -gt $Packet.Length) { break }
        $Value = [byte[]]::new($Length)
        [Array]::Copy($Packet, $Index, $Value, 0, $Length)
        $Options[$Code] = $Value
        $Index += $Length
    }
    return $Options
}

function Add-DhcpOption(
    [Collections.Generic.List[byte]]$Options,
    [byte]$Code,
    [byte[]]$Value
) {
    $Options.Add($Code)
    $Options.Add([byte]$Value.Length)
    Add-Bytes $Options $Value
}

function New-DhcpReply([byte[]]$Request, [byte]$MessageType) {
    if ($Request.Length -lt 240) { throw 'short DHCP request' }
    $Reply = [byte[]]::new(240)
    $Reply[0] = 2
    $Reply[1] = $Request[1]
    $Reply[2] = $Request[2]
    $Reply[3] = $Request[3]
    [Array]::Copy($Request, 4, $Reply, 4, 8)
    [Array]::Copy($ClientAddress.GetAddressBytes(), 0, $Reply, 16, 4)
    [Array]::Copy($ServerAddress.GetAddressBytes(), 0, $Reply, 20, 4)
    [Array]::Copy($Request, 24, $Reply, 24, 20)
    [Array]::Copy($MagicCookie, 0, $Reply, 236, 4)

    $Options = [Collections.Generic.List[byte]]::new()
    Add-DhcpOption $Options 53 ([byte[]]$MessageType)
    Add-DhcpOption $Options 54 $ServerAddress.GetAddressBytes()
    $Lease = [Collections.Generic.List[byte]]::new()
    Add-UInt32Network $Lease 3600
    Add-DhcpOption $Options 51 $Lease.ToArray()
    Add-DhcpOption $Options 1 $MaskAddress.GetAddressBytes()
    $Renew = [Collections.Generic.List[byte]]::new()
    Add-UInt32Network $Renew 1800
    Add-DhcpOption $Options 58 $Renew.ToArray()
    $Rebind = [Collections.Generic.List[byte]]::new()
    Add-UInt32Network $Rebind 3150
    Add-DhcpOption $Options 59 $Rebind.ToArray()
    # Router (3) and DNS (6) are deliberately absent: this is link-only DHCP.
    $Options.Add(255)
    while ($Options.Count -lt 60) { $Options.Add(0) }

    $Packet = [byte[]]::new(240 + $Options.Count)
    [Array]::Copy($Reply, 0, $Packet, 0, 240)
    [Array]::Copy($Options.ToArray(), 0, $Packet, 240, $Options.Count)
    return $Packet
}

function Get-MacText([byte[]]$Packet) {
    $Length = [Math]::Min([int]$Packet[2], 16)
    return (($Packet[28..(27 + $Length)] | ForEach-Object { $_.ToString('x2') }) -join ':')
}

function Test-PacketPolicy {
    $Request = [byte[]]::new(240)
    $Request[0] = 1
    $Request[1] = 1
    $Request[2] = 6
    [Array]::Copy($MagicCookie, 0, $Request, 236, 4)
    $Reply = New-DhcpReply $Request 2
    $Options = Get-DhcpOptions $Reply
    if ($Options.ContainsKey(3) -or $Options.ContainsKey(6)) { throw 'router or DNS leaked into lease' }
    $Mask = if ($Options.ContainsKey(1)) { $Options[1] -join '.' } else { '__missing__' }
    if ($Mask -ne '255.255.255.0') {
        throw "subnet mask mismatch value=$Mask keys=$($Options.Keys -join ',')"
    }
    Write-Log 'SELFTEST PASS packet-policy=link-only'
}

if ($SelfTest) {
    Test-PacketPolicy
    exit 0
}

try {
    Initialize-Log
} catch {
    exit 73
}

$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = [Security.Principal.WindowsPrincipal]::new($Identity)
if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Log 'ERROR privilege-required'
    exit 77
}
if ($OwnerPid -le 1 -or $InterfaceIndex -le 0) {
    Write-Log 'ERROR invalid-arguments'
    exit 64
}

$Adapter = Get-NetAdapter -InterfaceIndex $InterfaceIndex -ErrorAction Stop
if (-not $Adapter.HardwareInterface -or $Adapter.InterfaceType -eq 24) {
    Write-Log 'ERROR interface-not-physical-ethernet'
    exit 64
}
$Forwarding = Get-NetIPInterface | Where-Object {
    $_.Forwarding -eq 'Enabled' -and $_.ConnectionState -ne 'Disconnected'
}
if ($Forwarding) {
    Write-Log 'ERROR host-forwarding-enabled'
    exit 78
}

$AddedAddress = $false
$DhcpWasEnabled = $false
$DhcpStateCaptured = $false
$FirewallName = "CureBox-DHCP-$PID"
$Socket = $null
try {
    # New-NetIPAddress disables DHCP on the selected interface. Preserve the
    # original mode so the station gets its normal network back on every exit.
    $IpInterface = Get-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 `
        -ErrorAction Stop
    $DhcpWasEnabled = $IpInterface.Dhcp -eq 'Enabled'
    $DhcpStateCaptured = $true
    $ExistingAddress = Get-NetIPAddress -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -eq $ServerAddress.IPAddressToString }
    if (-not $ExistingAddress) {
        New-NetIPAddress -InterfaceIndex $InterfaceIndex -IPAddress $ServerAddress.IPAddressToString `
            -PrefixLength 24 -Type Unicast | Out-Null
        $AddedAddress = $true
    }
    New-NetFirewallRule -DisplayName $FirewallName -Direction Inbound -Action Allow `
        -Protocol UDP -LocalPort 67 -RemotePort 68 `
        -InterfaceAlias $Adapter.Name | Out-Null

    $Socket = [Net.Sockets.Socket]::new(
        [Net.Sockets.AddressFamily]::InterNetwork,
        [Net.Sockets.SocketType]::Dgram,
        [Net.Sockets.ProtocolType]::Udp
    )
    $Socket.EnableBroadcast = $true
    $Socket.SetSocketOption(
        [Net.Sockets.SocketOptionLevel]::IP,
        [Net.Sockets.SocketOptionName]::PacketInformation,
        $true
    )
    $NetworkInterfaceBytes = [BitConverter]::GetBytes([Net.IPAddress]::HostToNetworkOrder($InterfaceIndex))
    $Socket.SetSocketOption(
        [Net.Sockets.SocketOptionLevel]::IP,
        ([Net.Sockets.SocketOptionName]31),
        $NetworkInterfaceBytes
    )
    $Socket.ReceiveTimeout = 1000
    $Socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Any, 67))
    Write-Log "READY interface=$InterfaceIndex server=192.168.77.3 client=192.168.77.2"

    $PinnedMac = $null
    while (Get-Process -Id $OwnerPid -ErrorAction SilentlyContinue) {
        $ForwardingDrift = Get-NetIPInterface | Where-Object {
            $_.Forwarding -eq 'Enabled' -and $_.ConnectionState -ne 'Disconnected'
        }
        if ($ForwardingDrift) {
            Write-Log 'ERROR host-forwarding-enabled'
            break
        }
        $Buffer = [byte[]]::new(4096)
        [Net.EndPoint]$Remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $PacketInfo = [Net.Sockets.IPPacketInformation]::new()
        $SocketFlags = [Net.Sockets.SocketFlags]::None
        try {
            $Length = $Socket.ReceiveMessageFrom(
                $Buffer,
                0,
                $Buffer.Length,
                [ref]$SocketFlags,
                [ref]$Remote,
                [ref]$PacketInfo
            )
        } catch [Net.Sockets.SocketException] {
            if ($_.Exception.SocketErrorCode -eq 'TimedOut') { continue }
            throw
        }
        if ($PacketInfo.Interface -ne $InterfaceIndex -or $Length -lt 240) { continue }
        $Packet = [byte[]]::new($Length)
        [Array]::Copy($Buffer, $Packet, $Length)
        if ($Packet[0] -ne 1 -or ($Packet[236..239] -join ',') -ne ($MagicCookie -join ',')) { continue }
        $Options = Get-DhcpOptions $Packet
        if (-not $Options.ContainsKey(53) -or $Options[53].Length -ne 1) { continue }
        $MessageType = [int]$Options[53][0]
        $Mac = Get-MacText $Packet
        if ($null -eq $PinnedMac -and $MessageType -eq 1) {
            $PinnedMac = $Mac
            Write-Log "EVENT client-pinned mac=$Mac"
        }
        if ($Mac -ne $PinnedMac) { continue }
        if ($MessageType -eq 1) {
            $ReplyType = 2
        } elseif ($MessageType -eq 3) {
            $ReplyType = 5
            if ($Options.ContainsKey(50) -and ($Options[50] -join '.') -ne '192.168.77.2') {
                $ReplyType = 6
            }
        } else {
            continue
        }
        $Reply = New-DhcpReply $Packet $ReplyType
        [void]$Socket.SendTo($Reply, [Net.IPEndPoint]::new([Net.IPAddress]::Broadcast, 68))
        if ($ReplyType -eq 5) { Write-Log "LEASED mac=$Mac address=192.168.77.2" }
    }
    Write-Log 'EVENT owner-exited'
} catch {
    Write-Log "ERROR helper-failed type=$($_.Exception.GetType().Name)"
    exit 1
} finally {
    if ($null -ne $Socket) { $Socket.Dispose() }
    Remove-NetFirewallRule -DisplayName $FirewallName -ErrorAction SilentlyContinue
    if ($AddedAddress) {
        Remove-NetIPAddress -InterfaceIndex $InterfaceIndex -IPAddress $ServerAddress.IPAddressToString `
            -Confirm:$false -ErrorAction SilentlyContinue
    }
    if ($DhcpStateCaptured -and $DhcpWasEnabled) {
        Set-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 -Dhcp Enabled `
            -ErrorAction SilentlyContinue
    }
    Write-Log 'STOPPED'
    if ($null -ne $script:LogWriter) {
        $script:LogWriter.Dispose()
        $script:LogWriter = $null
    }
}
